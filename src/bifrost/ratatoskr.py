"""Ratatoskr: the squirrel who runs up and down Yggdrasil carrying every message.

An HTTP proxy that sits in front of the AWS emulator and writes one
CloudTrail-format record for every API call that passes through it.

On real AWS, CloudTrail does this for you. The local emulator (moto) has no
CloudTrail recorder, so Ratatoskr fills that gap. Muninn's detections read the
standard CloudTrail record shape (eventSource, eventName, userIdentity,
sourceIPAddress, errorCode, requestParameters...), so the same rules run
unchanged on a real CloudTrail export.

Think of it as an organization trail owned by a separate security account:
an attacker inside Asgard can stop the account's own trail (and that is itself
logged and alerted on), but cannot silence Ratatoskr.
"""

from __future__ import annotations

import http.client
import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from . import realm

SERVICE_HOSTS = {
    "s3": "s3.amazonaws.com",
    "iam": "iam.amazonaws.com",
    "sts": "sts.amazonaws.com",
    "ec2": "ec2.amazonaws.com",
    "kms": "kms.amazonaws.com",
    "cloudtrail": "cloudtrail.amazonaws.com",
    "events": "events.amazonaws.com",
    "sns": "sns.amazonaws.com",
}

_CRED = re.compile(r"Credential=([^/]+)/\d{8}/([^/]+)/([^/]+)/aws4_request")
_XML_CODE = re.compile(rb"<Code>([^<]+)</Code>")
_XML_MSG = re.compile(rb"<Message>([^<]*)</Message>")

# S3 bucket sub-resources -> the CloudTrail eventName suffix.
_S3_SUB = {
    "acl": "Acl", "policy": "Policy", "policyStatus": "PolicyStatus", "versioning": "Versioning",
    "encryption": "Encryption", "publicAccessBlock": "PublicAccessBlock", "tagging": "Tagging",
    "logging": "Logging", "lifecycle": "LifecycleConfiguration", "cors": "Cors", "website": "Website",
    "location": "Location", "accelerate": "AccelerateConfiguration", "requestPayment": "RequestPayment",
    "replication": "Replication", "ownershipControls": "OwnershipControls", "notification": "NotificationConfiguration",
    "object-lock": "ObjectLockConfiguration", "intelligent-tiering": "IntelligentTieringConfiguration",
    "analytics": "AnalyticsConfiguration", "inventory": "InventoryConfiguration", "metrics": "MetricsConfiguration",
}

# requestParameters we never copy into the log (secrets).
_REDACT = {"SecretAccessKey", "Password", "PrivateKey", "Plaintext"}


def _lower_first(key: str) -> str:
    return key[:1].lower() + key[1:] if key else key


def s3_event_name(method: str, bucket: str | None, key: str | None, query: dict, headers) -> str:
    if not bucket:
        return "ListBuckets"
    sub = next((q for q in query if q in _S3_SUB or q in ("versions", "delete", "uploads", "uploadId", "tagging", "acl", "retention", "legal-hold")), None)
    if key:
        if method == "PUT" and headers.get("x-amz-copy-source"):
            return "CopyObject"
        if sub == "tagging":
            return {"GET": "GetObjectTagging", "PUT": "PutObjectTagging", "DELETE": "DeleteObjectTagging"}.get(method, "ObjectTagging")
        if sub == "acl":
            return {"GET": "GetObjectAcl", "PUT": "PutObjectAcl"}.get(method, "ObjectAcl")
        if sub in ("retention", "legal-hold"):
            return ("Get" if method == "GET" else "Put") + ("ObjectRetention" if sub == "retention" else "ObjectLegalHold")
        if sub == "uploads":
            return "CreateMultipartUpload"
        if sub == "uploadId":
            return {"PUT": "UploadPart", "POST": "CompleteMultipartUpload", "DELETE": "AbortMultipartUpload"}.get(method, "ListParts")
        return {"GET": "GetObject", "PUT": "PutObject", "DELETE": "DeleteObject", "HEAD": "HeadObject"}.get(method, method)
    if sub == "versions":
        return "ListObjectVersions"
    if sub == "delete" and method == "POST":
        return "DeleteObjects"
    if sub == "uploads":
        return "ListMultipartUploads"
    if sub in _S3_SUB:
        suffix = _S3_SUB[sub]
        if suffix == "PublicAccessBlock":
            return {"GET": "GetBucketPublicAccessBlock", "PUT": "PutBucketPublicAccessBlock", "DELETE": "DeleteBucketPublicAccessBlock"}[method]
        if suffix == "ObjectLockConfiguration":
            return ("Get" if method == "GET" else "Put") + "ObjectLockConfiguration"
        verb = {"GET": "Get", "PUT": "Put", "DELETE": "Delete"}.get(method, method.title())
        return f"{verb}Bucket{suffix}"
    return {"GET": "ListObjects", "PUT": "CreateBucket", "DELETE": "DeleteBucket", "HEAD": "HeadBucket"}.get(method, method)


def describe_request(method: str, path: str, headers, body: bytes) -> dict:
    """Turn a raw AWS API request into (service, eventName, identity, requestParameters)."""
    auth = headers.get("Authorization", "")
    m = _CRED.search(auth)
    key_id, region, service = (m.group(1), m.group(2), m.group(3)) if m else (None, realm.REGION, "unknown")
    url = urlsplit(path)
    query = dict(parse_qsl(url.query, keep_blank_values=True))
    params: dict = {}

    if service == "s3":
        parts = unquote(url.path).lstrip("/").split("/", 1)
        bucket = parts[0] or None
        key = parts[1] if len(parts) > 1 and parts[1] else None
        name = s3_event_name(method, bucket, key, query, headers)
        if bucket:
            params["bucketName"] = bucket
        if key:
            params["key"] = key
        if "versionId" in query:
            params["versionId"] = query["versionId"]
        if headers.get("x-amz-copy-source"):
            params["x-amz-copy-source"] = unquote(headers["x-amz-copy-source"])
        if headers.get("x-amz-acl"):
            params["x-amz-acl"] = headers["x-amz-acl"]
        if name == "PutBucketPolicy" and body:
            try:
                params["bucketPolicy"] = json.loads(body)
            except ValueError:
                pass
        elif name == "PutBucketPublicAccessBlock" and body:
            params["PublicAccessBlockConfiguration"] = {
                k.decode(): v == b"true" for k, v in re.findall(rb"<(\w+)>(true|false)</\1>", body)}
    elif headers.get("X-Amz-Target"):
        # JSON protocol (KMS, CloudTrail): "TrentService.CreateKey"
        name = headers["X-Amz-Target"].rsplit(".", 1)[-1]
        try:
            data = json.loads(body or b"{}")
        except ValueError:
            data = {}
        params = {_lower_first(k): v for k, v in data.items() if k not in _REDACT}
    else:
        # Query protocol (IAM, STS, EC2): Action=CreateUser&UserName=...
        form = dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)) if body else {}
        form.update(query)
        name = form.pop("Action", method)
        form.pop("Version", None)
        params = {_lower_first(k): v for k, v in form.items() if k not in _REDACT}

    return {
        "service": service,
        "region": region,
        "accessKeyId": key_id,
        "eventName": name,
        "requestParameters": params or None,
    }


def describe_response(service: str, name: str, status: int, headers, body: bytes) -> dict:
    out: dict = {}
    if status >= 400:
        code = msg = None
        if body.lstrip().startswith(b"{"):
            try:
                data = json.loads(body)
                code = (data.get("__type") or data.get("code") or "").split("#")[-1] or None
                msg = data.get("message") or data.get("Message")
            except ValueError:
                pass
        else:
            mc, mm = _XML_CODE.search(body), _XML_MSG.search(body)
            code = mc.group(1).decode() if mc else None
            msg = mm.group(1).decode() if mm else None
        if not code or code == "403":
            code = "AccessDenied" if status == 403 else f"HTTP{status}"
        out["errorCode"] = code
        out["errorMessage"] = (msg or "")[:300]
        return out

    elements: dict = {}
    if name == "CreateAccessKey":
        kid = re.search(rb"<AccessKeyId>([^<]+)</AccessKeyId>", body)
        user = re.search(rb"<UserName>([^<]+)</UserName>", body)
        elements["accessKey"] = {
            "accessKeyId": kid.group(1).decode() if kid else None,
            "userName": user.group(1).decode() if user else None,
            "status": "Active",
        }
    if name in ("AssumeRole", "AssumeRoleWithWebIdentity"):
        kid = re.search(rb"<AccessKeyId>([^<]+)</AccessKeyId>", body)
        arn = re.search(rb"<AssumedRoleUser>.*?<Arn>([^<]+)</Arn>", body, re.S)
        rid = re.search(rb"<AssumedRoleId>([^<]+)</AssumedRoleId>", body)
        exp = re.search(rb"<Expiration>([^<]+)</Expiration>", body)
        elements["credentials"] = {"accessKeyId": kid.group(1).decode() if kid else None,
                                   "expiration": exp.group(1).decode() if exp else None}
        elements["assumedRoleUser"] = {"arn": arn.group(1).decode() if arn else None,
                                       "assumedRoleId": rid.group(1).decode() if rid else None}
    if service == "s3" and headers.get("x-amz-version-id"):
        elements["x-amz-version-id"] = headers["x-amz-version-id"]
        if headers.get("x-amz-delete-marker"):
            elements["x-amz-delete-marker"] = headers["x-amz-delete-marker"]
    if elements:
        out["responseElements"] = elements
    return out


class Recorder:
    """Appends CloudTrail records to a JSON-lines file and keeps them in memory."""

    def __init__(self, path: Path, identity_lookup):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._lookup = identity_lookup
        self._identities: dict[str, dict] = {}
        self.events: list[dict] = []

    def identity(self, key_id: str | None) -> dict:
        if not key_id:
            return {"type": "Anonymous"}
        if key_id not in self._identities:
            self._identities[key_id] = self._lookup(key_id)
        ident = self._identities[key_id]
        if ident.get("type") == "AssumedRole":
            return {"type": "AssumedRole", "principalId": ident["principalId"], "arn": ident["arn"],
                    "accountId": realm.ACCOUNT_ID, "accessKeyId": key_id,
                    "sessionContext": {"sessionIssuer": ident["issuer"]}}
        if (ident.get("arn") or "").split(":user", 1)[-1].startswith("/aws-service/"):
            return {"type": "AWSService", "invokedBy": ident["userName"]}
        return {
            "type": "IAMUser" if ident.get("userName") else "Unknown",
            "principalId": key_id,
            "arn": ident.get("arn"),
            "accountId": realm.ACCOUNT_ID,
            "accessKeyId": key_id,
            "userName": ident.get("userName"),
        }

    def _remember_session(self, event: dict) -> None:
        """Temporary keys from AssumeRole belong to that role session from now on."""
        el = event.get("responseElements") or {}
        kid = (el.get("credentials") or {}).get("accessKeyId")
        if not kid:
            return
        role_arn = (event.get("requestParameters") or {}).get("roleArn", "")
        self._identities[kid] = {
            "type": "AssumedRole", "arn": el["assumedRoleUser"]["arn"],
            "principalId": f"{el['assumedRoleUser']['assumedRoleId']}",
            "issuer": {"type": "Role", "arn": role_arn, "userName": role_arn.rsplit("/", 1)[-1],
                       "accountId": realm.ACCOUNT_ID},
        }

    def record(self, req: dict, resp: dict, source_ip: str, user_agent: str) -> dict:
        name = req["eventName"]
        event = {
            "eventVersion": "1.08",
            "eventTime": realm.iso(),
            "eventSource": SERVICE_HOSTS.get(req["service"], f"{req['service']}.amazonaws.com"),
            "eventName": name,
            "awsRegion": req["region"],
            "sourceIPAddress": source_ip,
            "userAgent": user_agent,
            "userIdentity": self.identity(req["accessKeyId"]),
            "requestParameters": req["requestParameters"],
            "responseElements": resp.get("responseElements"),
            "eventID": str(uuid.uuid4()),
            "readOnly": name.startswith(("Get", "List", "Describe", "Head", "Lookup")),
            "eventType": "AwsApiCall",
            "managementEvent": not (req["service"] == "s3" and "key" in (req["requestParameters"] or {})),
            "recipientAccountId": realm.ACCOUNT_ID,
        }
        if "errorCode" in resp:
            event["errorCode"] = resp["errorCode"]
            event["errorMessage"] = resp["errorMessage"]
        self._remember_session(event)
        line = json.dumps(event)
        with self._lock:
            self.events.append(event)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return event


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream: tuple[str, int]
    recorder: Recorder

    def log_message(self, *args):  # keep the console quiet
        pass

    def _body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                size = int(self.rfile.readline().strip().split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _forward(self):
        body = self._body()
        conn = http.client.HTTPConnection(*self.upstream, timeout=120)
        conn.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
        for k, v in self.headers.items():
            if k.lower() in ("transfer-encoding", "content-length", "x-forwarded-for"):
                continue
            conn.putheader(k, v)
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        data = resp.read()
        status, rheaders = resp.status, resp.headers
        conn.close()

        # Record first, then answer: once a caller has its response, its event is in the trail.
        try:
            req = describe_request(self.command, self.path, self.headers, body)
            res = describe_response(req["service"], req["eventName"], status, rheaders, data)
            # Callers tag their origin; untagged traffic is the local CI runner (Terraform).
            source_ip = self.headers.get("X-Forwarded-For") or realm.IP_TERRAFORM
            self.recorder.record(req, res, source_ip, self.headers.get("User-Agent", ""))
        except Exception as exc:  # noqa: BLE001 - never let logging break the API call
            print(f"[ratatoskr] could not record {self.command} {self.path}: {exc}")

        self.send_response(status)
        for k, v in rheaders.items():
            if k.lower() in ("transfer-encoding", "content-length", "connection"):
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = do_PATCH = _forward


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Clients closing idle keep-alive connections is normal; stay quiet.
        pass


class Ratatoskr:
    """Run the recording proxy in a background thread."""

    def __init__(self, upstream_port: int, trail_file: Path, identity_lookup, host: str = "127.0.0.1"):
        self.recorder = Recorder(trail_file, identity_lookup)
        handler = type("Handler", (_Handler,), {"upstream": (host, upstream_port), "recorder": self.recorder})
        self.server = _Server((host, 0), handler)
        self.port = self.server.server_address[1]
        self.endpoint = f"http://{host}:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self) -> "Ratatoskr":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
