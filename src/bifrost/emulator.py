"""Yggdrasil: the world tree that holds Asgard.

Starts a local AWS (moto) with IAM enforcement switched on, creates the
break-glass admin, and puts Ratatoskr in front of it so every call is audited.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from . import realm
from .ratatoskr import Ratatoskr

BOOTSTRAP_CALLS = 3  # create odin, give him admin, give him a key


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for(port: int, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.2)
    raise RuntimeError(f"AWS emulator did not start on port {port}")


class Yggdrasil:
    """A local AWS account with IAM enforced and every call audited."""

    def __init__(self, home: realm.Home):
        self.home = home
        self.moto_port = _free_port()
        self.proc: subprocess.Popen | None = None
        self.ratatoskr: Ratatoskr | None = None
        self.odin: realm.Actor | None = None
        self.services: dict[str, realm.Actor] = {}
        self._log = None

    @property
    def endpoint(self) -> str:
        return self.ratatoskr.endpoint

    def _direct(self, service: str, key: str = "bootstrap", secret: str = "bootstrap"):
        return boto3.client(
            service,
            endpoint_url=f"http://127.0.0.1:{self.moto_port}",
            region_name=realm.REGION,
            aws_access_key_id=key,
            aws_secret_access_key=secret,
            config=Config(retries={"max_attempts": 1}),
        )

    def start(self) -> "Yggdrasil":
        env = dict(os.environ)
        # After the first N calls moto checks SigV4 signatures and evaluates IAM
        # policies, so AccessDenied, explicit Deny and disabled keys are all real.
        env["INITIAL_NO_AUTH_ACTION_COUNT"] = str(BOOTSTRAP_CALLS)
        env["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"
        env["MOTO_ALLOW_NONEXISTENT_REGION"] = "true"
        self._log = log = (self.home.dir("emulator") / "moto.log").open("w")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "bifrost._moto_server", "-H", "127.0.0.1", "-p", str(self.moto_port)],
            env=env, stdout=log, stderr=subprocess.STDOUT,
        )
        _wait_for(self.moto_port)
        self._bootstrap()
        self._service_stand_in("ec2.amazonaws.com")
        self._service_stand_in("bedrock-agentcore.amazonaws.com")
        self.home.trail_file.unlink(missing_ok=True)
        self.ratatoskr = Ratatoskr(self.moto_port, self.home.trail_file, self._lookup_key).start()
        return self

    def _bootstrap(self) -> None:
        """Account vending: the only unauthenticated calls Asgard ever accepts."""
        iam = self._direct("iam")
        iam.create_user(UserName="odin", Path="/break-glass/", Tags=[{"Key": "access-tier", "Value": "break-glass"},
                                               {"Key": "owner", "Value": "security-team"},
                                               {"Key": "cost-center", "Value": "cc-1042"}])
        iam.attach_user_policy(UserName="odin", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
        key = iam.create_access_key(UserName="odin")["AccessKey"]
        self.odin = realm.Actor("odin", key["AccessKeyId"], key["SecretAccessKey"], realm.IP_TERRAFORM, "bifrost-bootstrap")
        self._remove_default_vpc()

    def _service_stand_in(self, service: str) -> None:
        """moto has no EC2 instance metadata service, so an identity under the
        /aws-service/ path plays the AWS service: it may assume roles whose trust
        policy names that service (see _moto_server.py), and nothing else."""
        iam = self._direct("iam", self.odin.access_key, self.odin.secret_key)
        iam.create_user(UserName=service, Path="/aws-service/")
        iam.put_user_policy(UserName=service, PolicyName="assume-service-roles", PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]}))
        key = iam.create_access_key(UserName=service)["AccessKey"]
        self.services[service] = realm.Actor(service, key["AccessKeyId"], key["SecretAccessKey"], service, service)

    def instance_credentials(self, role_arn: str, instance_id: str = "i-0f4e7a9c2b1d3e5f6") -> realm.Actor:
        """What IMDSv2 gives code on an EC2 instance: the role's temporary credentials."""
        sts = realm.client("sts", self.services["ec2.amazonaws.com"], self.endpoint)
        c = sts.assume_role(RoleArn=role_arn, RoleSessionName=instance_id, DurationSeconds=3600)["Credentials"]
        return realm.Actor(role_arn.rsplit("/", 1)[-1], c["AccessKeyId"], c["SecretAccessKey"], realm.IP_APP,
                           realm.UA_APP, c["SessionToken"])

    def agent_credentials(self, role_arn: str, session: str = "support-agent-runtime") -> realm.Actor:
        """What an AI agent's runtime (Bedrock AgentCore, in VPC mode) signs its tool calls with."""
        sts = realm.client("sts", self.services["bedrock-agentcore.amazonaws.com"], self.endpoint)
        c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=3600)["Credentials"]
        return realm.Actor(role_arn.rsplit("/", 1)[-1], c["AccessKeyId"], c["SecretAccessKey"], realm.IP_AGENT,
                           realm.UA_AGENT, c["SessionToken"])

    def _remove_default_vpc(self) -> None:
        """Landing-zone baseline: no default VPC (it comes with open defaults)."""
        ec2 = self._direct("ec2", self.odin.access_key, self.odin.secret_key)
        for vpc in ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]:
            vid = vpc["VpcId"]
            for sn in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vid]}])["Subnets"]:
                ec2.delete_subnet(SubnetId=sn["SubnetId"])
            for igw in ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [vid]}])["InternetGateways"]:
                ec2.detach_internet_gateway(InternetGatewayId=igw["InternetGatewayId"], VpcId=vid)
                ec2.delete_internet_gateway(InternetGatewayId=igw["InternetGatewayId"])
            ec2.delete_vpc(VpcId=vid)

    def direct(self, service: str):
        """An admin client that bypasses Ratatoskr: for setting up "history"
        that happened before the audit trail existed."""
        return self._direct(service, self.odin.access_key, self.odin.secret_key)

    def _lookup_key(self, key_id: str) -> dict:
        """Who owns this access key? (Ratatoskr's view of CloudTrail's userIdentity.)"""
        try:
            iam = self._direct("iam", self.odin.access_key, self.odin.secret_key)
            user = iam.get_access_key_last_used(AccessKeyId=key_id)["UserName"]
            return {"userName": user, "arn": iam.get_user(UserName=user)["User"]["Arn"]}
        except ClientError:
            return {}

    def stop(self) -> None:
        if self.ratatoskr:
            self.ratatoskr.stop()
        if self.proc:
            if os.name == "nt":
                # A venv's python.exe is a launcher that runs the real interpreter as a
                # child; terminate() would only stop the launcher. Stop the whole tree.
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.proc.pid)], capture_output=True)
            else:
                self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=10)
        if self._log:
            self._log.close()

    def __enter__(self) -> "Yggdrasil":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()
