"""Ratatoskr's CloudTrail naming, and Mimir's restore (on in-process moto, no Terraform)."""

import boto3
from moto import mock_aws

from bifrost import mimir, realm
from bifrost.ratatoskr import describe_request, s3_event_name


def test_s3_requests_get_cloudtrail_event_names():
    h = {}
    assert s3_event_name("GET", None, None, {}, h) == "ListBuckets"
    assert s3_event_name("PUT", "b", None, {}, h) == "CreateBucket"
    assert s3_event_name("GET", "b", "k", {}, h) == "GetObject"
    assert s3_event_name("PUT", "b", "k", {}, {"x-amz-copy-source": "b/k"}) == "CopyObject"
    assert s3_event_name("PUT", "b", None, {"policy": ""}, h) == "PutBucketPolicy"
    assert s3_event_name("DELETE", "b", None, {"publicAccessBlock": ""}, h) == "DeleteBucketPublicAccessBlock"
    assert s3_event_name("GET", "b", None, {"versions": ""}, h) == "ListObjectVersions"


def test_secrets_never_reach_the_audit_log():
    auth = "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261201/ca-central-1/iam/aws4_request, SignedHeaders=x, Signature=y"
    body = b"Action=CreateLoginProfile&UserName=loki&Password=hunter2&Version=2010-05-08"
    req = describe_request("POST", "/", {"Authorization": auth}, body)
    assert req["eventName"] == "CreateLoginProfile"
    assert req["accessKeyId"] == "AKIAEXAMPLE"
    assert req["requestParameters"] == {"userName": "loki"}


@mock_aws
def test_mimir_undoes_ransomware_from_versions():
    s3 = boto3.client("s3", region_name=realm.REGION)
    bucket = "vault"
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": realm.REGION})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    ledger = {}
    for i in range(5):
        body = f"record {i}".encode()
        s3.put_object(Bucket=bucket, Key=f"app/{i}.json", Body=body)
        ledger[f"app/{i}.json"] = realm.sha256_bytes(body)
    for i in range(4):  # Loki encrypts 4 of 5, twice, and leaves a note
        s3.put_object(Bucket=bucket, Key=f"app/{i}.json", Body=b"LOKI-1")
        s3.put_object(Bucket=bucket, Key=f"app/{i}.json", Body=b"LOKI-2")
    s3.put_object(Bucket=bucket, Key="RANSOM.txt", Body=b"pay")

    result = mimir.restore(s3, ledger, bucket)

    assert result["all_verified"] and result["rpo_objects_lost"] == 0
    assert len(result["restored"]) == 4 and result["already_intact"] == ["app/4.json"]
    assert result["removed"] == ["RANSOM.txt"]
    keys = {o["Key"] for o in s3.list_objects_v2(Bucket=bucket)["Contents"]}
    assert keys == set(ledger)


@mock_aws
def test_without_versioning_the_data_is_gone():
    """Why TYR-S3-04 exists: no versioning means the overwrite is permanent."""
    s3 = boto3.client("s3", region_name=realm.REGION)
    s3.create_bucket(Bucket="plain", CreateBucketConfiguration={"LocationConstraint": realm.REGION})
    s3.put_object(Bucket="plain", Key="a", Body=b"data")
    ledger = {"a": realm.sha256_bytes(b"data")}
    s3.put_object(Bucket="plain", Key="a", Body=b"LOKI")
    result = mimir.restore(s3, ledger, "plain")
    assert result["lost"] == ["a"] and not result["all_verified"]
