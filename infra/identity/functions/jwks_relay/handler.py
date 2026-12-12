"""Copies the user pool's public JWKS to S3 for the API.

Runs outside the VPC on an hourly schedule. The API runs in subnets with no
internet route and reads the copy through the VPC's S3 gateway endpoint.
Standard library and the boto3 that ships with the Lambda runtime only.
"""

import json
import os
import urllib.request

import boto3
from botocore.exceptions import ClientError

REGION = os.environ["AWS_REGION"]
POOL_ID = os.environ["USER_POOL_ID"]
BUCKET = os.environ["JWKS_BUCKET"]
BUCKET_OWNER = os.environ["JWKS_BUCKET_OWNER"]
OBJECT_KEY = "jwks.json"
SOURCE = f"https://cognito-idp.{REGION}.amazonaws.com/{POOL_ID}/.well-known/jwks.json"
MAX_BYTES = 64 * 1024

s3 = boto3.client("s3")


def _fetch() -> dict:
    # urllib verifies the certificate and host name by default.
    req = urllib.request.Request(SOURCE, headers={"User-Agent": "taskapp-jwks-relay"})
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 (fixed https URL)
        if resp.status != 200:
            raise RuntimeError(f"unexpected status {resp.status}")
        return json.loads(resp.read(MAX_BYTES))


def _clean(jwks: dict) -> list[dict]:
    """Keep only complete RSA signing keys; refuse an empty result."""
    keys = []
    for k in jwks.get("keys", []):
        if k.get("kty") == "RSA" and k.get("use", "sig") == "sig" and all(k.get(f) for f in ("kid", "n", "e")):
            keys.append({f: k[f] for f in ("kid", "kty", "alg", "use", "n", "e") if f in k})
    if not keys:
        raise RuntimeError("the user pool returned no usable signing keys")
    return sorted(keys, key=lambda k: k["kid"])


def _current() -> bytes | None:
    try:
        obj = s3.get_object(Bucket=BUCKET, Key=OBJECT_KEY, ExpectedBucketOwner=BUCKET_OWNER)
        return obj["Body"].read(MAX_BYTES)
    except ClientError as exc:
        # Without s3:ListBucket (deliberately not granted), a missing object
        # comes back as AccessDenied, not NoSuchKey. If access were really
        # denied, the put below fails loudly anyway.
        if exc.response["Error"]["Code"] in ("NoSuchKey", "AccessDenied"):
            return None
        raise


def handler(event, context):
    body = json.dumps({"keys": _clean(_fetch())}, sort_keys=True, separators=(",", ":")).encode()
    if body == _current():
        print(json.dumps({"result": "unchanged"}))
        return {"changed": False}
    s3.put_object(
        Bucket=BUCKET,
        Key=OBJECT_KEY,
        Body=body,
        ContentType="application/json",
        ExpectedBucketOwner=BUCKET_OWNER,
    )
    print(json.dumps({"result": "written", "keys": body.count(b'"kid"')}))
    return {"changed": True}
