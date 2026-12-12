"""Cognito signing keys read from S3 instead of the internet.

The API runs in subnets with no route to the internet, and a Cognito user pool
that has a sign-in domain can't be reached through a VPC endpoint. A relay
function outside the VPC copies the pool's public JWKS to a private bucket;
the API reads it through the VPC's S3 gateway endpoint.

Same interface as jwt.PyJWKClient (get_signing_key_from_jwt), so TokenVerifier
does not change.
"""

import json
import threading
import time
from collections.abc import Callable

import jwt

# How long a fetched key set is trusted before it's read again.
DEFAULT_LIFESPAN = 300
# Reads (including failed ones) happen at most this often, so a flood of
# tokens with random kids can't become a flood of S3 requests.
MIN_REFRESH_INTERVAL = 30
# If S3 stays unreachable, the last good keys are trusted for this long after
# they were loaded, then dropped: every request fails until a read succeeds.
# Long enough to ride out a short outage, short enough that a key Cognito has
# retired stops working the same day.
MAX_STALE = 2 * 3600
MAX_JWKS_BYTES = 64 * 1024


class S3JwksClient:
    def __init__(
        self,
        fetch: Callable[[], bytes],
        lifespan: int = DEFAULT_LIFESPAN,
        clock: Callable[[], float] = time.monotonic,
        max_stale: int = MAX_STALE,
    ):
        self._fetch = fetch
        self._lifespan = lifespan
        self._max_stale = max_stale
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, jwt.PyJWK] = {}
        self._loaded_at: float | None = None
        self._attempted_at: float | None = None

    @classmethod
    def from_bucket(cls, bucket: str, key: str, region: str, owner: str) -> "S3JwksClient":
        import boto3  # only needed in AWS, not in the tests

        s3 = boto3.client("s3", region_name=region)

        def fetch() -> bytes:
            # ExpectedBucketOwner: refuse to read if the bucket name ever
            # belongs to another account.
            obj = s3.get_object(Bucket=bucket, Key=key, ExpectedBucketOwner=owner)
            return obj["Body"].read(MAX_JWKS_BYTES)

        return cls(fetch)

    def _load(self) -> None:
        data = json.loads(self._fetch())
        keys = {}
        for jwk in data.get("keys", []):
            # Only RSA signing keys; anything else in the file is ignored.
            if jwk.get("kty") == "RSA" and jwk.get("use", "sig") == "sig" and jwk.get("kid"):
                keys[jwk["kid"]] = jwt.PyJWK(jwk, algorithm="RS256")
        if not keys:
            raise jwt.PyJWKClientError("no usable keys in the key set")
        self._keys = keys
        self._loaded_at = self._clock()

    def _due(self, now: float, kid: str) -> bool:
        if self._attempted_at is not None and now - self._attempted_at < MIN_REFRESH_INTERVAL:
            return False
        stale = self._loaded_at is None or now - self._loaded_at > self._lifespan
        return stale or kid not in self._keys

    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        kid = jwt.get_unverified_header(token).get("kid")
        if not kid:
            raise jwt.PyJWKClientError("token has no kid")
        with self._lock:
            now = self._clock()
            if self._due(now, kid):
                self._attempted_at = now
                try:
                    self._load()
                except Exception as exc:
                    # Keep the last good keys if S3 is briefly unreachable.
                    if not self._keys:
                        raise jwt.PyJWKClientError("could not load signing keys") from exc
            if self._loaded_at is None or now - self._loaded_at > self._max_stale:
                # Too old to trust: forget them, so nothing verifies until a
                # fresh read succeeds.
                self._keys = {}
                raise jwt.PyJWKClientError("signing keys are too old and could not be refreshed")
            key = self._keys.get(kid)
        if key is None:
            raise jwt.PyJWKClientError("unknown kid")
        return key
