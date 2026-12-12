"""The S3 key source: caching, refresh limits and what it refuses to load."""

import json

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from taskapi.jwks_s3 import MAX_STALE, MIN_REFRESH_INTERVAL, S3JwksClient


def _rsa_jwk(kid):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    public.update(kid=kid, use="sig", alg="RS256")
    return private, public


def _token(private, kid):
    return jwt.encode({"sub": "u"}, private, algorithm="RS256", headers={"kid": kid})


class Fetcher:
    def __init__(self, *keys):
        self.keys, self.calls, self.fail = list(keys), 0, False

    def __call__(self):
        self.calls += 1
        if self.fail:
            raise ConnectionError("s3 unreachable")
        return json.dumps({"keys": self.keys}).encode()


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_returns_the_key_for_a_known_kid():
    private, public = _rsa_jwk("k1")
    client = S3JwksClient(Fetcher(public), clock=Clock())
    key = client.get_signing_key_from_jwt(_token(private, "k1"))
    assert jwt.decode(_token(private, "k1"), key.key, algorithms=["RS256"])["sub"] == "u"


def test_caches_between_requests():
    private, public = _rsa_jwk("k1")
    fetch = Fetcher(public)
    client = S3JwksClient(fetch, clock=Clock())
    for _ in range(5):
        client.get_signing_key_from_jwt(_token(private, "k1"))
    assert fetch.calls == 1


def test_unknown_kid_refreshes_at_most_once_per_interval():
    private, public = _rsa_jwk("k1")
    other, _ = _rsa_jwk("k2")
    fetch, clock = Fetcher(public), Clock()
    client = S3JwksClient(fetch, clock=clock)
    client.get_signing_key_from_jwt(_token(private, "k1"))
    for _ in range(10):
        with pytest.raises(jwt.PyJWKClientError):
            client.get_signing_key_from_jwt(_token(other, "k2"))
    assert fetch.calls == 1
    clock.now += MIN_REFRESH_INTERVAL + 1
    with pytest.raises(jwt.PyJWKClientError):
        client.get_signing_key_from_jwt(_token(other, "k2"))
    assert fetch.calls == 2


def test_picks_up_a_rotated_key():
    old, old_pub = _rsa_jwk("old")
    new, new_pub = _rsa_jwk("new")
    fetch, clock = Fetcher(old_pub), Clock()
    client = S3JwksClient(fetch, clock=clock)
    client.get_signing_key_from_jwt(_token(old, "old"))
    fetch.keys = [old_pub, new_pub]
    clock.now += MIN_REFRESH_INTERVAL + 1
    assert client.get_signing_key_from_jwt(_token(new, "new"))


def test_keeps_last_good_keys_when_s3_fails():
    private, public = _rsa_jwk("k1")
    fetch, clock = Fetcher(public), Clock()
    client = S3JwksClient(fetch, lifespan=60, clock=clock)
    client.get_signing_key_from_jwt(_token(private, "k1"))
    fetch.fail = True
    clock.now += 120
    assert client.get_signing_key_from_jwt(_token(private, "k1"))


def test_drops_last_good_keys_once_they_are_too_old():
    private, public = _rsa_jwk("k1")
    fetch, clock = Fetcher(public), Clock()
    client = S3JwksClient(fetch, clock=clock)
    client.get_signing_key_from_jwt(_token(private, "k1"))
    fetch.fail = True
    clock.now += MAX_STALE - 60
    client.get_signing_key_from_jwt(_token(private, "k1"))  # still within the limit
    clock.now += 120
    with pytest.raises(jwt.PyJWKClientError, match="too old"):
        client.get_signing_key_from_jwt(_token(private, "k1"))
    # Forgotten, not just refused once: the next request fails too, until S3 answers.
    clock.now += MIN_REFRESH_INTERVAL + 1
    with pytest.raises(jwt.PyJWKClientError):
        client.get_signing_key_from_jwt(_token(private, "k1"))
    fetch.fail = False
    clock.now += MIN_REFRESH_INTERVAL + 1
    client.get_signing_key_from_jwt(_token(private, "k1"))


def test_fails_closed_when_nothing_was_ever_loaded():
    private, public = _rsa_jwk("k1")
    fetch = Fetcher(public)
    fetch.fail = True
    client = S3JwksClient(fetch, clock=Clock())
    with pytest.raises(jwt.PyJWKClientError):
        client.get_signing_key_from_jwt(_token(private, "k1"))


def test_ignores_non_rsa_and_encryption_keys():
    private, public = _rsa_jwk("k1")
    enc = dict(public, kid="k1", use="enc")
    oct_key = {"kty": "oct", "kid": "k1", "k": "c2VjcmV0"}
    client = S3JwksClient(Fetcher(enc, oct_key), clock=Clock())
    with pytest.raises(jwt.PyJWKClientError):
        client.get_signing_key_from_jwt(_token(private, "k1"))


def test_token_without_kid_is_refused():
    private, public = _rsa_jwk("k1")
    client = S3JwksClient(Fetcher(public), clock=Clock())
    token = jwt.encode({"sub": "u"}, private, algorithm="RS256")
    with pytest.raises(jwt.PyJWKClientError):
        client.get_signing_key_from_jwt(token)
