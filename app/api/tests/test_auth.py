"""Every way a token can be wrong must end in the same 401."""

import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def test_health_needs_no_token(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_no_token(client):
    r = client.get("/api/tasks")
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


def test_valid_token(client, as_user):
    assert client.get("/api/tasks", headers=as_user("user-a")).status_code == 200


@pytest.mark.parametrize(
    "case, overrides",
    [
        ("expired", {"exp_in": -120}),
        ("other user pool", {"iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OTHER"}),
        ("id token instead of access token", {"token_use": "id"}),
        ("another app client", {"client_id": "someone-elses-client"}),
        ("unknown signing key id", {"kid": "kid-unknown"}),
    ],
)
def test_rejected_tokens(client, make_token, case, overrides):
    r = client.get("/api/tasks", headers={"Authorization": f"Bearer {make_token(**overrides)}"})
    assert r.status_code == 401, case


def test_token_signed_by_another_key(client, make_token):
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    r = client.get("/api/tasks", headers={"Authorization": f"Bearer {make_token(key=attacker)}"})
    assert r.status_code == 401


def test_alg_none(client):
    now = int(time.time())
    token = jwt.encode(
        {"sub": "user-a", "token_use": "access", "client_id": "test-client-id",
         "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TESTPOOL", "iat": now, "exp": now + 300},
        key=None, algorithm="none", headers={"kid": "kid-1"},
    )
    assert client.get("/api/tasks", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_hs256_with_public_key_as_secret(client, signing_key):
    """The classic algorithm confusion attack: sign with HMAC using the public key."""
    public_pem = signing_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    now = int(time.time())
    claims = {"sub": "user-a", "token_use": "access", "client_id": "test-client-id",
              "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TESTPOOL", "iat": now, "exp": now + 300}
    header = jwt.utils.base64url_encode(b'{"alg":"HS256","typ":"JWT","kid":"kid-1"}')
    payload = jwt.utils.base64url_encode(json.dumps(claims).encode())
    sig = jwt.utils.base64url_encode(hmac.new(public_pem, header + b"." + payload, hashlib.sha256).digest())
    token = (header + b"." + payload + b"." + sig).decode()
    assert client.get("/api/tasks", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_wrong_scheme(client, make_token):
    assert client.get("/api/tasks", headers={"Authorization": f"Basic {make_token()}"}).status_code == 401


def test_no_docs_exposed(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
