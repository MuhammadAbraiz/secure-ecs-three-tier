"""Test fixtures: a throwaway PostgreSQL cluster with the real schema, and
tokens signed by a local RSA key that stands in for Cognito's."""

import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from taskapi.auth import TokenVerifier
from taskapi.config import Settings
from taskapi.main import create_app

REGION = "us-east-1"
POOL = "us-east-1_TESTPOOL"
CLIENT = "test-client-id"
ISSUER = f"https://cognito-idp.{REGION}.amazonaws.com/{POOL}"
APP_PASSWORD = "local-test-only"
SCHEMA = Path(__file__).resolve().parents[1] / "sql" / "001_schema.sql"


def _pg_bin(name: str) -> str:
    for candidate in (shutil.which(name), *Path("/usr/lib/postgresql").glob(f"*/bin/{name}")):
        if candidate:
            return str(candidate)
    pytest.skip(f"{name} not found")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def postgres():
    """Starts PostgreSQL, or uses TEST_PG_HOST/TEST_PG_PORT (a CI service container)."""
    if os.environ.get("TEST_PG_HOST"):
        yield {"host": os.environ["TEST_PG_HOST"], "port": int(os.environ.get("TEST_PG_PORT", "5432")),
               "admin": os.environ.get("TEST_PG_USER", "postgres"), "admin_password": os.environ.get("TEST_PG_PASSWORD", "")}
        return
    data = tempfile.mkdtemp(prefix="pg-")
    port = _free_port()
    subprocess.run([_pg_bin("initdb"), "-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8"],
                   check=True, capture_output=True)
    proc = subprocess.Popen([_pg_bin("postgres"), "-D", data, "-p", str(port), "-k", data, "-h", "127.0.0.1"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield {"host": "127.0.0.1", "port": port, "admin": "postgres", "admin_password": ""}
    # SIGINT is PostgreSQL's fast shutdown. SIGTERM (smart) would wait for the
    # app's pooled connections to close and hang the test run.
    proc.send_signal(signal.SIGINT)
    proc.wait(timeout=30)
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="session")
def database(postgres):
    """Creates the database and the two roles the way production will:
    taskapp_owner owns the table, taskapp_app only reads and writes rows."""
    name = f"t_{uuid.uuid4().hex[:8]}"
    admin_url = f"postgresql+psycopg://{postgres['admin']}:{postgres['admin_password']}@{postgres['host']}:{postgres['port']}"
    admin = create_engine(f"{admin_url}/postgres", isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        for stmt in (
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='taskapp_owner') THEN CREATE ROLE taskapp_owner NOLOGIN; END IF; END $$",
            f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='taskapp_app') THEN CREATE ROLE taskapp_app LOGIN PASSWORD '{APP_PASSWORD}'; END IF; END $$",
            f"CREATE DATABASE {name} OWNER taskapp_owner",
        ):
            c.execute(text(stmt))
    db_admin = create_engine(f"{admin_url}/{name}", isolation_level="AUTOCOMMIT")
    with db_admin.connect() as c:
        c.execute(text("SET ROLE taskapp_owner"))
        c.exec_driver_sql(SCHEMA.read_text())
    db_admin.dispose()
    yield {**postgres, "name": name}


@pytest.fixture(scope="session")
def settings(database) -> Settings:
    return Settings(
        region=REGION, cognito_user_pool_id=POOL, cognito_client_id=CLIENT,
        db_host=database["host"], db_port=database["port"], db_name=database["name"],
        db_user="taskapp_app", db_auth="password", db_password=APP_PASSWORD,
        db_sslmode="disable", db_sslrootcert=None,
    )


class _StaticJWKS:
    """Stands in for PyJWKClient: one known key id, anything else is unknown."""

    def __init__(self, kid: str, public_key):
        self.kid, self.public_key = kid, public_key

    def get_signing_key_from_jwt(self, token: str):
        kid = jwt.get_unverified_header(token).get("kid")
        if kid != self.kid:
            raise jwt.PyJWKClientError("unknown kid")
        return type("Key", (), {"key": self.public_key})()


@pytest.fixture(scope="session")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def client(settings, signing_key):
    verifier = TokenVerifier(ISSUER, CLIENT, jwks_client=_StaticJWKS("kid-1", signing_key.public_key()))
    return TestClient(create_app(settings, verifier=verifier))


@pytest.fixture(scope="session")
def make_token(signing_key):
    def _make(sub="user-a", *, token_use="access", client_id=CLIENT, iss=ISSUER, exp_in=300, kid="kid-1", key=None, alg="RS256"):
        now = int(time.time())
        claims = {"sub": sub, "token_use": token_use, "client_id": client_id, "iss": iss,
                  "iat": now, "exp": now + exp_in}
        return jwt.encode(claims, key or signing_key, algorithm=alg, headers={"kid": kid})
    return _make


@pytest.fixture
def as_user(make_token):
    def _headers(sub: str) -> dict:
        return {"Authorization": f"Bearer {make_token(sub)}"}
    return _headers
