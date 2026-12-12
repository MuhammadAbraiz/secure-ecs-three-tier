"""Settings come from environment variables set in the ECS task definition."""

from dataclasses import dataclass
import os


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"missing required environment variable {name}")
    return value


@dataclass(frozen=True)
class Settings:
    region: str
    cognito_user_pool_id: str
    cognito_client_id: str
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    # "iam" in AWS: a 15-minute token from RDS, no stored password.
    # "password" only for local tests against a throwaway database.
    db_auth: str
    db_password: str | None
    db_sslmode: str
    db_sslrootcert: str | None
    # In AWS the signing keys come from S3 (see jwks_s3.py). Unset locally,
    # where the API fetches them from Cognito directly.
    jwks_bucket: str | None = None
    jwks_object_key: str = "jwks.json"
    jwks_bucket_owner: str | None = None

    @property
    def issuer(self) -> str:
        return f"https://cognito-idp.{self.region}.amazonaws.com/{self.cognito_user_pool_id}"


def load() -> Settings:
    db_auth = os.environ.get("DB_AUTH", "iam")
    jwks_bucket = os.environ.get("JWKS_BUCKET") or None
    if db_auth not in ("iam", "password"):
        raise RuntimeError("DB_AUTH must be 'iam' or 'password'")
    return Settings(
        region=_required("AWS_REGION"),
        cognito_user_pool_id=_required("COGNITO_USER_POOL_ID"),
        cognito_client_id=_required("COGNITO_CLIENT_ID"),
        db_host=_required("DB_HOST"),
        db_port=int(os.environ.get("DB_PORT", "5432")),
        db_name=_required("DB_NAME"),
        db_user=_required("DB_USER"),
        db_auth=db_auth,
        db_password=os.environ.get("DB_PASSWORD") if db_auth == "password" else None,
        # IAM auth only works over TLS, and verify-full also checks the host name.
        db_sslmode=os.environ.get("DB_SSLMODE", "verify-full"),
        db_sslrootcert=os.environ.get("DB_SSLROOTCERT", "/app/certs/rds-global-bundle.pem"),
        jwks_bucket=jwks_bucket,
        jwks_object_key=os.environ.get("JWKS_OBJECT_KEY", "jwks.json"),
        jwks_bucket_owner=_required("JWKS_BUCKET_OWNER") if jwks_bucket else None,
    )
