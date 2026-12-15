"""Database access.

In AWS the API signs in to RDS with IAM authentication: each new connection
gets a 15-minute token from the task role, so no database password exists
anywhere. Every request runs in its own transaction that first sets
`app.user_sub`; PostgreSQL row-level security then only shows that user's rows.
"""

from contextlib import contextmanager
from collections.abc import Iterator

import boto3
from sqlalchemy import Connection, Engine, create_engine, event, text

from .config import Settings


#: Seconds to wait for a new connection. With IAM authentication RDS checks
#: each token through its authentication proxy, and the first check after a
#: while took 6 seconds on the live db.t4g.micro (the next took under one).
#: 5 seconds failed that first request; 15 leaves room without hanging long.
CONNECT_TIMEOUT = 15


def make_engine(settings: Settings) -> Engine:
    connect_args = {"sslmode": settings.db_sslmode, "connect_timeout": CONNECT_TIMEOUT}
    if settings.db_sslrootcert and settings.db_sslmode.startswith("verify"):
        connect_args["sslrootcert"] = settings.db_sslrootcert

    engine = create_engine(
        f"postgresql+psycopg://{settings.db_user}@{settings.db_host}:{settings.db_port}/{settings.db_name}",
        connect_args=connect_args,
        pool_size=5,
        max_overflow=5,
        # Tokens only matter when a connection opens, but RDS also ends idle
        # connections, so recycle well before that.
        pool_recycle=600,
        pool_pre_ping=True,
    )

    if settings.db_auth == "iam":
        rds = boto3.client("rds", region_name=settings.region)

        @event.listens_for(engine, "do_connect")
        def _iam_token(dialect, conn_rec, cargs, cparams):  # noqa: ANN001
            cparams["password"] = rds.generate_db_auth_token(
                DBHostname=settings.db_host, Port=settings.db_port, DBUsername=settings.db_user
            )
    else:
        @event.listens_for(engine, "do_connect")
        def _password(dialect, conn_rec, cargs, cparams):  # noqa: ANN001
            cparams["password"] = settings.db_password

    return engine


@contextmanager
def user_transaction(engine: Engine, user_sub: str) -> Iterator[Connection]:
    """A transaction scoped to one user. The setting ends with the transaction
    (is_local = true), so a pooled connection never carries it to the next request."""
    with engine.begin() as conn:
        conn.execute(text("SELECT set_config('app.user_sub', :sub, true)"), {"sub": user_sub})
        yield conn
