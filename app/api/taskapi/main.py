"""Task API: each signed-in user can list, add, update and delete their own tasks."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import FastAPI, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy import Engine, text

from . import config
from .auth import CurrentUser, TokenVerifier, User
from .jwks_s3 import S3JwksClient
from .db import make_engine, user_transaction

Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class TaskIn(BaseModel):
    # Unknown fields are rejected, so a client can't send owner_sub or id.
    model_config = ConfigDict(extra="forbid")
    title: Title


class TaskPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: Title | None = None
    done: bool | None = None


class TaskOut(BaseModel):
    id: UUID
    title: str
    done: bool
    created_at: datetime
    updated_at: datetime


COLUMNS = "id, title, done, created_at, updated_at"


def _verifier(settings: config.Settings) -> TokenVerifier:
    jwks = None
    if settings.jwks_bucket:
        jwks = S3JwksClient.from_bucket(
            settings.jwks_bucket, settings.jwks_object_key, settings.region, settings.jwks_bucket_owner
        )
    return TokenVerifier(settings.issuer, settings.cognito_client_id, jwks)


def create_app(
    settings: config.Settings | None = None,
    verifier: TokenVerifier | None = None,
    engine: Engine | None = None,
) -> FastAPI:
    settings = settings or config.load()
    # No interactive docs or schema in production: nothing to browse.
    app = FastAPI(title="taskapi", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.verifier = verifier or _verifier(settings)
    db = engine or make_engine(settings)

    @app.middleware("http")
    async def no_store(request, call_next):  # noqa: ANN001
        response = await call_next(request)
        # Task lists are per-user; no proxy or browser cache may keep them.
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    # Liveness only. It does not touch the database, so a database outage
    # doesn't make ECS replace healthy containers in a loop.
    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/tasks", response_model=list[TaskOut])
    def list_tasks(user: User = CurrentUser) -> list[dict]:
        with user_transaction(db, user.sub) as conn:
            rows = conn.execute(
                text(f"SELECT {COLUMNS} FROM tasks WHERE owner_sub = :sub ORDER BY created_at DESC LIMIT 200"),
                {"sub": user.sub},
            )
            return [dict(r._mapping) for r in rows]

    @app.post("/api/tasks", response_model=TaskOut, status_code=status.HTTP_201_CREATED)
    def create_task(body: TaskIn, user: User = CurrentUser) -> dict:
        with user_transaction(db, user.sub) as conn:
            row = conn.execute(
                text(f"INSERT INTO tasks (owner_sub, title) VALUES (:sub, :title) RETURNING {COLUMNS}"),
                {"sub": user.sub, "title": body.title},
            ).one()
            return dict(row._mapping)

    @app.patch("/api/tasks/{task_id}", response_model=TaskOut)
    def update_task(task_id: UUID, body: TaskPatch, user: User = CurrentUser) -> dict:
        changes = body.model_dump(exclude_none=True)
        if not changes:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "nothing to update")
        # Column names come from the model, never from the request.
        assignments = ", ".join(f"{name} = :{name}" for name in changes)
        with user_transaction(db, user.sub) as conn:
            row = conn.execute(
                text(
                    f"UPDATE tasks SET {assignments}, updated_at = now() "
                    f"WHERE id = :id AND owner_sub = :sub RETURNING {COLUMNS}"
                ),
                {**changes, "id": task_id, "sub": user.sub},
            ).one_or_none()
        if row is None:
            # Someone else's task and a missing task look the same.
            raise HTTPException(status.HTTP_404_NOT_FOUND, "task not found")
        return dict(row._mapping)

    @app.delete("/api/tasks/{task_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_task(task_id: UUID, user: User = CurrentUser) -> Response:
        with user_transaction(db, user.sub) as conn:
            result = conn.execute(
                text("DELETE FROM tasks WHERE id = :id AND owner_sub = :sub"),
                {"id": task_id, "sub": user.sub},
            )
        if result.rowcount == 0:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "task not found")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return app
