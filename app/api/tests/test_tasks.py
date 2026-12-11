"""Users only ever see and change their own tasks: through the API, and in
the database itself even if the API forgot its WHERE clause."""

import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError

from tests.conftest import APP_PASSWORD


def test_create_and_list(client, as_user):
    r = client.post("/api/tasks", json={"title": "  write part 3  "}, headers=as_user("alice"))
    assert r.status_code == 201
    task = r.json()
    assert task["title"] == "write part 3"  # whitespace trimmed
    assert task["done"] is False
    listed = client.get("/api/tasks", headers=as_user("alice")).json()
    assert task["id"] in [t["id"] for t in listed]
    assert client.get("/api/tasks", headers=as_user("alice")).headers["cache-control"] == "no-store"


def test_other_users_cannot_see_update_or_delete(client, as_user):
    task = client.post("/api/tasks", json={"title": "alice only"}, headers=as_user("alice")).json()

    assert task["id"] not in [t["id"] for t in client.get("/api/tasks", headers=as_user("mallory")).json()]
    r = client.patch(f"/api/tasks/{task['id']}", json={"done": True}, headers=as_user("mallory"))
    assert r.status_code == 404
    assert client.delete(f"/api/tasks/{task['id']}", headers=as_user("mallory")).status_code == 404

    # Still there, still not done.
    mine = {t["id"]: t for t in client.get("/api/tasks", headers=as_user("alice")).json()}
    assert mine[task["id"]]["done"] is False


def test_update_and_delete_own(client, as_user):
    task = client.post("/api/tasks", json={"title": "temp"}, headers=as_user("bob")).json()
    r = client.patch(f"/api/tasks/{task['id']}", json={"done": True}, headers=as_user("bob"))
    assert r.status_code == 200 and r.json()["done"] is True
    assert client.delete(f"/api/tasks/{task['id']}", headers=as_user("bob")).status_code == 204
    assert client.delete(f"/api/tasks/{task['id']}", headers=as_user("bob")).status_code == 404


@pytest.mark.parametrize("body", [
    {"title": ""},
    {"title": "   "},
    {"title": "x" * 201},
    {"title": "ok", "owner_sub": "alice"},   # can't choose the owner
    {"title": "ok", "id": str(uuid.uuid4())},
])
def test_rejected_bodies(client, as_user, body):
    assert client.post("/api/tasks", json=body, headers=as_user("bob")).status_code == 422


def test_empty_patch(client, as_user):
    task = client.post("/api/tasks", json={"title": "t"}, headers=as_user("bob")).json()
    assert client.patch(f"/api/tasks/{task['id']}", json={}, headers=as_user("bob")).status_code == 422


# ---------- The database enforces isolation on its own ----------

@pytest.fixture
def app_engine(database):
    """A direct connection as the API's database role, skipping the API."""
    engine = create_engine(
        f"postgresql+psycopg://taskapp_app:{APP_PASSWORD}@{database['host']}:{database['port']}/{database['name']}"
    )
    yield engine
    engine.dispose()


def test_rls_no_user_set_sees_nothing(client, as_user, app_engine):
    client.post("/api/tasks", json={"title": "visible to alice"}, headers=as_user("alice"))
    with app_engine.begin() as c:
        assert c.execute(text("SELECT count(*) FROM tasks")).scalar() == 0


def test_rls_query_without_where_only_returns_own_rows(client, as_user, app_engine):
    client.post("/api/tasks", json={"title": "alice row"}, headers=as_user("alice"))
    with app_engine.begin() as c:
        c.execute(text("SELECT set_config('app.user_sub', 'mallory', true)"))
        owners = {r[0] for r in c.execute(text("SELECT owner_sub FROM tasks"))}
    assert owners <= {"mallory"}


def test_rls_blocks_writing_rows_for_someone_else(app_engine):
    with pytest.raises(DBAPIError, match="row-level security"):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.user_sub', 'mallory', true)"))
            c.execute(text("INSERT INTO tasks (owner_sub, title) VALUES ('alice', 'planted')"))


def test_rls_update_cannot_move_a_row_to_another_user(client, as_user, app_engine):
    task = client.post("/api/tasks", json={"title": "mine"}, headers=as_user("mallory")).json()
    with pytest.raises(DBAPIError, match="row-level security"):
        with app_engine.begin() as c:
            c.execute(text("SELECT set_config('app.user_sub', 'mallory', true)"))
            c.execute(text("UPDATE tasks SET owner_sub = 'alice' WHERE id = :id"), {"id": task["id"]})


@pytest.mark.parametrize("stmt", [
    "ALTER TABLE tasks DISABLE ROW LEVEL SECURITY",
    "ALTER TABLE tasks NO FORCE ROW LEVEL SECURITY",
    "DROP POLICY tasks_owner_only ON tasks",
    "DROP TABLE tasks",
])
def test_app_role_cannot_change_the_table(app_engine, stmt):
    with pytest.raises(ProgrammingError, match="must be owner"):
        with app_engine.begin() as c:
            c.execute(text(stmt))


def test_user_setting_does_not_leak_between_requests(app_engine):
    """set_config(..., true) lasts one transaction; a reused connection starts clean."""
    with app_engine.connect() as c:
        with c.begin():
            c.execute(text("SELECT set_config('app.user_sub', 'alice', true)"))
        with c.begin():
            assert c.execute(text("SELECT current_setting('app.user_sub', true)")).scalar() in (None, "")
