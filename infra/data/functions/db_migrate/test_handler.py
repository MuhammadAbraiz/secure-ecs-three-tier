"""Tests for the migration function against a throwaway PostgreSQL.

The cluster is set up the way RDS is: the master user is not a superuser,
can create roles, owns the database, and an rds_iam role exists. TLS checks
are RDS-only (rds.force_ssl), so verify() runs with require_tls=False here.

Run: pytest infra/data/functions/db_migrate (needs PostgreSQL 16+ binaries,
or TEST_PG_HOST/TEST_PG_PORT/TEST_PG_USER/TEST_PG_PASSWORD for a server).
"""

import os
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import pg8000.native
import pytest

import handler

REPO = Path(__file__).resolve().parents[4]
SQL = REPO / "app" / "api" / "sql"
MASTER_PASSWORD = "test-only-master"


def _pg_bin(name: str) -> str:
    for candidate in (shutil.which(name), *sorted(Path("/usr/lib/postgresql").glob(f"*/bin/{name}"), reverse=True)):
        if candidate:
            return str(candidate)
    pytest.skip(f"{name} not found")


@pytest.fixture(scope="module")
def server():
    if os.environ.get("TEST_PG_HOST"):
        yield {
            "host": os.environ["TEST_PG_HOST"], "port": int(os.environ.get("TEST_PG_PORT", "5432")),
            "user": os.environ.get("TEST_PG_USER", "postgres"), "password": os.environ.get("TEST_PG_PASSWORD", ""),
        }
        return
    data = tempfile.mkdtemp(prefix="pgmig-")
    subprocess.run([_pg_bin("initdb"), "-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8"],
                   check=True, capture_output=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([_pg_bin("postgres"), "-D", data, "-p", str(port), "-k", data, "-h", "127.0.0.1"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            pg8000.native.Connection("postgres", host="127.0.0.1", port=port).close()
            break
        except Exception:
            time.sleep(0.1)
    yield {"host": "127.0.0.1", "port": port, "user": "postgres", "password": None}
    proc.terminate()
    proc.wait(timeout=30)
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture()
def master(server):
    """A fresh database owned by an RDS-like master user, and a connection as it."""
    db = f"m_{uuid.uuid4().hex[:8]}"
    su = pg8000.native.Connection(server["user"], password=server["password"], host=server["host"], port=server["port"])
    for stmt in (
        "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'rds_iam') THEN CREATE ROLE rds_iam NOLOGIN; END IF; END $$",
        f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'master') THEN CREATE ROLE master LOGIN CREATEROLE CREATEDB PASSWORD '{MASTER_PASSWORD}'; END IF; END $$",
        "GRANT rds_iam TO master WITH ADMIN OPTION, INHERIT FALSE, SET FALSE",
        # In CI the API tests run first on the same server and create the two
        # roles as a superuser. On RDS the master creates them and so holds
        # ADMIN on them; give it the same here.
        "DO $$ DECLARE r text; BEGIN FOREACH r IN ARRAY ARRAY['taskapp_owner', 'taskapp_app'] LOOP"
        " IF EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN"
        " EXECUTE format('GRANT %I TO master WITH ADMIN OPTION, INHERIT FALSE, SET FALSE', r);"
        " END IF; END LOOP; END $$",
        f"CREATE DATABASE {db} OWNER master",
    ):
        su.run(stmt)
    su.close()
    con = pg8000.native.Connection("master", password=MASTER_PASSWORD, host=server["host"], port=server["port"], database=db)
    yield con, db
    con.close()
    su = pg8000.native.Connection(server["user"], password=server["password"], host=server["host"], port=server["port"])
    su.run(f"DROP DATABASE {db} WITH (FORCE)")
    su.close()


def test_applies_then_skips(master):
    con, _ = master
    assert handler.migrate(con, SQL) == ["001_schema.sql"]
    assert handler.migrate(con, SQL) == []
    report = handler.verify(con, require_tls=False)
    assert set(report["checks"].values()) == {"pass"}
    assert len(report["checks"]) == 20


def test_master_does_not_keep_owner_rights(master):
    con, _ = master
    handler.migrate(con, SQL)
    # SET TRUE, INHERIT FALSE: the master can switch to the owner, but
    # without switching it has no rights on the table.
    assert con.run("SELECT has_table_privilege('master', 'public.tasks', 'SELECT')")[0][0] is False


def _act_as_app(con):
    # Test only: the master created taskapp_app, so it holds ADMIN on it
    # and may let itself switch to it. Production never does this.
    con.run("GRANT taskapp_app TO CURRENT_USER WITH INHERIT FALSE, SET TRUE")


def test_app_role_cannot_change_schema_or_disable_rls(master):
    con, _ = master
    handler.migrate(con, SQL)
    _act_as_app(con)
    con.run("BEGIN")
    con.run("SET LOCAL ROLE taskapp_app")
    with pytest.raises(pg8000.native.DatabaseError):
        con.run("ALTER TABLE tasks DISABLE ROW LEVEL SECURITY")
    con.run("ROLLBACK")
    con.run("BEGIN")
    con.run("SET LOCAL ROLE taskapp_app")
    with pytest.raises(pg8000.native.DatabaseError):
        con.run("CREATE TABLE sneaky (id int)")
    con.run("ROLLBACK")


def test_rls_scopes_rows_to_the_user(master):
    con, _ = master
    handler.migrate(con, SQL)
    _act_as_app(con)
    con.run("BEGIN")
    con.run("SET LOCAL ROLE taskapp_app")
    con.run("SELECT set_config('app.user_sub', 'alice', true)")
    con.run("INSERT INTO tasks (owner_sub, title) VALUES ('alice', 'a')")
    with pytest.raises(pg8000.native.DatabaseError):
        con.run("INSERT INTO tasks (owner_sub, title) VALUES ('bob', 'b')")
    con.run("ROLLBACK")


def test_changed_file_stops_the_run(master, tmp_path):
    con, _ = master
    for f in SQL.glob("*.sql"):
        (tmp_path / f.name).write_text(f.read_text())
    handler.migrate(con, tmp_path)
    (tmp_path / "001_schema.sql").write_text((SQL / "001_schema.sql").read_text() + "\n-- edited\n")
    with pytest.raises(RuntimeError, match="changed after it was applied"):
        handler.migrate(con, tmp_path)


def test_new_file_applies_and_removed_file_stops(master, tmp_path):
    con, _ = master
    for f in SQL.glob("*.sql"):
        (tmp_path / f.name).write_text(f.read_text())
    handler.migrate(con, tmp_path)
    (tmp_path / "002_note.sql").write_text("COMMENT ON TABLE tasks IS 'one row per task';")
    assert handler.migrate(con, tmp_path) == ["002_note.sql"]
    (tmp_path / "002_note.sql").unlink()
    with pytest.raises(RuntimeError, match="missing from the package"):
        handler.migrate(con, tmp_path)


def test_failed_file_leaves_nothing_behind(master, tmp_path):
    con, _ = master
    for f in SQL.glob("*.sql"):
        (tmp_path / f.name).write_text(f.read_text())
    (tmp_path / "002_broken.sql").write_text("CREATE TABLE half (id int); SELECT * FROM no_such_table;")
    with pytest.raises(pg8000.native.DatabaseError):
        handler.migrate(con, tmp_path)
    # 001 and 002 ran in the same transaction, so neither was recorded.
    assert con.run("SELECT to_regclass('public.half'), to_regclass('public.tasks')")[0] == [None, None]


def test_bad_file_names_are_refused(tmp_path):
    (tmp_path / "000_roles.sql").write_text("SELECT 1;")
    (tmp_path / "1-oops.sql").write_text("SELECT 1;")
    with pytest.raises(ValueError, match="unexpected migration file name"):
        handler.load_migrations(tmp_path)


def test_bootstrap_must_come_first(tmp_path):
    (tmp_path / "001_schema.sql").write_text("SELECT 1;")
    with pytest.raises(ValueError, match="must exist and sort first"):
        handler.load_migrations(tmp_path)


def test_verify_fails_if_rls_is_off(master):
    con, _ = master
    handler.migrate(con, SQL)
    con.run("BEGIN")
    con.run("SET LOCAL ROLE taskapp_owner")
    con.run("ALTER TABLE tasks NO FORCE ROW LEVEL SECURITY")
    con.run("COMMIT")
    with pytest.raises(RuntimeError, match="forces row-level security"):
        handler.verify(con, require_tls=False)


def test_tls_context_verifies_host_and_certificate(tmp_path, monkeypatch):
    import ssl
    # Any PEM bundle works for the shape of the context.
    monkeypatch.setattr(handler, "CA_BUNDLE", Path(ssl.get_default_verify_paths().cafile or "/etc/ssl/certs/ca-certificates.crt"))
    ctx = handler._tls_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


def test_tls_checks_fail_cleanly_without_tls(master):
    # This test server has no TLS and no rds.force_ssl: both TLS checks must
    # fail as checks (not crash), so the report names them.
    con, _ = master
    handler.migrate(con, SQL)
    with pytest.raises(RuntimeError) as failed:
        handler.verify(con, require_tls=True, plaintext_probe=lambda: False)
    assert "this session uses TLS 1.2 or later" in str(failed.value)
    assert "the server refuses connections without TLS" in str(failed.value)


def test_plaintext_probe_reports_acceptance(server, master):
    # The test server accepts connections without TLS: the probe must say
    # so (here the server answers that the role doesn't exist).
    _, db = master
    assert handler.plaintext_refused(server["host"], server["port"], db) is False


def test_plaintext_probe_recognises_the_rds_refusal(monkeypatch):
    # What RDS answers with rds.force_ssl = 1 (pg_hba, before authentication).
    def refuse(**_):
        raise pg8000.native.DatabaseError({
            "S": "FATAL", "C": "28000",
            "M": 'no pg_hba.conf entry for host "10.20.10.5", user "taskapp_tls_probe", database "taskapp", no encryption',
        })
    monkeypatch.setattr(pg8000.native, "Connection", refuse)
    assert handler.plaintext_refused("db.example.internal", 5432, "taskapp") is True


def _replace_policy(con, *statements):
    con.run("BEGIN")
    con.run("SET LOCAL ROLE taskapp_owner")
    for statement in statements:
        con.run(statement)
    con.run("COMMIT")


def test_verify_fails_if_a_second_policy_opens_the_table(master):
    con, _ = master
    handler.migrate(con, SQL)
    _replace_policy(con, "CREATE POLICY everyone ON tasks USING (true) WITH CHECK (true)")
    with pytest.raises(RuntimeError, match="one policy"):
        handler.verify(con, require_tls=False)


def test_verify_tries_the_policy_not_just_its_name(master):
    con, _ = master
    handler.migrate(con, SQL)
    # Same name, nothing behind it: every user sees every row.
    _replace_policy(
        con,
        "DROP POLICY tasks_owner_only ON tasks",
        "CREATE POLICY tasks_owner_only ON tasks USING (true) WITH CHECK (true)",
    )
    with pytest.raises(RuntimeError, match="another user cannot see, change or delete the row"):
        handler.verify(con, require_tls=False)


def test_verify_fails_on_a_deny_all_policy(master):
    con, _ = master
    handler.migrate(con, SQL)
    # Locks every user out: the "other user" checks pass, the owner check doesn't.
    _replace_policy(
        con,
        "DROP POLICY tasks_owner_only ON tasks",
        "CREATE POLICY tasks_owner_only ON tasks USING (false) WITH CHECK (true)",
    )
    with pytest.raises(RuntimeError, match="the owner still sees and keeps the row"):
        handler.verify(con, require_tls=False)


def test_verify_fails_if_owners_can_give_rows_away(master):
    con, _ = master
    handler.migrate(con, SQL)
    _replace_policy(
        con,
        "DROP POLICY tasks_owner_only ON tasks",
        "CREATE POLICY tasks_owner_only ON tasks"
        " USING (owner_sub = current_setting('app.user_sub', true)) WITH CHECK (true)",
    )
    with pytest.raises(RuntimeError, match="another user's name"):
        handler.verify(con, require_tls=False)


def test_a_refusal_for_another_reason_does_not_count(master):
    con, _ = master
    handler.migrate(con, SQL)
    # The policy lets owners write rows in anyone's name. A constraint blocks
    # the probe's second user for a different reason; that must not pass.
    _replace_policy(
        con,
        "DROP POLICY tasks_owner_only ON tasks",
        "CREATE POLICY tasks_owner_only ON tasks"
        " USING (owner_sub = current_setting('app.user_sub', true)) WITH CHECK (true)",
        "ALTER TABLE tasks ADD CONSTRAINT no_probe_b CHECK (owner_sub <> 'rls-probe-b')",
    )
    with pytest.raises(pg8000.native.DatabaseError, match="no_probe_b"):
        handler.verify(con, require_tls=False)


def test_the_probe_leaves_nothing_behind(master):
    con, _ = master
    handler.migrate(con, SQL)
    # Roles are shared by the whole test server and another test grants the
    # switch on purpose, so compare before and after.
    switch = ("SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid"
              " WHERE r.rolname = 'taskapp_app' AND m.member = 'master'::regrole AND m.set_option")
    before = con.run(switch)[0][0]
    handler.verify(con, require_tls=False)
    assert con.run(switch)[0][0] == before
    con.run("BEGIN")
    con.run("SET LOCAL ROLE taskapp_owner")
    con.run("ALTER TABLE tasks NO FORCE ROW LEVEL SECURITY")
    remaining = con.run("SELECT count(*) FROM tasks")[0][0]
    con.run("ROLLBACK")
    assert remaining == 0
