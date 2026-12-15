"""Applies the database migrations, then checks the result.

Terraform invokes this function during apply (infra/data/migrate.tf). It runs
in the private subnets and signs in as the RDS master user, with the password
RDS keeps in Secrets Manager. Then it:

1. Runs 000_roles.sql as the master user, on every run (it is idempotent):
   taskapp_owner owns the schema and cannot log in; taskapp_app is the API,
   signs in with IAM only and owns nothing.
2. Switches to taskapp_owner and applies each later file once, in name order,
   recording its SHA-256. A file that changed or vanished after it was
   applied stops the run: migrations are append-only.
3. Checks what the API relies on and returns a report with no secrets in it.
   A failed check fails the function, and with it the Terraform apply.

TLS is verify-full: the RDS certificate bundle ships in the package, and the
host name is checked.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
from pathlib import Path

HERE = Path(__file__).resolve().parent
SQL_DIR = HERE / "sql"
CA_BUNDLE = HERE / "rds-global-bundle.pem"
BOOTSTRAP = "000_roles.sql"
FILE_NAME = re.compile(r"^\d{3}_[a-z0-9_]+\.sql$")
PROBE_ROW = "00000000-0000-4000-8000-00000000f00d"  # only ever exists inside a rolled-back probe


def load_migrations(sql_dir: Path) -> list[tuple[str, str, str]]:
    """(name, sha256, text) for each file, in name order, bootstrap first."""
    files = []
    for path in sorted(sql_dir.glob("*.sql")):
        if not FILE_NAME.match(path.name):
            raise ValueError(f"unexpected migration file name: {path.name}")
        text = path.read_text(encoding="utf-8")
        files.append((path.name, hashlib.sha256(text.encode("utf-8")).hexdigest(), text))
    if not files or files[0][0] != BOOTSTRAP:
        raise ValueError(f"{BOOTSTRAP} must exist and sort first")
    return files


def migrate(con, sql_dir: Path) -> list[str]:
    """Runs the bootstrap file, then every file not applied yet. Returns the
    names applied in this run."""
    files = load_migrations(sql_dir)

    # Two transactions. The bootstrap (roles and grants) commits on its own;
    # then every pending file and its schema_migrations row commit together,
    # so one failing file leaves none of this run's files applied.
    con.run("BEGIN")
    con.run(files[0][2])
    con.run("COMMIT")

    applied = []
    con.run("BEGIN")
    try:
        con.run("SET LOCAL ROLE taskapp_owner")
        con.run("SET LOCAL search_path = public")
        con.run(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " name text PRIMARY KEY,"
            " sha256 text NOT NULL,"
            " applied_at timestamptz NOT NULL DEFAULT now())"
        )
        # Two runs at once would wait here rather than apply a file twice.
        con.run("LOCK TABLE schema_migrations IN EXCLUSIVE MODE")
        done = {name: digest for name, digest in con.run("SELECT name, sha256 FROM schema_migrations")}

        known = {name for name, _, _ in files}
        missing = sorted(set(done) - known)
        if missing:
            raise RuntimeError(f"applied migrations are missing from the package: {', '.join(missing)}")

        for name, digest, text in files[1:]:
            if name in done:
                if done[name] != digest:
                    raise RuntimeError(f"{name} changed after it was applied; add a new file instead")
                continue
            con.run(text)
            con.run("INSERT INTO schema_migrations (name, sha256) VALUES (:name, :digest)", name=name, digest=digest)
            applied.append(name)
        con.run("COMMIT")
    except Exception:
        con.run("ROLLBACK")
        raise
    return applied


def _one(con, sql: str, **params):
    return con.run(sql, **params)[0][0]


def probe_row_level_security(con) -> dict[str, bool]:
    """Tries the policy instead of trusting its name.

    As taskapp_app, the API's role, with the setting the API uses: user A
    writes a row, user B must not see, change or delete it, nobody may write
    a row in someone else's name, and A must still see it (a deny-all policy
    would pass the first checks). Everything runs in one transaction that is
    always rolled back, including the master's temporary right to switch to
    taskapp_app, so nothing is left behind.
    """
    user_a, user_b = "rls-probe-a", "rls-probe-b"
    names = (
        "a user cannot create a row in another user's name",
        "another user cannot see, change or delete the row",
        "a request with no user sees no rows",
        "the owner still sees and keeps the row",
        "the owner cannot hand the row to another user",
    )
    # Every check starts failed and only passes if its step ran and showed it.
    results = dict.fromkeys(names, False)

    def step(sql, **params):
        """Runs one statement; (rows, row count), or None if row-level security
        refused it. Any other error is not an answer and stops the check."""
        import pg8000.native

        con.run("SAVEPOINT probe")
        try:
            rows = con.run(sql, **params)
            count = con.row_count
        except pg8000.native.DatabaseError as error:
            con.run("ROLLBACK TO SAVEPOINT probe")
            detail = error.args[0] if error.args and isinstance(error.args[0], dict) else {}
            # 42501 with this message is PostgreSQL refusing a row under a policy.
            if detail.get("C") == "42501" and "row-level security" in detail.get("M", ""):
                return None
            raise
        con.run("RELEASE SAVEPOINT probe")
        return rows, count

    def as_user(sub):
        con.run("SELECT set_config('app.user_sub', :sub, true)", sub=sub)

    con.run("BEGIN")
    try:
        # The master created taskapp_app, so it holds ADMIN on it and may let
        # itself switch to it, for this transaction only.
        con.run("GRANT taskapp_app TO CURRENT_USER WITH INHERIT FALSE, SET TRUE")
        con.run("SET LOCAL ROLE taskapp_app")
        con.run("SET LOCAL search_path = public")

        as_user(user_a)
        # No RETURNING: it needs read access too, and a policy that blocks
        # reading must still let this probe get far enough to say so.
        if step("INSERT INTO tasks (id, owner_sub, title) VALUES (:id, :a, 'rls probe')", id=PROBE_ROW, a=user_a):
            results[names[0]] = step(
                "INSERT INTO tasks (owner_sub, title) VALUES (:b, 'rls probe')", b=user_b
            ) is None

            as_user(user_b)
            seen = step("SELECT count(*) FROM tasks WHERE id = :id", id=PROBE_ROW)
            updated = step("UPDATE tasks SET title = 'changed by b' WHERE id = :id", id=PROBE_ROW)
            deleted = step("DELETE FROM tasks WHERE id = :id", id=PROBE_ROW)
            results[names[1]] = (
                seen is not None and seen[0][0][0] == 0
                and (updated is None or updated[1] == 0)
                and (deleted is None or deleted[1] == 0)
            )

            as_user("")
            nobody = step("SELECT count(*) FROM tasks WHERE id = :id", id=PROBE_ROW)
            results[names[2]] = nobody is not None and nobody[0][0][0] == 0

            as_user(user_a)
            mine = step("SELECT title FROM tasks WHERE id = :id", id=PROBE_ROW)
            results[names[3]] = mine is not None and mine[0] == [["rls probe"]]
            results[names[4]] = step(
                "UPDATE tasks SET owner_sub = :b WHERE id = :id", b=user_b, id=PROBE_ROW
            ) is None
    finally:
        con.run("ROLLBACK")
    return results


def verify(con, require_tls: bool = True, plaintext_probe=None) -> dict:
    """Checks the database is set up the way the API and its tests assume.
    Raises if any check fails; returns the checks and a few facts."""
    role = {
        r[0]: {"super": r[1], "login": r[2], "bypassrls": r[3], "createrole": r[4], "createdb": r[5]}
        for r in con.run(
            "SELECT rolname, rolsuper, rolcanlogin, rolbypassrls, rolcreaterole, rolcreatedb"
            " FROM pg_roles WHERE rolname IN ('taskapp_owner', 'taskapp_app')"
        )
    }
    owner, app = role.get("taskapp_owner"), role.get("taskapp_app")
    table = con.run(
        "SELECT c.relrowsecurity, c.relforcerowsecurity, pg_get_userbyid(c.relowner)"
        " FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
        " WHERE n.nspname = 'public' AND c.relname = 'tasks' AND c.relkind = 'r'"
    )
    rls, forced, table_owner = table[0] if table else (False, False, None)

    def app_has(privilege: str) -> bool:
        return _one(con, "SELECT has_table_privilege('taskapp_app', 'public.tasks', :p)", p=privilege)

    checks = {
        "owner role exists and cannot log in": owner is not None and not owner["login"],
        "owner role is not superuser and cannot bypass RLS": owner is not None and not owner["super"] and not owner["bypassrls"],
        "app role exists and can log in": app is not None and app["login"],
        "app role is not superuser and cannot bypass RLS": app is not None and not app["super"] and not app["bypassrls"],
        "app role cannot create roles or databases": app is not None and not app["createrole"] and not app["createdb"],
        "app role signs in with IAM only (rds_iam)": _one(
            con,
            "SELECT EXISTS (SELECT FROM pg_roles WHERE rolname = 'rds_iam')"
            " AND pg_has_role('taskapp_app', 'rds_iam', 'MEMBER')",
        ),
        "app role owns nothing": _one(
            con,
            "SELECT (SELECT count(*) FROM pg_class WHERE relowner = 'taskapp_app'::regrole)"
            " + (SELECT count(*) FROM pg_namespace WHERE nspowner = 'taskapp_app'::regrole) = 0",
        ),
        "app role cannot create objects in public": not _one(
            con, "SELECT has_schema_privilege('taskapp_app', 'public', 'CREATE')"
        ),
        "tasks is owned by the owner role": table_owner == "taskapp_owner",
        "tasks has row-level security enabled": bool(rls),
        "tasks forces row-level security on its owner too": bool(forced),
        # Exactly one policy: another permissive policy would widen access
        # whatever tasks_owner_only says. What it actually allows is tried
        # below, by probe_row_level_security.
        "tasks has one policy, tasks_owner_only, for all commands": con.run(
            "SELECT policyname, permissive, cmd FROM pg_policies WHERE schemaname = 'public' AND tablename = 'tasks'"
        ) == [["tasks_owner_only", "PERMISSIVE", "ALL"]],
        "app role may select, insert, update, delete tasks": all(
            app_has(p) for p in ("SELECT", "INSERT", "UPDATE", "DELETE")
        ),
        "app role may not truncate, reference or trigger on tasks": not any(
            app_has(p) for p in ("TRUNCATE", "REFERENCES", "TRIGGER")
        ),
        "PUBLIC may not connect to the database": not _one(
            con,
            "SELECT EXISTS (SELECT FROM pg_database d, aclexplode(d.datacl) a"
            " WHERE d.datname = current_database() AND a.grantee = 0 AND a.privilege_type = 'CONNECT')",
        ),
    }

    checks.update(probe_row_level_security(con))

    facts = {"server_version": _one(con, "SHOW server_version")}
    if require_tls:
        tls = con.run("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
        checks["this session uses TLS 1.2 or later"] = bool(tls) and tls[0][0] and tls[0][1] in ("TLSv1.2", "TLSv1.3")
        # Proven by trying, not by reading a setting: rds.force_ssl isn't
        # visible to the master user (pg_settings has no row for it).
        refused = plaintext_probe() if plaintext_probe else False
        checks["the server refuses connections without TLS"] = refused
        facts["tls_version"] = tls[0][1] if tls else None

    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        # The facts hold no secrets and say what was seen.
        raise RuntimeError("database checks failed: " + "; ".join(failed) + " | seen: " + json.dumps(facts))
    return {"checks": {name: "pass" for name in checks}, **facts}


def plaintext_refused(host: str, port: int, database: str) -> bool:
    """True if the server refuses a connection without TLS for that reason.

    Signs in as a user that doesn't exist, with no password, so nothing
    secret is ever sent in the clear. With rds.force_ssl the server's
    pg_hba rules reject the connection before authentication, saying "no
    encryption". Any other answer (the role doesn't exist, a password
    request, a connection) means TLS isn't being enforced.
    """
    import pg8000.native

    try:
        pg8000.native.Connection(
            user="taskapp_tls_probe", host=host, port=port, database=database,
            ssl_context=False, timeout=10, application_name="taskapp-tls-probe",
        ).close()
    except pg8000.native.DatabaseError as error:
        detail = error.args[0] if error.args and isinstance(error.args[0], dict) else {}
        return detail.get("C") == "28000" and "no encryption" in detail.get("M", "")
    except Exception:  # noqa: BLE001
        # Anything else got past the TLS rule: a password request (pg8000
        # fails on it without one), a timeout, a dropped connection.
        return False
    return False


def _tls_context() -> ssl.SSLContext:
    # create_default_context verifies the certificate and the host name.
    # pg8000's own default would verify neither, so always pass this.
    ctx = ssl.create_default_context(cafile=str(CA_BUNDLE))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def handler(event, context):  # noqa: ARG001
    import boto3
    import pg8000.native

    secret = boto3.client("secretsmanager").get_secret_value(SecretId=os.environ["MASTER_SECRET_ARN"])
    credentials = json.loads(secret["SecretString"])
    con = pg8000.native.Connection(
        user=credentials["username"],
        password=credentials["password"],
        host=os.environ["DB_HOST"],
        port=int(os.environ["DB_PORT"]),
        database=os.environ["DB_NAME"],
        ssl_context=_tls_context(),
        timeout=30,
        application_name="taskapp-db-migrate",
    )
    del credentials, secret
    try:
        applied = migrate(con, SQL_DIR)
        report = verify(
            con,
            require_tls=True,
            plaintext_probe=lambda: plaintext_refused(
                os.environ["DB_HOST"], int(os.environ["DB_PORT"]), os.environ["DB_NAME"]
            ),
        )
    finally:
        con.close()
    report["applied_this_run"] = applied
    print(json.dumps(report))
    return report
