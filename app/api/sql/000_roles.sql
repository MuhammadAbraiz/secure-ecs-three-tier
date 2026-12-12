-- Run by the migration function as the RDS master user, before every other
-- file and on every deploy, so it must stay idempotent. Later files run as
-- taskapp_owner (infra/data/functions/db_migrate/handler.py).
--
--   taskapp_owner  owns the schema objects. Cannot log in.
--   taskapp_app    the API. Signs in with IAM only, owns nothing, reads and
--                  writes rows through row-level security (001_schema.sql).
--
-- SUPERUSER, BYPASSRLS and REPLICATION stay at their defaults (off): on RDS
-- only rdsadmin may set them. The function checks all three afterwards.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'taskapp_owner') THEN
        CREATE ROLE taskapp_owner NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'taskapp_app') THEN
        CREATE ROLE taskapp_app LOGIN;
    END IF;
END
$$;

ALTER ROLE taskapp_owner NOLOGIN NOCREATEDB NOCREATEROLE;
-- Two API tasks during a blue/green deploy, 10 connections each at most.
ALTER ROLE taskapp_app LOGIN NOCREATEDB NOCREATEROLE CONNECTION LIMIT 20;

-- With rds_iam, RDS accepts only IAM tokens for this user, never a password.
GRANT rds_iam TO taskapp_app;

-- The master user may switch to taskapp_owner to run migrations, without
-- holding its rights the rest of the time (PostgreSQL 16+ grant options).
GRANT taskapp_owner TO CURRENT_USER WITH INHERIT FALSE, SET TRUE;

-- Nobody connects to this database unless granted here.
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO taskapp_app', current_database());
END
$$;

-- PostgreSQL 15+ already denies CREATE on public to PUBLIC; said here so it
-- holds whatever the defaults. Only the owner role creates objects.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO taskapp_owner;
GRANT USAGE ON SCHEMA public TO taskapp_app;
