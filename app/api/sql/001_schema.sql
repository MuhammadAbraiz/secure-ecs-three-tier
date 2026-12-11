-- Applied once by the migration role (taskapp_owner), never by the API.
-- The API connects as taskapp_app, which can read and write rows but owns
-- nothing, so it can't change the table or switch row-level security off.

CREATE TABLE IF NOT EXISTS tasks (
    id          uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_sub   text        NOT NULL,
    title       text        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    done        boolean     NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS tasks_owner_created ON tasks (owner_sub, created_at DESC);

ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;
-- Without FORCE, the table owner would bypass the policy.
ALTER TABLE tasks FORCE ROW LEVEL SECURITY;

-- current_setting(..., true) returns NULL when the setting is missing, and
-- NULL never equals anything: a request that forgot to set the user sees no
-- rows and can write none.
DROP POLICY IF EXISTS tasks_owner_only ON tasks;
CREATE POLICY tasks_owner_only ON tasks
    USING (owner_sub = current_setting('app.user_sub', true))
    WITH CHECK (owner_sub = current_setting('app.user_sub', true));

REVOKE ALL ON tasks FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON tasks TO taskapp_app;
