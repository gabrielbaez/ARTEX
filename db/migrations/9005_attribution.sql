-- Who created a task and who last started it (fork migration series 9001+,
-- epic gabrielbaez/ARTEX#1, phase P6.2).
--
-- created_by_user_id and created_via are written once, when the task is
-- created, and never change. created_via says how the task came to exist:
--   user    a person created it (created_by_user_id is that person);
--   agent   an agent spawned it (created_by_user_id is the creator of the task
--           whose agent spawned it, which may be NULL);
--   trigger a trigger started the run that created it (no person);
--   legacy  the row is older than this migration: unknown, never guessed.
-- last_started_by_user_id and last_started_at record the last explicit human
-- start, resume, revive or retest-start. Automated transitions (queue
-- admission, reconcile, restart recovery, deadlines) leave them alone, and a
-- queued task keeps the person who asked for the start, not the moment a slot
-- opened.
--
-- A user is disabled, not deleted; if one is deleted anyway the reference
-- becomes NULL and the task stays. Idempotent: ADD COLUMN IF NOT EXISTS, and
-- the named CHECK is dropped and added again.

-- The columns are also created by schema.sql, which runs before any migration (CreateTask
-- writes them on every open, and users does not exist yet at that point); this file adds
-- what needs users: the references. Dropping and adding a constraint is the idempotent form.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS created_by_user_id BIGINT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS created_via TEXT NOT NULL DEFAULT 'legacy';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS last_started_by_user_id BIGINT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS last_started_at TIMESTAMPTZ;

ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_created_by_user_id_fkey;
ALTER TABLE tasks ADD CONSTRAINT tasks_created_by_user_id_fkey
    FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_last_started_by_user_id_fkey;
ALTER TABLE tasks ADD CONSTRAINT tasks_last_started_by_user_id_fkey
    FOREIGN KEY (last_started_by_user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_created_via_valid;
ALTER TABLE tasks ADD CONSTRAINT tasks_created_via_valid CHECK (created_via IN ('user', 'agent', 'trigger', 'legacy'));
