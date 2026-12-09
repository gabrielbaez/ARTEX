-- Who did each human action in a task's activity history (fork migration series
-- 9001+, epic gabrielbaez/ARTEX#1, phase P6.2).
--
-- actor_kind says what wrote the row:
--   human      a person did it: actor_user_id is that user and actor_name a snapshot
--              of their name, so the row still names them after the account is gone;
--   automated  the system did it (engine, scheduler, agents): no actor;
--   legacy     the row is older than this migration: unknown, never guessed.
-- Rows that exist when the column is added are legacy; the column default is then
-- switched to automated, so every writer that does not name a person writes an
-- automated row.
--
-- The columns are also created by schema.sql, which runs before any migration (the
-- activity writer uses them on every open, and users does not exist yet at that
-- point); this file adds what needs users: the reference. activity is the largest
-- table, so both constraints are added NOT VALID and validated afterwards, which
-- does not block writers. Idempotent: ADD COLUMN IF NOT EXISTS, and each named
-- constraint is dropped and added again.

ALTER TABLE activity ADD COLUMN IF NOT EXISTS actor_user_id BIGINT;
ALTER TABLE activity ADD COLUMN IF NOT EXISTS actor_name TEXT;
ALTER TABLE activity ADD COLUMN IF NOT EXISTS actor_kind TEXT NOT NULL DEFAULT 'legacy';
ALTER TABLE activity ALTER COLUMN actor_kind SET DEFAULT 'automated';

ALTER TABLE activity DROP CONSTRAINT IF EXISTS activity_actor_user_id_fkey;
ALTER TABLE activity ADD CONSTRAINT activity_actor_user_id_fkey
    FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE SET NULL NOT VALID;
ALTER TABLE activity VALIDATE CONSTRAINT activity_actor_user_id_fkey;

ALTER TABLE activity DROP CONSTRAINT IF EXISTS activity_actor_kind_valid;
ALTER TABLE activity ADD CONSTRAINT activity_actor_kind_valid
    CHECK (actor_kind IN ('human', 'automated', 'legacy')) NOT VALID;
ALTER TABLE activity VALIDATE CONSTRAINT activity_actor_kind_valid;

-- Only the few human rows carry an actor, and deleting a user (ON DELETE SET NULL)
-- must find them without reading the whole table.
CREATE INDEX IF NOT EXISTS idx_act_actor ON activity(actor_user_id) WHERE actor_user_id IS NOT NULL;
