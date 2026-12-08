-- Identity audit log (fork migration series 9001+, epic gabrielbaez/ARTEX#1,
-- phase P4a).
--
-- One row per identity event: sign-ins and sign-outs, session revocations,
-- user status changes and, in later phases, provider configuration and
-- activation. Rows are append-only in the database itself (the trigger below),
-- not only by convention of the code that writes them.
--
-- The user ids are references that become NULL when a user is deleted; the
-- *_username columns are snapshots taken when the event was written, so a row
-- stays readable after that. A snapshot of text the client typed (a failed
-- sign-in's username) is cleaned and cut by the writer (db.AppendAudit).
--
-- Never put a secret, an authorization code, a state, a nonce, a token or a
-- raw callback query in reason or detail: reason is a fixed code, detail holds
-- only non-secret fields.
--
-- Idempotent (IF NOT EXISTS, CREATE OR REPLACE, the trigger is dropped and
-- created again), so running the file again over existing objects changes
-- nothing. Every CHECK constraint is named.

CREATE TABLE IF NOT EXISTS identity_audit_log (
    id               BIGSERIAL PRIMARY KEY,
    -- Server time (a UTC instant); never supplied by a client.
    at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    event            TEXT NOT NULL
                     CONSTRAINT identity_audit_log_event_nonblank CHECK (btrim(event) <> ''),
    outcome          TEXT NOT NULL
                     CONSTRAINT identity_audit_log_outcome_valid CHECK (outcome IN ('success', 'failure')),
    actor_user_id    BIGINT REFERENCES users(id) ON DELETE SET NULL,
    actor_username   TEXT NOT NULL DEFAULT '',
    subject_user_id  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    subject_username TEXT NOT NULL DEFAULT '',
    client_ip        TEXT NOT NULL DEFAULT '',
    -- A fixed code (bad_credentials, disabled, ...), never text that came from
    -- a client or an identity provider.
    reason           TEXT NOT NULL DEFAULT '',
    detail           JSONB NOT NULL DEFAULT '{}'
                     CONSTRAINT identity_audit_log_detail_object CHECK (jsonb_typeof(detail) = 'object')
);

CREATE INDEX IF NOT EXISTS idx_identity_audit_log_at ON identity_audit_log (at DESC, id DESC);

-- Append-only: every DELETE and every UPDATE is refused, and so is TRUNCATE.
-- The one UPDATE that passes is the one the foreign keys make: deleting a user
-- sets actor_user_id and subject_user_id to NULL. It passes only when at least
-- one of the two turned from a user id to NULL, that user no longer exists,
-- the other id is unchanged or turned NULL the same way, and nothing else in the
-- row changed. Any other UPDATE, a no-op included, is refused.
--
-- Not covered: whoever holds the table owner's role, who can drop the triggers.
-- This guards against a bug or a stray statement, not against that.
CREATE OR REPLACE FUNCTION identity_audit_log_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    actor_gone   boolean;
    subject_gone boolean;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        actor_gone := OLD.actor_user_id IS NOT NULL AND NEW.actor_user_id IS NULL
                      AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.actor_user_id);
        subject_gone := OLD.subject_user_id IS NOT NULL AND NEW.subject_user_id IS NULL
                        AND NOT EXISTS (SELECT 1 FROM users WHERE id = OLD.subject_user_id);
        IF (actor_gone OR subject_gone)
           AND (actor_gone OR NEW.actor_user_id IS NOT DISTINCT FROM OLD.actor_user_id)
           AND (subject_gone OR NEW.subject_user_id IS NOT DISTINCT FROM OLD.subject_user_id)
           AND (to_jsonb(NEW) - 'actor_user_id' - 'subject_user_id')
               = (to_jsonb(OLD) - 'actor_user_id' - 'subject_user_id') THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'identity_audit_log is append-only' USING ERRCODE = 'restrict_violation';
END
$$;

DROP TRIGGER IF EXISTS identity_audit_log_append_only ON identity_audit_log;
CREATE TRIGGER identity_audit_log_append_only
    BEFORE UPDATE OR DELETE ON identity_audit_log
    FOR EACH ROW EXECUTE FUNCTION identity_audit_log_append_only();

CREATE OR REPLACE FUNCTION identity_audit_log_no_truncate() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'identity_audit_log is append-only' USING ERRCODE = 'restrict_violation';
END
$$;

DROP TRIGGER IF EXISTS identity_audit_log_no_truncate ON identity_audit_log;
CREATE TRIGGER identity_audit_log_no_truncate
    BEFORE TRUNCATE ON identity_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION identity_audit_log_no_truncate();
