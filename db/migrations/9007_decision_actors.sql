-- Who made each decision (fork migration series 9001+, epic gabrielbaez/ARTEX#1, phase P6.3).
--
-- Until now a decision kept its author only as text: a username in decided_by or
-- changed_by, or inside the row's audit JSON, and a boolean approved_by_operator
-- that says an operator approved a scope row without saying which one. Each decision
-- gets a user reference next to that text, which stays for display and for rows from
-- before this migration (they are never guessed at):
--   intercept_pending.decided_by_user_id         a person allowed or denied the request
--   target_pins.decided_by_user_id               who approved the pin
--   target_pins.revoked_by_user_id               who revoked it
--   target_gate_exemption_log.changed_by_user_id who changed the exemption list
--   intercept_rules / task_intercept_rules / asset_intercept_rules .created_by_user_id
--   task_scope / company_scope .approved_by_user_id
-- A rule, the model or the system that decides has no user, so the column is NULL.
-- A user is disabled, not deleted; if one is deleted anyway the reference becomes NULL
-- and the row stays (the identity audit log keeps who it was).
--
-- Also: intercept_pending.conversation_id was ON DELETE CASCADE, so deleting a
-- conversation deleted the approvals decided in it. They are evidence; the reference
-- is now ON DELETE SET NULL and the rows stay (open ones are closed by the code that
-- deletes the conversation).
--
-- The columns are also created by schema.sql, which runs before any migration and
-- before users exists; this file adds the references. Idempotent: ADD COLUMN IF NOT
-- EXISTS, and each named constraint is dropped and added again.

ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS decided_by_user_id BIGINT;
ALTER TABLE target_pins ADD COLUMN IF NOT EXISTS decided_by_user_id BIGINT;
ALTER TABLE target_pins ADD COLUMN IF NOT EXISTS revoked_by_user_id BIGINT;
ALTER TABLE target_gate_exemption_log ADD COLUMN IF NOT EXISTS changed_by_user_id BIGINT;
ALTER TABLE intercept_rules ADD COLUMN IF NOT EXISTS created_by_user_id BIGINT;
ALTER TABLE task_intercept_rules ADD COLUMN IF NOT EXISTS created_by_user_id BIGINT;
ALTER TABLE asset_intercept_rules ADD COLUMN IF NOT EXISTS created_by_user_id BIGINT;
ALTER TABLE task_scope ADD COLUMN IF NOT EXISTS approved_by_user_id BIGINT;
ALTER TABLE company_scope ADD COLUMN IF NOT EXISTS approved_by_user_id BIGINT;

ALTER TABLE intercept_pending DROP CONSTRAINT IF EXISTS intercept_pending_decided_by_user_id_fkey;
ALTER TABLE intercept_pending ADD CONSTRAINT intercept_pending_decided_by_user_id_fkey
    FOREIGN KEY (decided_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE target_pins DROP CONSTRAINT IF EXISTS target_pins_decided_by_user_id_fkey;
ALTER TABLE target_pins ADD CONSTRAINT target_pins_decided_by_user_id_fkey
    FOREIGN KEY (decided_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE target_pins DROP CONSTRAINT IF EXISTS target_pins_revoked_by_user_id_fkey;
ALTER TABLE target_pins ADD CONSTRAINT target_pins_revoked_by_user_id_fkey
    FOREIGN KEY (revoked_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE target_gate_exemption_log DROP CONSTRAINT IF EXISTS target_gate_exemption_log_changed_by_user_id_fkey;
ALTER TABLE target_gate_exemption_log ADD CONSTRAINT target_gate_exemption_log_changed_by_user_id_fkey
    FOREIGN KEY (changed_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE intercept_rules DROP CONSTRAINT IF EXISTS intercept_rules_created_by_user_id_fkey;
ALTER TABLE intercept_rules ADD CONSTRAINT intercept_rules_created_by_user_id_fkey
    FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE task_intercept_rules DROP CONSTRAINT IF EXISTS task_intercept_rules_created_by_user_id_fkey;
ALTER TABLE task_intercept_rules ADD CONSTRAINT task_intercept_rules_created_by_user_id_fkey
    FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE asset_intercept_rules DROP CONSTRAINT IF EXISTS asset_intercept_rules_created_by_user_id_fkey;
ALTER TABLE asset_intercept_rules ADD CONSTRAINT asset_intercept_rules_created_by_user_id_fkey
    FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_approved_by_user_id_fkey;
ALTER TABLE task_scope ADD CONSTRAINT task_scope_approved_by_user_id_fkey
    FOREIGN KEY (approved_by_user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE company_scope DROP CONSTRAINT IF EXISTS company_scope_approved_by_user_id_fkey;
ALTER TABLE company_scope ADD CONSTRAINT company_scope_approved_by_user_id_fkey
    FOREIGN KEY (approved_by_user_id) REFERENCES users(id) ON DELETE SET NULL;

-- Deleting a user must find the few rows that name them without reading the whole table.
CREATE INDEX IF NOT EXISTS idx_intercept_pending_decider ON intercept_pending(decided_by_user_id)
    WHERE decided_by_user_id IS NOT NULL;

-- A conversation's approvals outlive it, with no conversation. The name is the one
-- PostgreSQL gave the inline reference in schema.sql.
ALTER TABLE intercept_pending DROP CONSTRAINT IF EXISTS intercept_pending_conversation_id_fkey;
ALTER TABLE intercept_pending ADD CONSTRAINT intercept_pending_conversation_id_fkey
    FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE SET NULL;
