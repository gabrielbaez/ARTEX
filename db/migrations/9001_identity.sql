-- Single sign-on: identity provider configuration and role bindings (fork
-- migration series 9001+, epic gabrielbaez/ARTEX#1, phase P2a, storage only).
--
-- Nothing activates a provider yet: an active row appears only by a direct
-- insert, and nothing reads role_bindings for access decisions until the role
-- gating phase. Every statement here is idempotent (IF NOT EXISTS, ON CONFLICT
-- DO NOTHING), so running the file again over existing tables changes nothing.
--
-- Every CHECK constraint is named, so a later migration can ALTER or DROP it
-- by name.

-- One configured OIDC provider per state: at most one draft (being edited and
-- tested) and at most one active (the one sign-in uses). Users are not linked
-- to this row: user_identities.provider_id holds the ID token's verified
-- issuer, so a draft that becomes active, or a row that is recreated, keeps
-- its users.
CREATE TABLE IF NOT EXISTS identity_providers (
    id                  TEXT PRIMARY KEY
                        CONSTRAINT identity_providers_id_nonblank CHECK (btrim(id) <> ''),
    state               TEXT NOT NULL
                        CONSTRAINT identity_providers_state_valid CHECK (state IN ('draft', 'active')),
    issuer              TEXT NOT NULL DEFAULT '',
    client_id           TEXT NOT NULL DEFAULT '',
    -- Sealed with AES-256-GCM like every secret column (db/secrets.go,
    -- AAD identity_providers.client_secret); never stored or logged in clear.
    client_secret       TEXT NOT NULL DEFAULT '',
    redirect_url        TEXT NOT NULL DEFAULT '',
    -- Space separated scopes the sign-in asks for. It must include openid (the
    -- sign-in refuses it otherwise); an authorization server that only puts
    -- groups in the token on request needs groups added here.
    scopes              TEXT NOT NULL DEFAULT 'openid profile email',
    -- The claim that lists the user's groups, and the group that grants each
    -- role. An empty group grants nothing.
    groups_claim        TEXT NOT NULL DEFAULT 'groups'
                        CONSTRAINT identity_providers_groups_claim_nonblank CHECK (btrim(groups_claim) <> ''),
    admin_group         TEXT NOT NULL DEFAULT '',
    operator_group      TEXT NOT NULL DEFAULT '',
    approver_group      TEXT NOT NULL DEFAULT '',
    -- Absolute lifetime of a session, and how long it may go unused.
    session_ttl_seconds INTEGER NOT NULL DEFAULT 28800
                        CONSTRAINT identity_providers_session_ttl_positive CHECK (session_ttl_seconds > 0),
    idle_ttl_seconds    INTEGER NOT NULL DEFAULT 3600
                        CONSTRAINT identity_providers_idle_ttl_positive CHECK (idle_ttl_seconds > 0),
    -- Bumped on every change of the connection settings; a cached verifier is
    -- valid for one revision. tested_revision is the revision a test sign-in
    -- last passed for, tested_by_user_id who ran it.
    revision            BIGINT NOT NULL DEFAULT 1
                        CONSTRAINT identity_providers_revision_positive CHECK (revision > 0),
    tested_revision     BIGINT,
    tested_by_user_id   BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_identity_providers_active ON identity_providers (state) WHERE state = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS uq_identity_providers_draft ON identity_providers (state) WHERE state = 'draft';

-- What a user may do. The roles are fixed. company_id NULL means the role
-- applies everywhere, otherwise to that company only. source says who wrote
-- the binding: 'oidc' bindings come from the provider's groups and are
-- replaced at every sign-in through it, 'local' ones are set by an operator
-- and are never touched by a sign-in.
CREATE TABLE IF NOT EXISTS role_bindings (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL
               CONSTRAINT role_bindings_role_valid CHECK (role IN ('admin', 'operator', 'approver')),
    company_id BIGINT REFERENCES companies(id) ON DELETE CASCADE,
    source     TEXT NOT NULL
               CONSTRAINT role_bindings_source_valid CHECK (source IN ('oidc', 'local')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- NULL is not equal to NULL in a unique index, so the global scope is folded
-- to 0 (company ids start at 1) to keep one global binding per role and source.
CREATE UNIQUE INDEX IF NOT EXISTS uq_role_bindings_scope
    ON role_bindings (user_id, role, COALESCE(company_id, 0), source);

-- The ARTEX account keeps full access in local mode and once roles gate
-- routes: a local global admin binding. A binding already there is kept.
INSERT INTO role_bindings (user_id, role, company_id, source)
SELECT id, 'admin', NULL, 'local' FROM users WHERE lower(username) = 'artex' AND source = 'local'
ON CONFLICT DO NOTHING;
