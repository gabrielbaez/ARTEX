-- Role gating (fork migration series 9001+, epic gabrielbaez/ARTEX#1, phase P3).
--
-- From this release every API route needs a role: a signed-in user with no
-- role is refused everywhere but /api/auth/me and /api/auth/logout. The ARTEX
-- account is what local mode signs in with (and what a token issued before
-- session rows names), and it must keep doing everything it did, so it gets
-- the operator and approver roles beside the admin one that 9001 gave it. All
-- three are global 'local' bindings, which a sign-in through a provider never
-- touches.
--
-- Idempotent: a binding already there is kept (ON CONFLICT DO NOTHING), so
-- running the file again over existing tables changes nothing.
INSERT INTO role_bindings (user_id, role, company_id, source)
SELECT u.id, r.role, NULL, 'local'
FROM users u CROSS JOIN (VALUES ('admin'), ('operator'), ('approver')) AS r(role)
WHERE lower(u.username) = 'artex' AND u.source = 'local'
ON CONFLICT DO NOTHING;
