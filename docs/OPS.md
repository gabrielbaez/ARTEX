# ARTEX operations

## 1. Startup

Docker (recommended):

```bash
cp .env.example .env          # set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN; optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

The `--profile build-only` build is required: `artex-worker` and `artex-egress-proxy` are
build-only services the runner instantiates per task, and a plain `docker compose up -d --build`
skips them (the first task then fails with `No such image: artex-egress-proxy:local`, #900).

Open `http://localhost:8787`. The first visit to `/setup` asks for the one-time setup
token printed at startup (`[auth] no admin password is set. Setup token for the /setup
page: ...` in `server/auth.go`).

From source (no embedded UI):

```bash
go run ./cmd/artex                       # backend only, 127.0.0.1:8787
cd web && npm run dev                    # UI on :5173, /api proxied to the backend
# or: ./dev.sh                           # both, plus the traffic proxy on :8788
```

The process prints one `[config] snapshot {...}` line at startup. It is the authoritative
record of the effective configuration: config path, DSN source and **redacted** DSN,
data/skill/key directories, listen address, proxy, noise profile, untrusted-output
boundary and trusted proxies. No password or token value is ever logged there.

## 2. Configuration precedence

| Setting | Resolution order | Code |
| --- | --- | --- |
| Config file | `ARTEX_CONFIG` → `./config.json` → `config.json` next to the binary | `config.Path` |
| PostgreSQL DSN | `ARTEX_PG_DSN` → `ARTEX_PG_HOST` / `ARTEX_PG_PORT` / `ARTEX_PG_USER` / `ARTEX_PG_PASSWORD` / `ARTEX_PG_DBNAME` / `ARTEX_PG_SSLMODE` → `database.dsn` → assembled `host/port/user/password/dbname` | `config.PostgresDSN` |
| Skill directory | `ARTEX_SKILL_DIR` → `skill_dir` → `<binary dir>/skills` | `config.SkillDir` |
| JWT / secret key directory | `ARTEX_JWT_KEY_DIR` → `<binary dir>` (never the browsable data dir) | `config.KeyDir` |
| Secret encryption key | `ARTEX_SECRET_KEY` → `<key dir>/secret.key` → newly generated key file | `db.InitSecrets` |
| Noise profile | `ARTEX_NOISE_PROFILE` (`off` default; `quiet`, `balanced`, `aggressive`), also settable in UI | `egress.ProfileFromEnv` |
| Untrusted-output boundary | on by default; `ARTEX_UNTRUSTED_BOUNDARY=0\|false\|off\|no` disables it | `agent/untrusted_boundary.go` |
| Trusted proxies for login rate limit | `ARTEX_TRUSTED_PROXIES` (comma-separated IPs/CIDRs; empty trusts none) | `server.ParseTrustedProxies` |
| Target user agent | `ARTEX_TARGET_USER_AGENT` (applied by non-`off` noise profiles) | `egress.ProfileByName` |
| Budgets | `ARTEX_TASK_BUDGET_TOKENS` / `_TURNS`, `ARTEX_INTENT_BUDGET_TOKENS` / `_TURNS` | `agent/budget.go` |
| Live model judge test | `ARTEX_REVIEW_LIVE_CONFIG` (opt-in integration test only) | `server/intercept_live_test.go` |

Agent profiles, providers, notifications and other runtime settings live in the database
and are edited in **System → LLM / Settings / Notify**, not in `config.json`.

## 3. Backup and restore

```bash
scripts/backup.sh                       # database dump only, 14 rotations
scripts/backup.sh --with-data --keep 30 # also archive the data/ bind mount
scripts/backup.sh --with-keys           # also archive keys/secret.key and keys/jwt.key
```

The dump runs inside the `postgres` compose service, so no host `psql` is needed. Restore into an empty database:

```bash
gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Back up the key directory as well: without it, JWTs cannot be verified and sealed
secrets (the single sign-on client secret among them) cannot be decrypted. Keep it
outside the database backup but under the same access controls.
`scripts/backup.sh --with-keys` writes `keys/secret.key` and `keys/jwt.key` to a
separate `artex-keys-<ts>.tar.gz` (mode 0600, rotated like the others); it is opt-in so
that a dump and its key do not land side by side by default. Move that archive off the
host, away from the dumps. A key supplied by `ARTEX_SECRET_KEY` has no file: keep that
value in your secret store.

Schema migrations are forward-only (`db/migrations/`, rules in `db/db.go`): there are
no down migrations. An older binary refuses to start against a database that has a
migration it does not ship. To roll back an upgrade, take a dump before upgrading,
then restore that dump into an empty database and start the previous release.

When rehearsing a restore with v0.7.0, keep the ARTEX server stopped if the restored
tasks and integrations must stay idle. This release has no read-only console mode.
During startup the server starts the scheduler, restores eligible tasks,
and starts tool discovery for enabled MCP servers with an empty tool cache.
To verify saved records without starting this work, inspect the restored PostgreSQL
copy in a read-only transaction.

## 4. Key rotation

- **`jwt.key`** — signing key for the 7-day HS256 session tokens. Replacing it
  invalidates every existing session; all users must log in again. Existing key files
  are never overwritten by startup (`loadOrCreateJWTKey`).
- **`secret.key`** (or `ARTEX_SECRET_KEY`) — AES-256-GCM key for API keys, MCP env,
  task credentials and captured auth headers. Startup never overwrites an existing key.
  If it changes, values sealed under the old key cannot be decrypted (the code returns
  an error rather than leaking ciphertext as plaintext). Re-enter those secrets in the
  UI, or keep the previous key available until the migration is complete.

Plan a short maintenance window for either rotation.

## 5. Diagnostics and local verification

- `GET /api/health` — liveness, build version and provider health.
- `GET /api/logs`, `GET /api/logs/stream` — live backend log sink; the UI shows it under
  **System → Logs**. The startup snapshot line is here too.
- `scripts/verify.sh` — reproduces the CI checks locally (gofmt, build, vet, tests,
  web type-check and unit tests, shellcheck, python checks). `--full` adds `-race` and
  the web static build; `--go-only` / `--web-only` narrow the run.
- `./scripts/backup.sh --help` — backup options.

When Postgres is not configured, database-dependent tests skip themselves; that is
expected. Set `ARTEX_PG_DSN` to run them. CI uses `go test -p 1 ./...` because test
packages share a Postgres service and use suffixed per-package databases
(`SuffixTestDatabase`).

## 6. Single sign-on (OpenID Connect)

A provider is configured, tested and activated through the admin API (draft, test
connection, test sign-in, activate; see "Single sign-on: activation and recovery"
below), and recovered from on the host. No environment variable or flag activates it.
Routes are gated by role (below).

What an active provider does:

- `GET /api/auth/oidc/login` starts an Authorization Code flow with PKCE (S256) and a
  per-sign-in `state` and `nonce`, and binds the browser with an `HttpOnly`,
  `SameSite=Lax` cookie: `__Host-artex_oidc` (`Secure`, `Path=/`) when the request or
  the `redirect_url` is https, so a sibling subdomain cannot plant it, and `artex_oidc`
  scoped to `/api/auth/oidc` over plain http. A sign-in must finish within 10 minutes,
  in the same browser, and is held in the memory of this process: a restart or a second
  instance drops pending sign-ins and the user starts again. A user who loses every
  mapped group at the next sign-in loses the roles and every open session at once.
- `GET /api/auth/oidc/callback` exchanges the code on the server, verifies the ID token
  (signature, issuer, audience `client_id`, expiry, nonce) and maps the groups claim to
  roles. The browser lands on `/login/#handoff=<code>`; the page trades that one-time
  code (valid one minute, once, only from the same browser) at
  `POST /api/auth/oidc/exchange` for the usual session token. Failures land on
  `/login/#sso_error=<code>` with one of `state`, `provider`, `token`, `groups`,
  `disabled`, `rate_limited`, `unavailable`. Nothing the provider says is shown or
  logged.
- While a provider is active, every web password path (`/api/auth/login`, `/init`,
  `/change-password`) answers 403 for every account including ARTEX, `/api/auth/status`
  reports `"mode":"oidc"`, and no setup token is printed. There is no way back to
  password sign-in from the web: recovery is on the host (below). Sessions already
  issued stay valid until they expire or are revoked; activating a provider signs
  nobody out.
- Every request to the provider (discovery, token, keys) goes through the same URL guard
  as the model endpoints: https only, public addresses only, redirects stay on the
  origin. A provider on a private address needs its `host:port` in
  `ARTEX_LLM_PRIVATE_ENDPOINTS`.

What a role allows (a full privilege table and RACI is in [ROLES.md](ROLES.md); the
route table is in `server/route_perms_test.go`; the server checks it on every request,
the console only hides what would be refused):

- `admin`: global configuration and shared secrets (settings, LLM, MCP, tools, skills
  and agents writes, notifications, chat bots, proxy pool, rewrite rules and tamper
  hooks, server logs, standing intercept rules, asset sync).
- `approver`: the human decisions on pending approvals, and everything that grants a
  worker egress: operator-approved scope on a task or a company (creating or deleting
  a company, retargeting a task). Admin does not include it: put the people who do
  both in both groups.
- `operator`: everything else an engagement needs (tasks, chats, findings, traffic
  reads, workspace, a task's own credentials). A user with no role gets 403 on
  everything except `/api/auth/me` and `/api/auth/logout`.

Two rules need a role beyond what the route says, because the route itself is open to
operators:

- Egress is the approver's decision on every path. Adding an allow rule (a task's own
  rules, task creation, task templates), switching the target gate off (a task or a
  chat; a task with companies or rules has it on by default, so opting it out counts),
  and everything in the `approver` list above need the approver role. Block rules,
  switching the gate on and attaching companies an approver already approved stay open
  to operators. A template with allow rules can only be started by an approver.
- An agent bound to a platform tool (`create_mcp`, `update_mcp`, `create_custom_tool`,
  `update_custom_tool`, `create_skill`, `update_skill_file`, `delete_assets_by_host`;
  the Auto agent has them by default) does what only an admin may do over HTTP, so
  only an admin creates a conversation with it or sends it a message, checked at every
  message. Unbind those tools from an agent to open it to operators. Agents that run
  from a trigger are chosen by the admin who configures the trigger, so this rule does
  not apply to them.

A role change reaches an open session within two seconds, and at once for the user's
next sign-in.

**Running tasks.** The cap on simultaneously running tasks (Tasks settings, `task_concurrency_enabled`
and `task_concurrency_limit`) is off on an install with one enabled person, as it always was; the ARTEX break-glass
account is not counted, so one SSO user plus ARTEX is still one. While an install has more
than one enabled person and nobody has saved the switch, it is on
with a limit of 3 (or the saved limit): more tasks wait in the queue and start in order as slots
free up. Saving the switch, on or off, always wins. Tasks that were already running when
the second user appeared keep running; only new admissions queue.

While a provider is active the Telegram chat bot only reads: it does not
decide approvals, control tasks or start chats, because it acts as the bot, not as a
signed-in user. Its reply says so, and the server logs it once. Without single
sign-on it works as before.

The browser extension uploads with `POST /api/traffic/ingest`, which needs an admin
token for now (personal access tokens do not exist yet). Its pasted token would be an
admin bearer, so the extension is unsupported while single sign-on is active.

Provider settings for the identity provider's side (Okta): an application of type
**Web**, grant **Authorization Code** with PKCE, sign-in redirect URI
`<public URL>/api/auth/oidc/callback` (the same value as `redirect_url`), and a
**groups claim** in the ID token (Okta: a Groups claim on the authorization server, name
`groups` unless `groups_claim` says otherwise). The claim must be an array of strings.
`admin_group`, `operator_group` and `approver_group` name the group that grants each
role; an empty one grants nothing, and a user in none of them cannot sign in. A user
is matched by the pair of the ID token's issuer and `sub`, never by email or username.
`scopes` (default `openid profile email`, space separated) must include `openid`; a
provider without it is refused as misconfigured. Session length and
idle time come from `session_ttl_seconds` and `idle_ttl_seconds` (idle never below 5
minutes).

Okta settings that most often break a first setup:

- **Redirect URI** is compared character for character. Okta's app wizard pre-fills
  `/authorization-code/callback`; replace it with `/api/auth/oidc/callback`. A mismatch is
  Okta's `invalid_request` 400 ("'redirect_uri' parameter must be a Login redirect URI").
- **Custom authorization server** (an issuer ending in `/oauth2/default` or another
  `/oauth2/<id>`): the groups claim must be added under Security → API → Authorization
  Servers → *server* → Claims (ID Token, Always, value type Groups, a filter such as
  "starts with `Artex-`"). A claim on the app's Sign On tab only reaches the org issuer.
- **Access policy on that server** must cover the app and hold at least one rule that
  allows the Authorization Code grant. A policy with no rules allows nothing: Okta shows
  "You are not allowed to access this app" before ARTEX is reached.
- **Federation Broker Mode** (the app has no Assignments list) lets any user of the org
  authenticate at Okta. ARTEX still refuses everyone outside the mapped groups; restrict
  the app's sign-on policy to stop them at Okta as well.

### Single sign-on: activation and recovery

Every route below is admin only (`/api/admin/identity`). The client secret is written and
never read back: no response, log line or audit event holds it. Every step is written to
the identity audit log (`GET /api/admin/identity/audit`).

1. **Draft.** `PUT /api/admin/identity/draft` with the issuer, client ID, client secret,
   redirect URL (https, or http only for localhost; path exactly `/api/auth/oidc/callback`), scopes, groups claim, the
   admin group (required: without it nobody could administer ARTEX after activation),
   optional operator and approver groups and the two lifetimes. The first save is
   `revision` 0; every save needs the revision you last saw (409 otherwise) and bumps it.
   A draft started while a provider is active begins from it. An empty or absent
   `client_secret` keeps the stored one, but only while the issuer and client ID are those
   it was stored with: change either and the secret must be entered again (400 on
   `client_secret`), so a stored secret is never sent to another issuer.
   `GET /api/admin/identity` shows both providers (`"mode"` is `"local"` or `"oidc"`) and
   the redirect URL to register at the provider.
2. **Test connection.** `POST /api/admin/identity/draft/test` reads the discovery
   document through the same URL guard as a sign-in and answers `{ok, reason, detail}`
   with a fixed reason (`refused`, `unreachable`, `issuer_mismatch`, `endpoint`,
   `discovery_failed`) and what to fix. It never repeats what the provider sent, and it
   does not count as the test below.
3. **Test sign-in.** `POST /api/admin/identity/draft/test-login {"revision": n}` returns
   the provider URL (with `prompt=login`) to send the browser to. The callback runs a
   real sign-in against the draft but creates nothing: no user, identity, role binding,
   session or handoff code. It passes only when the account the provider returns
   maps to the admin role, the draft is still at revision n and the admin who started
   it still has a session; the browser lands on `/system/identity/?test=ok`, or
   `?test=<reason>` (`not_admin`, `groups`, `stale`, `session`, `state`, `provider`,
   `token`, `rate_limited`, `unavailable`). A pass is recorded on the draft for that
   revision and that admin. Any later edit clears it. `session` also means the admin's
   own token is not a tracked session, for example one issued by a build from before
   session rows: sign out, sign in again and repeat the test.
4. **Activate.** `POST /api/admin/identity/activate {"revision": n}` makes the draft the
   active provider, replacing the active one, when it passed a test sign-in at revision
   n **by the admin calling**; otherwise 409 and nothing changes. The swap and its
   audit event are one transaction. The answer is `{"mode":"oidc"}`.

**Activation signs nobody out.** It only closes the password paths: new password
sign-ins, first-time setup and change-password are refused from that moment. Every
existing session, the activating admin's and everyone else's, keeps working until it
expires or is revoked. To put everyone onto the provider right away, revoke sessions
in the users admin API (`POST /api/admin/users/<id>/revoke-sessions`, or disable the
user), or run the recovery command below, which revokes all of them.

**Recovery.** If the provider is down or misconfigured and nobody can sign in, run on the
host. It is the only way back to password sign-in; the web has none:

```bash
docker compose exec artex /app/artex -identity-recover
```

(Without Docker: `artex -identity-recover` with the same database settings the server
uses.) In one transaction it turns single sign-on off (the active provider becomes the
draft, with its settings kept and its test cleared; any existing draft is replaced),
signs every session out, makes sure the `ARTEX` account exists, is enabled and holds
the admin, operator and approver roles, sets a new random password for it and records
`identity.recovered` (actor `host-cli`) in the audit log. The password is printed once
to the command's standard output and is stored nowhere in clear: copy it, sign in as
`ARTEX` and change it. It also works in local mode, as a clean break-glass reset.
The running server needs no restart: it sees single sign-on off at once. Like
`reset-password.sh` it increments `auth.password_version`, which the server reads again
every couple of seconds, so even a token issued before sessions had rows stops working
within moments. Fix the draft, test it and activate it again.

`reset-password.sh` refuses to run while a provider is active and points here; use it
only in local mode.

Back up `keys/secret.key` and `keys/jwt.key` (`scripts/backup.sh --with-keys`, section 3):
a restored database without `secret.key` cannot open the client secret.

### Sign-in limits and sign-out

- **Login attempts** (`POST /api/auth/login`, local mode) are limited twice, both in
  memory: 10 attempts per minute per client IP, and 30 per minute per username (any
  spelling of the name; a name that does not exist counts too, so the reply never says
  whether an account exists). The IP limit counts every attempt; the username limit counts
  failed password checks only. Past a limit the answer is 429 with `Retry-After`. A
  block ends at the time it was set for: attempts during it, right or wrong, are refused
  and change nothing, so retrying does not extend it. It starts at one minute and
  doubles each time a fresh run of failures trips it again after the block ended, up to
  15 minutes (the IP limit still doubles on attempts made while blocked). A successful
  login clears both counters. The username limit means someone who sends 30 wrong
  passwords a minute can keep that one account from signing in with a password, one
  block at a time (at most 15 minutes each); a restart clears it, and single sign-on and
  break-glass recovery (`-identity-recover`) do not depend on it. Behind a proxy set `ARTEX_TRUSTED_PROXIES` or every user shares the
  proxy's IP.
- **Signing out of ARTEX does not sign out of Okta (or any provider).** Logout revokes
  the ARTEX session row only; ARTEX does not call the provider's `end_session_endpoint`
  and does not keep the ID token that RP-initiated logout needs as `id_token_hint`. On
  a shared workstation the next "Sign in with SSO" is silent while the provider's own
  session lives, so the next person gets the previous user's account. The provider's
  session length is set in Okta (Security, Global Session Policy; sign-in policy of the
  app). Until ARTEX stores the ID token for RP-initiated logout, tell users to sign out
  of Okta as well on shared machines, or shorten that policy. The idle limit
  (`idle_ttl_seconds`) and `session_ttl_seconds` bound the ARTEX side only.

## Rotating `jwt.key` and `secret.key`

Run `scripts/rotate-secrets.sh` whenever key material may have been exposed (for
example after running unisolated or after an incident). The script is not part of the
image, and the database settings come from the container's own environment, so with
Docker Compose copy the script into the running container and run it there, then
restart (checked end to end against a throwaway database: seal a secret, rotate,
restart, read it back):

```bash
# Docker Compose (run from the project directory; ./keys is the /app/keys volume):
docker compose cp scripts/rotate-secrets.sh artex:/tmp/rotate-secrets.sh
docker compose exec artex bash /tmp/rotate-secrets.sh --key-dir /app/keys --artex-bin /app/artex
docker compose restart artex

# On a host with the artex binary, from the repository (re-encrypts all enc:v1:* rows and
# bumps auth.password_version atomically); the DSN comes from --dsn, ARTEX_PG_DSN,
# ARTEX_PG_HOST/USER/PASSWORD/DBNAME or the config file, as for artex itself:
scripts/rotate-secrets.sh --key-dir ./keys --dsn "postgres://USER:PASSWORD@HOST:5432/DBNAME?sslmode=disable"
```

Do not pass `--dsn "$ARTEX_PG_DSN"` to `docker compose exec`: the host shell expands it
before the container sees it, and Compose does not set `ARTEX_PG_DSN`. Between the
script finishing and the restart the running server still holds the old key, so
restart straight away. The script stops without changing either key file when the
database cannot be reached or no database is configured, and it refuses when
`ARTEX_SECRET_KEY` is set (artex then ignores `secret.key`); `--files-only` rotates the
files alone and is only right when no database holds sealed values.

What the script does:
1. Tightens `--key-dir` to `0700` and stages new `jwt.key` and `secret.key` files
   in the same directory with `umask 077` (`0600`).
2. Re-encrypts every sealed column and secret setting in PostgreSQL from the old
   `secret.key` to the new `secret.key` and increments `auth.password_version`
   inside a single database transaction **before** moving `secret.key` into place.
   If the database transaction fails, neither key file changes.
3. Atomically replaces `secret.key` and `jwt.key` via `mv` and `fsync`s the directory.
4. Invalidates all existing JWT sessions (both by replacing `jwt.key` and by
   incrementing `auth.password_version`). Restart ARTEX immediately afterwards so
   the running server loads the new keys.
