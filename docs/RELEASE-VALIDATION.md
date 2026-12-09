# Release validation runbook (multi-user and single sign-on)

Work through this before go-live, on a staging copy of the deployment you will run (same
compose files, same reverse proxy, same Okta org or a sandbox of it). Each section ends in
checks with an expected result; write down the actual one. A check that fails is a finding,
not a footnote: fix it or accept it in writing before go-live.

What is automated already (CI runs it on every change) and what only you can do here:

| Automated | Only a person can check |
| --- | --- |
| Route permissions for every route and role (`TestRegistryNegativeAuthorization`, `route_perms_test.go`) | The real Okta org: app setup, groups claim, group mapping |
| Every long-lived stream ends after a revocation within the target (`TestStreamsEndAfterRevocation`) | Your reverse proxy: HTTPS, buffering of the event streams, forwarded headers |
| Three people working at once, no 5xx, no leak, correct attribution (`TestThreeUserWorkload`) | Backup and restore of a copy of the real data, with the real key material |
| The concurrency cap default (`TestConcurrencyDefaultFollowsEnabledUsers`) | The Docker Desktop host (isolation self-test, bind addresses) |

Terms: `$URL` is the public https URL of the console. `$ADMIN_TOKEN` is a session token of an
admin: sign in in the browser, then copy `token` from the response of
`POST /api/auth/oidc/exchange` (browser developer tools, Network tab) or of
`POST /api/auth/login` in local mode.

## 1. Acceptance numbers

These are the numbers the release is accepted on. Fill in the right-hand column.

| Item | Expected | Measured |
| --- | --- | --- |
| Session lifetime, single sign-on | `session_ttl_seconds` of the active provider (default 28800, 8 hours; allowed 15 minutes to 30 days) | |
| Idle limit, single sign-on | `idle_ttl_seconds` (default 3600, 1 hour; at least 5 minutes, at most the lifetime) | |
| Session lifetime, local password sign-in | 7 days, no idle limit | |
| Revocation reaches an open page | at most 25 seconds (a stream ends within the ping interval of 20 s plus the 2 s session recheck; ordinary requests fail within 2 s) | |
| Concurrency cap, two or more enabled people, setting never saved | on, limit 3: the fourth running task waits in the queue | |
| Concurrency cap, one enabled person (plus the ARTEX break-glass account) | off: the break-glass account is not counted | |
| Three-user workload, 6 iterations each | no 5xx, no leak, attribution correct, about 4 seconds under `-race` | |
| Three-user workload, long run (150 iterations each) | the same, about 80 seconds under `-race` | |

Run the workload from a checkout on the release commit, with the test database of the
repository's CI setup (`ARTEX_PG_DSN` pointing at a scratch PostgreSQL):

```bash
go test -race -count=1 -run TestThreeUserWorkload -v ./server/
ARTEX_WORKLOAD_LONG=1 go test -race -count=1 -timeout 30m -run TestThreeUserWorkload -v ./server/
```

`ARTEX_WORKLOAD_ITERATIONS=<n>` sets the count directly. The test log ends with the number of
requests, the status counts and the elapsed time: copy those into the table. The workload
does not start agents and does not cover chats; check those by hand in section 3 with two
accounts (an operator must not see a chat another user owns).

## 2. Single sign-on against the real Okta

Reference: [OPS.md section 6](OPS.md#6-single-sign-on-openid-connect), which also holds the
endpoint-by-endpoint description of draft, test and activation. Okta's console changes its
wording from time to time; where a step names a menu, read it as "the setting that does this".

### 2.1 Okta side

1. Create groups for the three roles, for example `artex-admins`, `artex-operators` and
   `artex-approvers`. A person who does both admin and approver work is in both groups: admin
   does not imply approver.
2. Create test people, one each: an admin only, an operator only, an approver only, an admin
   who is also an approver, and one who is in none of the groups. Assign each to the groups
   above.
3. Create an app integration: sign-in method **OIDC**, application type **Web application**,
   grant type **Authorization Code**. The client authentication is a client secret; ARTEX sends
   PKCE (S256) as well.
4. Sign-in redirect URI: `$URL/api/auth/oidc/callback`, exactly the value you will put in
   `redirect_url`. No wildcards.
5. Assign the five test people (or their groups) to the app.
6. Groups claim in the **ID token** (not only the access token), as an array of strings:
   - On a custom authorization server (Security, API, Authorization Servers, your server,
     Claims): add a claim named `groups`, token type ID token, value type Groups, filter
     "Matches regex" `artex-.*` (or the exact names), "Include in: Any scope". The issuer is
     `https://<org>.okta.com/oauth2/<server id>`.
   - On the org authorization server: in the app's OpenID Connect ID Token settings set the
     Groups claim filter (name `groups`, a regex or the exact names). The issuer is
     `https://<org>.okta.com`. Okta may release this claim only when the `groups` scope is
     requested: if the test sign-in below ends in `test=groups`, add `groups` to the
     provider's `scopes`.
   - Keep the filter narrow: only the ARTEX groups. Names in the claim that match none of the
     three role groups are ignored; the filter limits what the ID token carries.
7. Note the client ID and the client secret.

### 2.2 ARTEX side: draft, test, activate

Do these as an admin signed in with a password (local mode). Open `/system/identity/` or call
the API from OPS.md. After each step, run its check before moving on.

| Step | Check |
| --- | --- |
| **Draft** (`PUT /api/admin/identity/draft`) with issuer, client ID and secret, `redirect_url`, `scopes`, `groups_claim` (`groups`), `admin_group`, `operator_group`, `approver_group`, lifetimes | `GET /api/admin/identity` shows the draft with the revision and the redirect URL. No response, log line or audit event contains the client secret (`grep` the server log and read `GET /api/admin/identity/audit`). Saving again with the old revision answers 409 |
| **Test connection** (`POST .../draft/test`) | `ok: true`. Then break it on purpose (a wrong issuer): the answer is a fixed reason (`issuer_mismatch`, `unreachable`, ...) and nothing the provider sent. Restore the issuer |
| **Test sign-in** (`POST .../draft/test-login`) as the admin test person | You land on `/system/identity/?test=ok`. Repeat with the operator-only person: `?test=not_admin`. With the person in no group: `?test=groups`. No user, role binding or session was created by any of the three (`GET /api/admin/users`) |
| **Activate** (`POST .../activate`) | The answer is `{"mode":"oidc"}`. `GET /api/auth/status` says `oidc`. A password login (`POST /api/auth/login`) is now 403 for every account including ARTEX. **Sessions that were open stay open**: the admin's own session still works (this is by design; to sign people out use section 2.4) |

### 2.3 Sign-in per role

For each test person, in a private browser window: **Sign in with SSO**, then check
`GET /api/auth/me` for the roles and try the role boundary.

| Person | Roles shown | Must work | Must be refused with 403 |
| --- | --- | --- | --- |
| Admin only | admin | `GET /api/admin/users`, `GET /api/admin/identity/audit` | deciding an approval (`POST /api/intercept/pending/<id>/decide`), adding scope |
| Operator only | operator | creating, starting, pausing, deleting own tasks; opening others' tasks | any `/api/admin/` route, deciding an approval, deleting another person's task |
| Approver only | approver | deciding a pending approval | any `/api/admin/` route |
| Admin and approver | both | everything above | |
| In no group | none | nothing: the sign-in ends at `/login/#sso_error=groups` | |

Also check, with two operator accounts: each can open the other's tasks, `GET /api/tasks?mine=1`
shows only their own, and a chat that one created is not readable by the other (the workload
test cannot check this part).

### 2.4 Group removal, disable, revoke and latency

Open one stream before each action so you can time it. With a person's session token in
`$TOKEN` and any task id in `$TASK`:

```bash
time curl -sN -H "Authorization: Bearer $TOKEN" \
  "$URL/api/exploration/activity/stream?task=$TASK" > /dev/null
```

The command ends when the server ends the stream. Start it, then do the action in another
terminal, and read the `real` time from the moment you ran the action. A reverse proxy that
buffers the stream shows up here as a time that never ends: fix the proxy (disable response
buffering for `text/event-stream`).

| Action | Expected | Measured |
| --- | --- | --- |
| Remove the operator from `artex-operators` in Okta | Nothing yet: ARTEX learns the groups at the person's **next sign-in**. The open session keeps working until it expires, is revoked or the person signs in again | |
| The same person signs in again | The sign-in ends in `#sso_error=groups`; the roles and every open session of the person are gone at once | |
| Admin disables the person (`PATCH /api/admin/users/<id>` with `{"disabled":true}`) | The stream ends within 25 s (normally within 2 s of the next request); every API call answers 401; `user.disabled` is in the audit log with the admin as actor | |
| Admin revokes the sessions of a person (`POST /api/admin/users/<id>/revoke-sessions`) | The same; the person can sign in again afterwards (if still in a group) | |
| Sign out in the console | The stream of that session ends within 25 s; the Okta session is **not** ended (OPS.md, "Sign-in limits and sign-out"): the next "Sign in with SSO" on the same browser is silent while the Okta session lives. Decide whether your Okta session policy is short enough for shared machines | |
| Idle: leave a session unused for `idle_ttl_seconds` | The next request answers 401 | |
| Change a person's role group membership and sign in again | The new roles show in `GET /api/auth/me`; an open session of the same person sees them within 2 s | |

Repeat the disable and revoke rows with a stream of each kind open: the activity stream above,
the log stream (`/api/logs/stream`, admin), the shared browser stream (`/api/browser/stream`)
and a side-question stream.

### 2.5 Break glass

Rehearse recovery once here, with SSO active (details and effects in OPS.md):

```bash
docker compose exec artex /app/artex -identity-recover
```

Expected: the command prints a one-time password for `ARTEX`; every session in the console is
signed out; `GET /api/auth/status` no longer says `oidc`; the audit log has `identity.recovered` with the
actor `host-cli`; the old provider settings are the draft again. Sign in as `ARTEX`, change the
password, run the test sign-in and activate the provider again. If the active provider is wrong
or down, this is the only way back, so the person who will be on call must have done it once.

## 3. Secret backup, rotation and restore

Do this on a copy of the real deployment (a staging project with a restored dump), never first
on production.

1. **Back up.** `scripts/backup.sh --with-keys --with-data`. Check: three files, the key archive
   `artex-keys-<ts>.tar.gz` has mode 0600, and it holds `keys/secret.key` and `keys/jwt.key`
   (`tar -tzf`). Move the key archive off the host, away from the dump. A key that comes from
   `ARTEX_SECRET_KEY` has no file: confirm it is in your secret store.
2. **Restore into a clean project.** Start an empty stack, restore the dump (OPS.md section 3),
   put `secret.key` and `jwt.key` into `keys/`, start ARTEX. Expected: it starts; a person who
   was signed in before the backup is still signed in (same `jwt.key`); the single sign-on
   client secret opens (run **Test connection**); an LLM profile key opens (its connection test
   succeeds). Then start once more with an empty `keys/`: ARTEX must **refuse to start** because
   the database holds sealed secrets. That refusal is the check.
3. **Rotate.** Take a fresh backup first, keep the old key archive, then run the script inside
   the container (the image does not ship `scripts/`, and the container, not the host shell,
   knows the database settings Compose gave it as `ARTEX_PG_HOST`, `ARTEX_PG_USER`,
   `ARTEX_PG_PASSWORD` and `ARTEX_PG_DBNAME`; there is no `ARTEX_PG_DSN`):
   ```bash
   docker compose cp scripts/rotate-secrets.sh artex:/tmp/rotate-secrets.sh
   docker compose exec artex bash /tmp/rotate-secrets.sh --key-dir /app/keys --artex-bin /app/artex
   docker compose restart artex
   ```
   (the script drives `artex -rotate-secrets`; this is the form OPS.md "Rotating `jwt.key` and
   `secret.key`" gives, checked against a throwaway database: seal a secret, rotate, restart,
   read it back, and the old `secret.key` no longer opens the database). Do not write
   `--dsn "$ARTEX_PG_DSN"` here: the host shell expands it, and it is empty. Expected: every
   session is invalid (everyone signs in again), the sealed secrets still open with the new
   key (**Test connection**, an LLM profile test), and `GET /api/admin/identity/audit` shows no
   secret. A rotation that fails half-way leaves the old keys in place: confirm by running it once
   with a wrong database, `... bash /tmp/rotate-secrets.sh --key-dir /app/keys --artex-bin /app/artex
   --dsn "postgres://nobody:wrong@127.0.0.1:1/none?sslmode=disable"`. Expected: the script exits
   non-zero and `keys/` is unchanged. If `ARTEX_SECRET_KEY` is set the script refuses (artex
   ignores `secret.key` then); rotate that value instead.
4. **Restore a pre-rotation backup.** The pre-rotation dump only opens with the pre-rotation
   `secret.key`: restore both into a scratch project and confirm it works, and that the dump
   with the **new** key does not. Record which key archive belongs to which dump in your
   runbook.
5. Rotate again after any exposure of the key directory, and after an incident run with
   isolation off.

## 4. Upgrade and recovery rehearsal

1. Before the upgrade: backup with keys (section 3, step 1), note the running version
   (the `version=` field of the startup log line "ARTEX backend listening").
2. Upgrade the staging stack to the release candidate. Migrations are forward-only: an older
   binary refuses to start on a database that has a newer migration. Expected: the new
   version starts, the people and roles are intact, running tasks resumed or queued, and the
   audit log kept its events.
3. Roll back as you would in production: restore the pre-upgrade dump into an **empty**
   database, start the previous release. Expected: it starts and works. Starting the previous
   release on the upgraded database must fail with a clear message, not corrupt it.
4. Run `-identity-recover` (section 2.5) on the upgraded stack.
5. Run the concurrency check: with more than one enabled person (the ARTEX break-glass account does not count) and no saved switch, start four
   tasks. Expected: three run and the fourth waits in the queue, and starts as a slot frees up. Saving the
   switch off in the Tasks settings lifts the cap.

## 5. Protected Docker Desktop checklist

For Windows and macOS hosts (and WSL2 with the checkout on `/mnt/c`). Background: README,
"Docker Desktop on Windows and macOS", and `INSTALL.md`.

- [ ] Started with `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d`
      (the same pair for every later command). `data`, `keys` and `skills` are named volumes.
- [ ] The `artex` container is **not** restarting (`docker compose ps`), and its log has no
      `self-test failed`. No `-dev-insecure-no-isolation` anywhere in the command line or the
      environment.
- [ ] `ARTEX_SANDBOX` is `required` (the default) and `ARTEX_RUNNER_TOKEN` is set in `.env`. The
      runner has no published port (`docker compose port artex-runner 8789` shows none).
- [ ] Published ports (`docker compose ps`, or `docker port`): `127.0.0.1:8787` and
      `127.0.0.1:8788` only. If people reach the console from other machines, `ARTEX_BIND_ADDR`
      is set deliberately and a firewall or reverse proxy sits in front; the recording proxy
      (8788) stays on loopback (see ARCHITECTURE.md, "Listeners and alternate transports").
- [ ] The console is served over **https** by the reverse proxy (the single sign-on cookie is
      `__Host-` prefixed only over https). `ARTEX_TRUSTED_PROXIES` names the proxy, so the
      sign-in limiter and the audit log see the client address and not the proxy's. Response
      buffering is off for `text/event-stream`; section 2.4 proves it.
- [ ] `scripts/backup.sh --with-keys` reads `./keys`, which is empty on this overlay. Copy the
      keys out first and back those up:
      `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/keys ./keys`
      (then remove that copy after the key archive has left the host). The same applies to
      `data/` for `--with-data`.
- [ ] The Docker socket mounted into the runner is the one you intend: anyone who can use it
      controls the host's containers. The `artex` container itself does not mount it.
- [ ] A restart of the stack (`down`, `up -d`) keeps people signed in and the single sign-on
      provider active (named volumes keep `keys`).
- [ ] Section 3 step 2 passes on this host: restore into a clean named-volume project, with
      the seeded `keys` volume.

## 6. Sign-off

| Check | Result | Who and when |
| --- | --- | --- |
| Acceptance numbers (section 1) filled in, all within expected | | |
| Okta: draft, test, activate, per-role sign-in (2.2, 2.3) | | |
| Revocation latency and group removal (2.4) | | |
| Break-glass recovery rehearsed (2.5) | | |
| Backup, rotation and restore (3) | | |
| Upgrade and rollback (4) | | |
| Docker Desktop checklist (5) | | |
