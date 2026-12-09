# ARTEX architecture (code-level companion)

The README's [Architecture](https://github.com/BaaRai/ARTEX#architecture) section has the
component diagram and the 10,000-foot view. This document records the code-level map,
the execution flow and the trust boundaries that are easy to miss when reading the
packages in isolation.

## 1. The two graphs

ARTEX keeps two linked graphs, both in PostgreSQL (`db/schema.sql`):

| Graph | Answers | Main tables | Code |
| --- | --- | --- | --- |
| **Asset graph** | *What exists?* | `companies`, `company_scope`, `assets`, `task_scope` | `db/assets.go`, `db/companies.go`, `db/company_scope.go`, `db/task_assets.go` |
| **Exploration graph** | *What was tried, with what result and why?* | `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` | `db/exploration.go`, `db/coverage_ledger.go`, `db/finding_assets.go` |

Anchors tie a finding to the assets that justify it (`db/finding_assets.go`). Traffic
snapshots are archived separately and referenced from findings
(`db/finding_traffic.go`, `db/finding_traffic_archive.go`, `traffic/archive.go`).

`db.Open` executes the idempotent `schema.sql` on every startup, then applies pending
numbered migrations from `db/migrations/*.sql`, recording name + SHA-256 in
`schema_migrations`. A published migration is never edited; fix forward with a new one.

## 2. Package map

| Package | Responsibility | Notes |
| --- | --- | --- |
| `cmd/artex` | Process entry point | Flags (`-addr`, `-data`, `-proxy`), startup config snapshot, signal handling, graceful drain |
| `config` | Resolve config file + env | `Path`, `Load`, `PostgresDSN`, `SkillDir`, `KeyDir`, `Redact`. Env wins over file |
| `db` | All persistence | `DB`, `Manager`-independent stores; AES-256-GCM secret columns in `secrets.go` |
| `agent` | LLM roles and tools | `goals`, `planner`, `worker`, `mainagent`, `retester`; `ToolSet` in `tools.go`; tool catalog in `toolcatalog.go` |
| `server` | HTTP API + orchestration | `net/http` mux (~270 routes), `Manager`, `Engine`, JWT auth, SSE broadcaster |
| `traffic` | Recording proxy | MITM proxy built on `go-mitmproxy`, replay, rewrite rules, body archive |
| `evidence` | Evidence store | Persisted request/response snapshots used by findings |
| `intercept` | Approval gate | Judge, argv grammar, target gate, pins, risk scoring (a `PreToolUse` hook) |
| `guard` | Hook wiring | Binds `intercept` decisions into Norma's hook registry; `NewTargetOnly` for planner/mainagent |
| `egress` | Noise governor | Per-host token bucket, jitter, concurrency caps, 429/503 backoff; default profile is strict passthrough |
| `llmpool` / `llmrec` | Provider pool / recorder | Rotation, health, usage + raw wire capture |
| `mcphttp` | MCP client | HTTP/SSE transport for configured MCP servers |
| `notify` | Outbound notifications | Email, webhook, Telegram, Slack, Feishu, DingTalk, WeCom with masking and SSRF guards |
| `report` | Deliverables | Markdown, CSV and JSON rendering of findings |
| `sidequestion` | Operator Q&A | Asks a human mid-run and suspends intent until answered |
| `skills/` | Skill definitions | One `SKILL.md` per subdirectory, loaded from `SkillDir()` |

The frontend lives in `web/` (Next.js 16, React 19) and is embedded into the Go
binary via `server/webui_embed.go` when built with `-tags embedui`.

## 3. End-to-end flow: goal → finding with evidence

1. **Task creation.** `server.createTask` → `Manager.CreateTaskWithOptions` writes the
   task, its scope and seed goals, and creates the exploration graph (`db/tasks.go`).
2. **Loop start.** `Engine.Run` (`server/engine.go`) starts a planner loop and N worker
   goroutines under a task-scoped context. Nothing needs an LLM to be configured for the
   loops to exist; they idle until one is.
3. **Decomposition.** The `goals` role writes goals and operation constraints through
   `set_goals` / `set_constraints` (`agent/toolcatalog.go`, `agent/tools.go`).
4. **Planning.** `Planner.Plan` (`agent/planner.go`) reads the route, queries the asset
   graph, judges goals and emits intents (`addOneIntent`). Every intent is an
   exploration node, so it is auditable like any other activity.
5. **Execution.** `Worker.Execute` (`agent/worker.go`) claims an intent, runs tools with
   the guard hooks attached and writes observed facts back to the exploration graph.
6. **Tools and traffic.** Shell and HTTP/WebFetch calls go through the recording proxy
   and the egress governor. Platform-owned HTTP clients use `intercept.PinnedDialer`
   and `intercept.RedirectCheck`, so a redirect or a direct retry is re-checked at
   dial time. When a call's traffic goes through a proxy, the gate checks its pins by
   name only: the proxy makes the outbound connection, so no IP binding can be claimed.
   This is decided per check, never stored on the pin: a connection the platform opens
   itself (`PinnedDialer`: the target fingerprint, asset enrichment, an http tool without
   a proxy) always goes to the addresses it compared, whatever proxy is set.
7. **Findings.** `addFinding` (`agent/tools.go`) records severity, class, confidence and
   asset references; `db/findings.go` dedups and keeps the status workflow. Evidence is
   linked to captured traffic (`traffic/evidence.go`, `db/finding_traffic.go`).
8. **Completion.** `prove_goal` marks a goal met; the last met goal completes the task.
   `goal_met` is deliberately unbound by default because it bypasses per-goal proof.

## 4. Execution control

- **Per-task context:** pause/cancel/kill attach a named cause via
  `context.WithCancelCause` so the activity trace records who initiated a stop.
- **Per-intent control:** the UI can pause/cancel one intent; `steerBox` queues a
  planner course-correction that the worker's `PreToolUse` hook drains before the next
  tool call, re-planning without killing the run.
- **Delete barrier:** `Engine.BeginDelete` makes installing the barrier atomic with
  registering an in-flight operation; after it returns, no new task-owned writes are
  admitted and the task context is cancelled once existing writers drain.
- **Quiet mode:** an unchanged open-goal fingerprint suppresses redundant planning
  rounds while work is still in flight.

## 5. Trust boundaries

| Boundary | Implementation |
| --- | --- |
| Tool output → model | Norma's untrusted-output boundary: nonce-tagged markers around tool results. On by default; `ARTEX_UNTRUSTED_BOUNDARY=0` disables it. See `agent/untrusted_boundary.go` |
| Command → host | Allow rules match one Bash simple command with the exact prefix: a pipeline, redirection, wrapper (`env`, `sudo`, `xargs`, `find -exec`, a shell `-c`), substitution or expansion does not inherit an allow. Deny and ask rules also inspect every simple command inside wrappers, lists and pipelines. `ArgvPrefixOf` derives the human-readable prefix |
| URL → network | Target gate + `PinnedDialer` + `RedirectCheck`: scope decisions are re-made against a fresh DNS lookup at dial time, and a client that dials the target itself connects only to the addresses it compared; traffic that goes through a proxy is checked by name only |
| Secrets → disk/log | `db/secrets.go` seals API keys, proxy credentials, MCP env, task credentials and captured auth headers with AES-256-GCM, nonce per value, AAD `table.column`. JWT keys live in `KeyDir()`, never in the browsable data dir. The boot snapshot logs only `config.Redact(dsn)` |
| Route → role | Every `/api/` route is registered with a permission (`server/perm`, `Server.handle`) and `requirePerm` applies it after the session check; a route without one is denied. `Admin` routes change global configuration or shared secrets (or read them), `Approver` routes record a human decision or grant egress, `Authenticated` routes need any role, `Session` routes (`/api/auth/me`, `/api/auth/logout`) need none. Admin does not imply approver. Roles come from `role_bindings` with the session check and live in the session cache entry, so a change reaches an open session within `sessionRecheck`. A refusal is a fixed 403. `server/route_perms_test.go` lists the Admin and Approver routes, so a downgrade shows in review. Deleting a task has one more check the table cannot see: the route is open to any role, and the handler then lets only the task's creator or an admin through (`requireTaskDeleter`, which reads the creator from the stored row and fails closed), so `route_perms_test.go` does not cover it; `server/task_delete_guard_test.go` does |
| Script → session | `web/scripts/csp-hashes.mjs` runs after `build:static`, hashes every inline `<script>` of every exported page and writes `csp-manifest.json` into the export; `server/webui_embed.go` embeds it with the UI and `consoleCSP` (`server/security_headers.go`) turns it into the console's `script-src 'self' 'sha256-…'`, with no `'unsafe-inline'` or `'unsafe-eval'`, so injected script cannot run and read the session token in `localStorage`. One policy for every page (the union is about 2 KB). `/api/*` gets `default-src 'none'; frame-ancestors 'none'`. A dist without the manifest makes the server refuse to start. `style-src` keeps `'unsafe-inline'` because the UI injects `<style>` elements at runtime. Verify with `go test -tags embedui ./server -run CSP` after copying `web/out` to `server/webui/dist` |
| Approval → audit | Every decision records the approver (`jwtSubject`), source and decision; history is queryable through `/api/intercept/history` and `/api/intercept/history/{id}` (with `/execution` for the audit detail). `/api/tasks/{id}/intercept-rules` manages rules, not history. Decisions also go to `identity_audit_log` as `decision.*` events keyed by user id (`decision.intercept`, `decision.rule_added` / `rule_removed` / `rule_changed` for a rule's author, remover and editor, pin and scope-approval changes, target-gate switches) and a task's deletion as `task.deleted` (its id and name), never carrying a rule's pattern or a request's content |
| Chat → owner | A chat records its creator (`conversations.created_by_user_id`, migration 9008), always the session user, and each message its sender. Every route that names a chat decides through one check, `convAccess` (`server/conversation_access.go`); who may do what is in `docs/ROLES.md`. A check that cannot be made refuses (503) |

**Private chats.** `GET /api/conversations` lists the caller's own chats; admins add `?scope=all`, which shows each owner (`null` for an unowned chat). A chat from before owners, or one an agent trigger starts, has none, except on a single-user install, where it is that user's; deleting a user leaves their chats unowned. `convAccess` compares the session user with the stored owner: the owner passes, an admin reads read-only (written to `identity_audit_log` as `chat.viewed`, once per session and chat through `chat_view_marks`; a read whose event cannot be written is refused with 503) and may stop, delete or revoke pins, and anyone else gets the 404 and body of a chat that does not exist. Stops, deletes (with the title, since the chat is gone) and owner assignments are `chat.stopped`, `chat.deleted` and `chat.owner_assigned`; an admin may assign a chat to themselves, and that is audited like any assignment. The batch delete decides per id. `server/conversation_access_test.go` holds the route table: a new `/api/conversations/` route fails it until it is classified.

**Where else a chat's data is held to the same check.** An upload into `sessions/conv-<id>` is the owner's (`uploadSessionAllowed`; every other spelling of that directory is refused). A chat's side questions and their cancel and event routes go through `convAccessCore`. A finding retest's chat belongs to who started it. The record of a model call made for a chat (`GET /api/llm/records/{id}`, session id `conv-<id>`) is read as the chat is, so an admin who is not the owner is audited; the calls of a side question carry no chat id and stay plain admin diagnostics. An approval request made in a chat keeps what a decision needs while its title, message, steps and tool output go to the owner only, or to admins once the chat is deleted (`intercept_pending.from_chat`, `server/intercept_privacy.go`); the recorded call behind its source link is a read of the chat, and whether a chat exists is told to admins only. Nothing else holds chat data: the task chat (`POST /api/chat`) and the activity streams (SSE) are task-scoped; `orchestration.go` reads its scope from the request context and `customtool.go` stores no link to a conversation, so what they cause reaches a chat only through the approval rows above; `/api/tokens/conversations` returns sums and creation times with no ids or titles; mention search reads the shared asset catalog. Known limits are in `SECURITY.md`.

**The workspace.** `server/workspace_chat.go` holds a chat's files to the chat. A path with a `conv-<id>` segment anywhere is held to that chat after symlinks are resolved, the segment compared lower-cased and without trailing dots or spaces, and `conv-<id>` is only the canonical `conv-[1-9][0-9]*` (`parseChatDir`, shared with uploads and side questions); the decision is `convAccessCore`, with one read. Everyone else gets "path does not exist", the same as for a chat that is gone, and directory listings leave out the chats that are not theirs. Reading is the owner's and an admin's (an admin's look is audited as `chat.viewed`); writing, making directories, uploading and moving in a chat are the owner's alone, an admin keeps delete, and each of an admin's deletes writes `chat.files_deleted` (chat id, owner id, relative path; no content). A directory above chat directories (`sessions`, `spill`, `spill/sessions`, `tasks` and the root) can be written, moved, deleted or uploaded into by admins only, because the operation would reach every chat below it; listing the root is the admin's, so operators open `tasks/<id>` and `sessions/conv-<id>` by path. A finding retest's files in `tasks/retest-<chat id>` follow the chat. A directory of a chat that no longer exists is the admin's. Self-assignment (`PUT /owner` to oneself) is how an admin takes a chat's write access, and it is audited.

## 6. Decisions

- **ADR-001 — Nonce-tagged untrusted output.** Tool output is framed with a per-run
  nonce rather than trusting the model to distinguish instructions from data.
- **ADR-002 — Pin at dial time.** A URL decision is not enough: DNS can change between
  the hook and the connection, so the dialer re-resolves and connects only to compared
  addresses.
- **ADR-003 — AES-GCM with per-column AAD.** Sealed values are bound to their table and
  column (and settings to their key), so a ciphertext cannot be moved to another field.

## 7. Where to look next

- `docs/OPS.md` for startup, configuration precedence, backup and key rotation.
- `docs/vulnerability-traffic-evidence.md` for how a finding keeps its receipts.
- `docs/traffic-rewrite-rules.md` for the rewrite engine.
- `scripts/verify.sh` to reproduce the CI checks locally.
