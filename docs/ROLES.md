# Roles and privileges

ARTEX has three roles. A user can hold any combination of them. In single sign-on mode they come from Okta group membership. In local mode, the `ARTEX` account holds all three.

| Role | Who it is for | In one line |
|---|---|---|
| **Admin** | The people who run the ARTEX installation | Changes global configuration, secrets and the agent platform |
| **Approver** | The people who decide what a test may reach | Lets traffic out: decides intercepts, approves scope, adds allow rules |
| **Operator** | Everyone who runs engagements | Creates and runs tasks and chats, and reads results |

Admin and Approver are separate: **Admin does not imply Approver**, and Approver does not imply Admin. That separation is deliberate: the person who configures ARTEX, or who runs a test, is not automatically the person who decides what that test may reach. On a small team you can put the same people in several Okta groups.

Everyday operator work (tasks, chats, browsing results) is open to **any** role. A user who holds only Admin, or only Approver, can still create and run tasks without being in the Operator group. Operator is the role for people who should have that everyday access and nothing more.

A signed-in user with **no role** can only see who they are and sign out. Every other API answers `403 Forbidden`.

The server enforces every rule below. The console hides or disables controls to match, but the server's answer is what counts.

## How roles are assigned

| Mode | Source of roles | Change takes effect |
|---|---|---|
| Single sign-on (Okta) | Membership of the three configured Okta groups (admin, operator, approver group), read at each sign-in. A user in none of them is refused. | Next sign-in. A user removed from every group has their open sessions ended at their next sign-in attempt. Disable or revoke in ARTEX to cut access at once. |
| Local (no SSO) | The `ARTEX` account holds Admin, Operator and Approver. | Always |

## Privileges by area

✅ allowed · ❌ refused (403) · 👁 read only

| Area | Admin | Approver | Operator |
|---|---|---|---|
| **Tasks**: create, run, pause, resume, stop, archive | ✅ * | ✅ * | ✅ |
| Tasks: **delete** (one, or in a bulk delete) | ✅ any task | only tasks they created | only tasks they created |
| Task credentials (add, remove; passwords are masked when read back) | ✅ * | ✅ * | ✅ |
| Task allow rules (on a task, a template or a task rule); target gate on→off on a task or chat | ❌ unless also Approver | ✅ | ❌ |
| Start a task from a template that carries allow rules | ❌ unless also Approver | ✅ | ❌ |
| Task block rules, target gate off→on, attach companies an approver already approved | ✅ * | ✅ * | ✅ |
| Retarget a task to a new host | ❌ unless also Approver | ✅ | ❌ |
| Task scope (add or approve) | ❌ unless also Approver | ✅ | ❌ |
| **Chats**: create, and message or rename, pin, change profile or target gate in **your own** chat (normal agents) | ✅ * | ✅ * | ✅ |
| Chats: open someone else's chat (also by link) | 👁 read-only, written to the audit log (`chat.viewed`) | ❌ (404, as if it did not exist) | ❌ (404) |
| Chats: stop a run, delete, revoke a target pin in someone else's chat | ✅ (audited) | ❌ (404) | ❌ (404) |
| Chats: send, rename, pin or change the profile or target gate of someone else's chat | ❌ (403) | ❌ (404) | ❌ (404) |
| Chats: upload files to a chat, ask its side questions, cancel them | your own chat only (an admin reads another's side-question history, audited, and may not add) | ❌ (404) | ❌ (404) |
| Chats: the message, steps and tool output an approval request recorded from a chat | the owner (an admin reads them by opening the chat) | ❌ (the request keeps tool, input, host, rule and reason, so it can still be decided) | ❌ |
| Chats: a finding retest opens a chat, owned by whoever started it (the finding shows the verdict; the chat stays private) | ✅ own, 👁 others' (audited) | ❌ (404) | ❌ (404) |
| Chats nobody owns (made before private chats, started by an agent trigger, or whose owner was deleted): see, stop, delete, **assign an owner** (`PUT /api/conversations/{id}/owner`) | ✅ | ❌ | ❌ |
| Chats: the list shows the chats you created (every role) | ✅ | ✅ | ✅ |
| Chats: assign any chat to a user, yourself included (`PUT /api/conversations/{id}/owner`; audited as `chat.owner_assigned`) | ✅ | ❌ | ❌ |
| Chats: **All chats** (`?scope=all`, with each chat's owner, and the chats nobody owns) | ✅ | ❌ | ❌ |
| Chats, task chat or finding retests with an agent bound to a platform tool (by default the **Auto** agent, which can create MCP servers, tools and skills) | ✅ | ❌ unless also Admin | ❌ |
| **Intercepts**: decide pending requests (allow or deny, single or batch) | ❌ unless also Approver | ✅ | ❌ |
| Intercepts: "always allow" (creates a standing global rule) | ✅ | ❌ unless also Admin | ❌ |
| Global intercept rules, asset intercept rules, judge and tool config, target-gate exemptions | ✅ | 👁 | 👁 |
| **Companies**: create, add scope, delete | ❌ unless also Approver | ✅ | ❌ |
| Companies and assets: browse; add, delete and re-attribute assets (assets do not grant egress) | ✅ | ✅ | ✅ |
| **Traffic**: browse, search, replay | ✅ | ✅ | ✅ |
| Traffic: delete all; rewrite rules; tamper hooks; browser-extension upload | ✅ | ❌ | ❌ |
| **Single sign-on**: edit the draft provider, test its connection, test a sign-in, activate it; read the provider settings (the client secret is never shown) | ✅ | ❌ | ❌ |
| **Users**: list, disable, enable, revoke sessions; read the identity audit log | ✅ | ❌ | ❌ |
| **Host recovery** (`artex -identity-recover`): turns single sign-on off and resets the `ARTEX` password | outside the app: whoever can run a command on the host or in the container | | |
| **Settings**, LLM providers and profiles, MCP servers, tools, notification channels, chat bridges, proxy pool, sync | ✅ | ❌ | ❌ |
| Agents and skills: read | ✅ | ✅ | ✅ |
| Agents and skills: create, edit, delete, triggers, visibility | ✅ | ❌ | ❌ |
| LLM call recordings, server logs | ✅ | ❌ | ❌ |
| Workspace (browse, upload, write, delete) outside chat directories, reports, dashboards, statistics | ✅ | ✅ | ✅ |
| Workspace: list the root itself (open a path directly: `tasks/<id>`, `sessions/conv-<id>`) | ✅ | ❌ (403) | ❌ (403) |
| Workspace: read a chat's files (`sessions/conv-<id>`, `spill/sessions/conv-<id>`, a finding retest's `tasks/retest-<id>`) | ✅ any chat (a look is audited as `chat.viewed`) | your own chat only (404 otherwise) | your own chat only (404 otherwise) |
| Workspace: write, make a directory, upload or move in a chat's files | your own chat only (an admin who needs another's chat assigns it to themselves, audited as `chat.owner_assigned`) | your own chat only (404 otherwise) | your own chat only (404 otherwise) |
| Workspace: delete in a chat's files (audited as `chat.files_deleted`: chat, owner, path, no content) | ✅ any chat | your own chat only | your own chat only |
| Workspace: write, move, delete or upload into a directory above chat directories (`sessions`, `spill`, `spill/sessions`, `tasks`, the root) | ✅ | ❌ (403) | ❌ (403) |
| Sign-in identity and sign-out (`/api/auth/me`, `/api/auth/logout`) | ✅ | ✅ | ✅ (also with no role) |

\* Any role can do everyday operator work (tasks, chats, browsing). Holding Admin or Approver alone still counts as being signed in with a role.

**Known limit of private chats.** They are enforced by the API. A chat agent's Bash runs as the shared executor account and can read the other chats' session directories on the host; only `ARTEX_SANDBOX=required` closes that today, and separating chats from each other is a later phase. The recording proxy's traffic of chat agents is listed in `/api/traffic` for every signed-in user, as it was before private chats. See `SECURITY.md`.

Deleting a task is the one task action that is not shared: only the task's **creator** or an **admin** may do it, and the server checks that on every delete. A task with no recorded creator (made before attribution was recorded, by an agent or a trigger, or whose creator's account was deleted) is **admin-only**: nobody is guessed to own it. Whoever last started a task does not own it. A bulk delete skips the tasks the caller may not delete and reports them.

## RACI for key activities

R = Responsible (does it) · A = Accountable (owns the decision) · C = Consulted · I = Informed

| Activity | Admin | Approver | Operator | Okta administrator |
|---|---|---|---|---|
| Configure and run the ARTEX installation (settings, LLM, MCP, tools, notifications) | **A/R** | I | I | |
| Configure, test and activate single sign-on and group mapping | **A/R** | I | I | C |
| Grant or remove a person's access (Okta group membership) | A | I | I | **R** |
| Cut a person's access at once (disable the user or revoke their sessions) | **A/R** | I | I | I |
| Create and run an engagement task or chat | I | C | **A/R** | |
| Delete a task (its creator, or an admin for any task; tasks with no creator: admin only) | **A/R** | R (own tasks) | R (own tasks) | |
| Decide what a task may reach (scope, allow rules, intercept decisions) | I | **A/R** | C | |
| Turn a task's target gate off | | **A/R** | C | |
| Write global intercept rules and exemptions | **A/R** | C | I | |
| Use the Auto agent to add MCP servers, tools or skills | **A/R** | | I | |
| Review findings and reports | I | I | **A/R** | |
| Host recovery when sign-in is broken (`artex -identity-recover`) | **A/R** (host access) | I | I | C |

## Other ways in

| Path | Rule |
|---|---|
| Telegram chat bridge | Works in local mode. While single sign-on is active it refuses every change (task control, chats, approvals), because a chat account is not an ARTEX user. |
| Browser extension | Its upload needs an Admin token. It is unsupported while single sign-on is active, until personal access tokens exist. |
| Password sign-in, first-time setup, change password | Local mode only. All refused while single sign-on is active, for every account including `ARTEX`. |

See [OPS.md](OPS.md) for setup and [SECURITY.md](../SECURITY.md) for reporting issues.
