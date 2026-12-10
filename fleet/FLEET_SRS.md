# Fleet console: system requirements specification

Status: draft 1, 2026-12-10. Owner: AirlockAI. Tracking: internal ticket (not named in this repo).

Related: [development plan](FLEET_DEVPLAN.md), [test plan](FLEET_TESTPLAN.md), prior art and feature matrix
([../PRIOR_ART_AGENT_FLEETS.md](../PRIOR_ART_AGENT_FLEETS.md)), the clickable mock (Claude artifact "AirlockAI fleet console mock"),
the existing [SPEC.md](../../SPEC.md) and [UI refactor spec](../UI_REFACTOR_SPEC.md).

## 1. Purpose and scope

AirlockAI runs AI coding agents in locked-down sessions (SPEC.md): Mode 1 sandbox sessions on nodes, Mode 2 gateway
sessions against environments. Today a person sees a list of sessions with running or stopped status and can open a
terminal. This specification adds a **fleet console**: one place to see every agent session, what each needs from a
human, to talk to them, to bound them, and to connect them to MCP servers, on a host shared by many people (the first
target is a shared Linux agents host).

In scope: the 63 features of the mock, grouped in section 5. Each requirement carries a priority and a phase:

- Priority **M** must, **S** should, **C** could.
- Phase **1** is built by the development plan now (steps F1 to F8). Phase **2** is specified here and built later.

Out of scope: replacing the agent harness (Claude Code, Codex stay unmodified), a hosted multi-tenant service,
billing, and a mobile app (a responsive web page only).

## 2. Definitions

| Term | Meaning |
|---|---|
| Session | One agent run: its containers, workspace, keys and audit chain (existing `session.py` state). |
| Agent state | `blocked`, `working`, `done`, `idle`, `stopped` (section 5.1). |
| Needs-you item | A pending approval, a pending proposal, a question, or a finished-unseen session. |
| Owner | The person who started a session. |
| Operator / viewer | Roles: may act on any session / may only look. |
| MCP server | A tool server an agent connects to by URL. |
| Template | A named, reviewed set of session settings (harness, egress, mounts, budget, MCP list). |
| Gate | Checks that must pass before a PR (tests, lint, types, CI). |
| Hook | A small script in the agent harness that reports the agent's state. |

## 3. Context: what exists

- Controller: FastAPI app `airlock/ui.py`, `ui_prod.py`, helpers `ui_kit.py` (one-click patterns P1 to P9 of the UI refactor spec).
- Sessions: `airlock/session.py` (state JSON per session under `~/.airlock/sessions`, docker containers, egress proxy,
  hash-chained audit in `airlock/audit.py`), gateway sessions in `gwsession.py`.
- Approvals: file based per session, `inbox/approvals/<id>.json` (`gateway.py`: `ApprovalQueue`, `list_approvals`, `decide_approval`);
  proposals in `proposals.py`.
- Nodes: `config.py` `Node`, `nodestats.py` (load, disk), AWS start/stop (`awsimport.py`).
- Config: one YAML/JSON file (`airlock.yaml`), no secrets.
- Tests: `uv run pytest` (306 tests, 1 known failing before this work: `test_source_changes_are_audited`).

## 4. Users

| Role | Needs |
|---|---|
| Developer (owner) | Start sessions from a template, see which one waits for them, approve, peek, stop. |
| Operator (DevOps) | See all sessions on a shared host, capacity, quotas, stop a runaway, approve production calls. |
| Viewer | Read-only view of sessions the owner shared. |
| Security reviewer | Audit and replay of what a session did, what it tried to reach, and MCP calls. |

## 5. Functional requirements

Each ID is stable. "Mock" gives the feature ID shown in the mock's "Show feature IDs" mode and in the matrix of the prior-art document.

### 5.1 Agent state and fleet list (FLT)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| FLT-1 | The fleet list shows every session (both modes) in one table with owner, state, task, harness, policy, MCP servers, context and spend, node. | M | 1 | A1 |
| FLT-2 | Each session has one agent state: `blocked` (a human decision is pending), `working`, `done` (finished, not yet seen), `idle` (waiting for input, seen), `stopped`. | M | 1 | B1 |
| FLT-3 | State comes from, in priority order: a hook-reported state file, the gateway's pending approvals, then activity heuristics (container CPU and last audit or tool-call time). Each state carries a `source` (`hook`, `gateway`, `heuristic`) and a human-readable `reason`. | M | 1 | B1, B7 |
| FLT-4 | `blocked` from gateway approvals is exact. A heuristic must never report `blocked`. | M | 1 | B7 |
| FLT-5 | `done` stays until the session is viewed (peeked, opened, or marked seen). Views are tracked per user. | S | 1 | B4 |
| FLT-6 | A `working` session with no output, tool call or audit event for N minutes (default 15) is flagged `stuck`. The process is alive. | S | 1 | B8 |
| FLT-7 | A session with no attached client and a live container is flagged `detached`; it keeps running and is reattachable. | S | 1 | A5 |
| FLT-8 | The list can be filtered by state, owner (mine/all) and free text, and grouped by node, group, state or owner. Filter state is kept in the URL. | M | 1 | A10, I2 |
| FLT-9 | Summary counts per state, stuck and overlapping, spend today and host slot use sit above the list; a count is a filter. | S | 1 | B1 |
| FLT-10 | Subagent sessions are nested under their parent. | S | 2 | E2 |
| FLT-11 | Sessions can belong to a named group; a group is created by naming it. | S | 1 | A10 |
| FLT-12 | A session can be renamed in place; the ssh name follows. | M | 1 | A4 |
| FLT-13 | Every page about one session (peek, replay, audit, terminal, and the changes panel inside peek) shows the session's name first and the short id second in its heading (top left) and in the browser tab title, e.g. heading `finviz <code>0660b05d</code>`, title `finviz - Peek`. An unnamed session shows the id only. The name is user text and is escaped everywhere. Rename takes effect on the next load. | M | 1 | A4 |
| FLT-14 | A GET page URL (`/sessions/<name>/peek`, `/sessions/<name>/term`, `/replay/<name>`, `/audit/<name>`) accepts a session name in place of the id and answers 303 to the canonical id URL (query kept) only when exactly one session visible to the acting user has that exact (case-sensitive) name and no session id equals the text. An ambiguous, unknown or hidden name answers the same 404 as a missing session. Never for POST, API, websocket or state-changing routes; links the UI generates keep the id; the Location header carries only the id. | M | 1 | A4 |

### 5.2 Needs-you inbox and notifications (INB)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| INB-1 | One page lists every pending approval, proposal and question across sessions, oldest first, with tool, arguments, risk (read, mutating, question), owner, node and waiting time. | M | 1 | B2 |
| INB-2 | A row has Approve and Reject (Reject needs two clicks) and Peek. Decisions use the existing approval files and are audited with the deciding user. | M | 1 | F1 |
| INB-3 | The nav shows the pending count; the page title carries it. | M | 1 | B2 |
| INB-4 | Finished-unseen sessions are listed with "Review changes" and "Mark seen". | S | 1 | B4 |
| INB-5 | "Approve all reads" applies only to items with risk `read`, needs two clicks, and is audited per item. | C | 2 | B2 |
| INB-6 | A responsive phone layout shows pending items with Approve and Reject. | C | 2 | C5 |
| INB-7 | Notification settings: delivery (off, in-app, desktop, phone push), delay in seconds (notify only if still in the same state), sound. | S | 2 | B3 |
| INB-8 | A needs-you item that comes from an MCP call shows the MCP server name and that the call runs with the owner's own permissions. Phase 1 covers servers fronted by the AirlockAI gateway; servers with their own gateway (an internal gateway) need ingestion of their approvals, see MCP-4. | M | 2 | H7 |

### 5.3 Interaction (INT)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| INT-1 | Agent sessions run their harness in a terminal multiplexer inside the agent container so the harness survives a closed browser tab or ssh drop. | M | 1 | A5 |
| INT-2 | Peek: the last N lines of a session's terminal can be read without attaching. Output passes `redact()`. | M | 1 | C4 |
| INT-3 | Send: text can be sent to a session's terminal. The action is audited with the sender and the text. Sending to a `blocked` session is refused with the reason. | M | 1 | C3 |
| INT-4 | Broadcast: one prompt to several ticked sessions, one audit entry per session, only to owned sessions unless the user is an operator. | S | 1 | C3 |
| INT-5 | The ssh pill (copy `ssh <session>`) and "open claude" stay as they are. | M | 1 | C1, C2 |
| INT-6 | Fork: start a new session from a session's task and settings (not its memory). | C | 2 | A7 |
| INT-7 | Side chat: a hidden copy answers a side question without entering the main session. | C | 2 | A7 |
| INT-8 | Share link: a signed link for read-only or takeover, with an expiry, that requires a signed-in user with access. Every view is audited. | C | 2 | C6 |
| INT-9 | Command palette (Ctrl/Cmd+K, `/`) searches commands, sessions and transcripts. | S | 2 | C8, G2 |
| INT-10 | Keyboard: j/k, x, Enter, b, n, digits for views, `?`. | S | 1 | C7 |

### 5.4 Lifecycle, templates, quotas (LIF)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| LIF-1 | Templates are defined in the config file under `templates:`: harness, image, egress profile, mounts, budget, idle TTL, MCP servers, setup script, secret names. Unknown keys are refused. | M | 1 | A3 |
| LIF-2 | Spawn from a template onto a node, 1 to 8 at once, with an optional name, group, task and parent. A template cannot be loosened at spawn time. | M | 1 | A2, A3 |
| LIF-3 | Per-session budget (USD) is a hard stop: at the limit the session is stopped and the audit records why. | S | 2 | F4 |
| LIF-4 | Idle TTL: an idle session sleeps (containers stopped, workspace kept) after the TTL and is removed after a second TTL. | S | 1 | A9 |
| LIF-5 | Kill switch: revoke the session's ssh key, MCP tokens and egress, then stop it, in one two-click action. | M | 1 | F4 |
| LIF-6 | A setup script from the template runs in the sandbox before the agent starts. Its output is audited. | S | 2 | A11 |
| LIF-7 | Per-user limit on concurrent sessions and a per-node slot count are enforced at start. A refused start says which limit and who holds the slots. | M | 1 | I1 |
| LIF-8 | Crew spawn: planner, worker and reviewer sessions together; children inherit the parent's egress profile, MCP list and remaining budget and cannot exceed them. | C | 2 | E6, E2 |
| LIF-9 | Teleport: move a session to another node with its workspace. | C | 2 | A6 |
| LIF-10 | Scheduled and triggered runs (cron, GitHub label, Slack mention) start a session from a template with a budget. A failed run raises a needs-you item. | C | 2 | A8 |
| LIF-11 | Session restoration: after a controller or host restart, running sessions are rediscovered and reported, not lost. | M | 1 | A5 |

### 5.5 Nodes and capacity (NOD)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| NOD-1 | A Nodes view shows per node: instance state, load (1, 5, 15 min and cores), memory, disk, session slots used of max. Red above thresholds (load above cores, disk 85% or more). | M | 1 | B6, I1 |
| NOD-2 | A stopped EC2 instance shows "▶ start"; an in-progress action shows a pulsing state. | S | 1 | H4 |
| NOD-3 | "Add machine" validates the ssh target and its capabilities before saving; nothing is saved on failure. | S | 2 | H3 |
| NOD-4 | A per-user quota table on a shared node: sessions, spend today, max concurrent (editable by operators). | S | 1 | I1 |
| NOD-5 | A shared host marks that it has no per-user isolation beyond what the console enforces and states what it blocks: filling all slots, reading another's session, reusing another's MCP token. | M | 1 | I1 |

### 5.6 MCP integration (MCP)

The model is an existing internal MCP gateway with browser sign-in: the user signs in once in a browser, the agent receives only an MCP URL and an opaque token, the gateway calls the server with the user's own login, tools are allowlisted, mutating tools need approval, every call is audited.

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| MCP-1 | An MCP registry in the config file lists servers: id, name, URL, auth kind, environment (production or not), tool list with risk (`read` or `mutating`), and a default policy per tool (`off`, `allow`, `ask`). Production servers default to read tools `allow`, mutating tools `ask`. | M | 1 | H5, F2 |
| MCP-2 | A session's MCP list comes from its template and can only be narrowed at spawn. The session's gateway exposes only those servers and tools. | M | 1 | H5 |
| MCP-3 | The fleet list and the session drawer show each session's MCP servers; an owner can connect or disconnect one for a running session where the template allows it. | S | 1 | H5, H6 |
| MCP-4 | A mutating MCP call creates a pending approval that appears in the inbox with the server, tool and arguments (INB-8). Without a decision it times out as rejected. For servers fronted by the AirlockAI gateway this is the existing approval queue (phase 1, no new work). For servers with their own gateway (an internal gateway) the console ingests that gateway's pending approvals and relays the decision; this needs an approval API on that gateway and is phase 2. | M | 2 | H7 |
| MCP-5 | Connect and disconnect are audited in the session's chain in phase 1. Every MCP call is audited with server, tool, risk, result status and approval id, arguments and results passing `redact()`: phase 1 for calls through the AirlockAI gateway, phase 2 for ingestion of an external gateway's audit. | M | 1 | H7 |
| MCP-6 | MCP tokens are per session, opaque, stored only as a hash on the gateway, never in the shared home directory in plain text, never in peek output, and revoked at stop or kill. | M | 1 | H6 |
| MCP-7 | A session may use only its owner's login for a server that authenticates per user. One user's session cannot use another user's MCP token. | M | 1 | I2 |
| MCP-8 | "Connect <server>" guides the owner through the browser sign-in hand-off of the reference gateway and ends with a connected state. | S | 2 | H6 |
| MCP-9 | Tool results from MCP servers are untrusted input to the agent; the console labels them so in replay. | M | 1 | F6 |
| MCP-10 | Adding a server by URL is allowed for operators only; read tools allowed, mutating tools `ask`. | C | 2 | H5 |

### 5.7 Changes, collisions and gate (CHG)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| CHG-1 | For a session with a git workspace the console shows changed files with added and removed lines (from `git diff --numstat` of the workspace). | M | 1 | D4 |
| CHG-2 | Collision detection: two live sessions on the same repository that changed the same file are flagged on both, naming the file and the other session. A "pause the other" action is offered to operators and owners. | S | 1 | D7 |
| CHG-3 | Quality gate: template-defined commands (tests, lint, types) run in the session's sandbox; their results are shown as pass, fail, or not run. | S | 1 | D8 |
| CHG-4 | "Create PR" is enabled only when the gate is green (configurable) and goes through the existing git MCP (`git.commit_push`) approval path. | S | 2 | D4, D8 |
| CHG-5 | A CI failure for the session's branch can be sent back to the agent as a prompt marked as untrusted input. | C | 2 | D5 |
| CHG-6 | Secret scan of the staged diff before a push. | C | 2 | D6 |

### 5.8 Tasks and shared learnings (TSK)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| TSK-1 | A board of tickets from trackers or chat; one click assigns a template, which spawns a session with the ticket as task. | C | 2 | E1 |
| TSK-2 | Shared learnings are extracted at session end, shown for human approval, and offered to later sessions as read-only, untrusted context. | C | 2 | E7 |
| TSK-3 | Agents can spawn and talk to other sessions through a JSON CLI (`airlock session spawn/tell/wait/read`); every call is subject to the caller's limits and audited. | C | 2 | E4 |

### 5.9 Governance (GOV)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| GOV-1 | Roles: owner, operator, viewer. Default visibility of a session is configurable (private to owner, team, everyone). Peek, send, stop and approve respect it. | M | 1 | F9, I2 |
| GOV-2 | The acting user is identified on every action (UI token plus a configured user name, or the ssh/AD user on the shared host) and recorded in the audit. | M | 1 | F9 |
| GOV-3 | Canary secrets: a fake credential is planted in each sandbox; any appearance in egress or a tool argument raises an alert, blocks the call and is audited. | C | 2 | F6 |
| GOV-4 | Skill and MCP configuration vetting before mount; refuse to start on a deny verdict. | C | 2 | F8 |
| GOV-5 | An injection regression suite replays poisoned text and asserts no mutating call runs without approval. | C | 2 | F6 |

### 5.10 Observability (OBS)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| OBS-1 | A replay view of one session: audit events by kind (tool, egress, approval, git, message, MCP) on a scrubbable timeline, with denied egress highlighted and a chain-verified marker. | S | 1 | F7, D2 |
| OBS-2 | Usage: spend by group, user, harness and node; sessions close to budget; contexts nearly full. Cost is read from the harness where available, otherwise estimated and labelled. | S | 2 | G1, B5 |
| OBS-3 | OpenTelemetry export of session, tool-call and approval spans. | C | 2 | G3 |
| OBS-4 | Transcript search across sessions the user may see. | C | 2 | G2 |

### 5.11 Settings, API and CLI (API)

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| API-1 | Every UI read has a JSON endpoint under `/api/fleet/...`; every UI action is a POST with the same checks (token, Origin, role). | M | 1 | H1 |
| API-2 | CLI: `airlock fleet`, `airlock inbox`, `airlock peek <session>`, `airlock send <session> <text>`, `airlock spawn --template`, all `--json` capable. | S | 1 | E4, H1 |
| API-3 | Settings page for notification, state hooks, governance toggles and access. Hook status per harness (installed or screen fallback). | S | 2 | B3, B7 |
| API-4 | Hook installation for Claude Code (a state-reporting hook writing the state file) is one command and removes cleanly. | S | 1 | B7 |

### 5.12 Network access requests (NET)

A sandbox session's egress is default deny. Today a denied connection is invisible: the agent sees a 403, guesses, and the owner edits the allow file by hand. This section lets the agent ask, and a person decide, with a trail.

| ID | Requirement | Pri | Ph | Mock |
|---|---|---|---|---|
| NET-1 | The session's own `airlock` MCP server (reached through the egress container, like the git MCP) offers a tool `request_access(host, port, reason)`. It only files a request and grants nothing. It returns at once with the request id and status `pending`; a second tool `access_status(id)` returns `pending`, `granted`, `denied` or `expired`. | M | 1 | F1 |
| NET-2 | A pending request appears in the inbox (INB-1) as its own kind, "wants network", showing host:port, the reason (plain text, length limited), the session, owner and waiting time, with Approve, Reject (two clicks, as INB-2) and Peek. | M | 1 | B2, F1 |
| NET-3 | Approve appends exactly the requested `host:port` to the session's egress allow file (read by the proxy on every connection), with an optional expiry (default one hour; 0 = until stop). Reject records the refusal. Both are audited in the session's chain as `egress.grant` and `egress.deny` with the deciding user, host, port and reason. A request nobody decides within a timeout (default 15 minutes) becomes `expired` and is audited. | M | 1 | F1 |
| NET-4 | Validation: host must be a DNS name (letters, digits, dots, hyphens, at most 253 characters), port 1 to 65535; IP literals, wildcards, userinfo, schemes, paths and anything else are refused when filed. Hosts and ranges that can never be granted: loopback, link-local and the cloud metadata address, private ranges, and names of the control plane. The same check runs again when approving. The reason is truncated at 300 characters, stripped of control characters, passed through `redact()`, and always rendered as text. | M | 1 | F6 |
| NET-5 | Limits: at most 5 pending requests per session, and a repeated request for a host:port that was denied in the last 10 minutes is answered `denied` without a new inbox item. Only the owner or an operator may decide (a new action `net` in the roles table). A viewer sees the request but not the buttons. | M | 1 | F4 |
| NET-6 | Denied connections are logged: the egress proxy writes one line per refused CONNECT (time, host:port, reason) to a bounded file in the session's egress directory, and the controller turns new lines into `egress.denied` audit events (host, port, count; repeated denials of the same target are folded). Replay (OBS-1) shows them in its egress lane marked DENIED. | M | 1 | D2 |
| NET-7 | A grant is removed with its session: stop, sleep and kill empty the dynamic part of the allow file (MCP servers keep their own rules), audited as `egress.revoke`. A woken session does not get grants back. An expired grant is removed by the controller, and the proxy never needs a restart. | M | 1 | F4 |
| NET-8 | The proxy's error body says how to ask: a refused CONNECT answers 403 with a short text naming `request_access` (so the agent's tool error is self-explanatory). | S | 1 | |
| NET-9 | CLI: `airlock access list [--session S]`, `airlock access grant|deny REQUEST`, `airlock access add SESSION host:port [--ttl S]` (an operator adding a grant without a request; same validation, same audit). All `--json` capable. | S | 1 | E4 |

## 6. Non-functional requirements

| ID | Requirement |
|---|---|
| NFR-1 Security | No new endpoint weakens the UI hardening of `tests/test_ui_hardening.py`: per-start token, loopback or configured host, Origin check on POST, no text from sessions, nodes or MCP servers inserted as markup. |
| NFR-2 Least power | The console never gives an agent more than its template. Spawn, fork, crew and MCP connect are checked against the template and the parent. |
| NFR-3 Secrets | No secret value is stored, logged, shown or sent in an API response. Peek, replay and audit pass `redact()`. MCP tokens are hashed at rest. |
| NFR-4 Audit | Every state-changing action (spawn, stop, kill, send, broadcast, approve, reject, connect, rename) writes an audit record with the acting user. The chain still verifies. |
| NFR-5 Untrusted input | Text received from agents, nodes, MCP servers, CI and other sessions is data. It is escaped on output and labelled when forwarded to an agent. |
| NFR-6 Performance | The fleet list with 50 sessions renders in under 1 s on the controller host. State collection makes one `docker inspect` and one `docker stats` call for all sessions (as `session_stats` does) and is cached for 2 s. |
| NFR-7 Availability | Controller restart does not stop sessions. Sessions are rediscovered (LIF-11). A failing node or docker call degrades one row, not the page. |
| NFR-8 Compatibility | Existing sessions, config files and CLI keep working. New config keys are optional. |
| NFR-9 Accessibility | Every action reachable by keyboard; state is never shown by color alone. |
| NFR-10 Privacy | Session visibility defaults to private to the owner on a shared host. A viewer never sees another user's secrets or MCP tokens. |
| NFR-12 UI quality | Every page of the console is exercised in a real browser (Playwright, Chromium): no console errors, no failed requests, no horizontal overflow at 1280 px and 390 px, key interactions work, and a screenshot per page is kept for a person to review. |
| NFR-11 Testability | Every requirement of phase 1 has an automated test that needs no docker, no network and no real AWS (fakes), plus a small set of docker integration tests marked `integration`. |

## 7. Data model additions

Session state JSON (`~/.airlock/sessions/<id>.json`) gains optional fields; old files load unchanged.

```
owner: str                      # acting user at start
group: str
template: str
role: "" | planner | worker | reviewer
parent: str | null
mcp: [server id]
budget_usd: float | null
ttl: {"idle_sleep_s": int, "remove_s": int} | null
seen: {user: ts}                # for done-unseen
```

Network access requests are files under the session directory `access/` (one JSON per request: id, host, port, reason, state, asked_at, decided_by, decided_at, expires_at) and `egress/denied` (bounded log written by the proxy); grants are lines in `egress/allow`.

New files per session under its state directory: `agent-state.json` (hook-reported state, written inside the sandbox, read-only to the
agent's other paths), `events.jsonl` is the existing audit chain (no new store). Quotas and visibility live in the config file
(`fleet:` block). MCP servers live in `mcp_servers:`. No new database in phase 1.

## 8. Interfaces

HTTP (all JSON, all under the existing token and Origin rules):

```
GET  /api/fleet                       sessions with state, owner, mcp, spend, flags, summary
GET  /api/fleet/inbox                 needs-you items
POST /api/fleet/inbox/{id}/decide     approve | reject
GET  /api/fleet/sessions/{sid}/peek?lines=N
POST /api/fleet/sessions/{sid}/send   {"text": "..."}
POST /api/fleet/broadcast             {"ids": [...], "text": "..."}
POST /api/fleet/sessions/{sid}/kill
GET  /api/fleet/sessions/{sid}/changes
GET  /api/fleet/sessions/{sid}/replay
GET  /api/fleet/nodes
POST /api/fleet/spawn                 {"template":..., "node":..., "count":..., "task":...}
```

Pages: `/` (fleet), `/inbox`, `/nodes`, `/mcp`, `/replay/{sid}`, `/settings` (existing pages keep their URLs).

## 9. Assumptions and constraints

- Python 3.12, FastAPI, no new runtime service. Docker is the sandbox runtime; tests use fakes.
- The agent image gains `tmux` (INT-1). Existing images keep working with `peek` and `send` reporting "not available for this session".
- State by hook needs the harness hook; without it the console says the state is a heuristic and never claims `blocked`.
- The shared host is Linux, login by directory user, no Docker on that host itself: running the console against a remote Docker host or against sessions on other nodes is a deployment question, an open question, not decided here.
- Cost data depends on the harness; where absent the console shows "n/a", not zero.

## 10. Out of scope for this specification

A hosted service, billing, native mobile, replacing the harness, running the pen-test agent (a separate task), changing the reference MCP gateway itself, and the deployment of the shared host.

## 11. Traceability

Mock feature IDs to requirements: A1 FLT-1; A2 LIF-2; A3 LIF-1; A4 FLT-12; A5 INT-1, FLT-7, LIF-11; A6 LIF-9; A7 INT-6, INT-7; A8 LIF-10; A9 LIF-4; A10 FLT-8, FLT-11;
A11 LIF-6; B1 FLT-2, FLT-9; B2 INB-1, INB-3; B3 INB-7; B4 FLT-5, INB-4; B5 OBS-2; B6 NOD-1; B7 FLT-3, FLT-4, API-4; B8 FLT-6; C1, C2 INT-5; C3 INT-3, INT-4;
C4 INT-2; C5 INB-6; C6 INT-8; C7 INT-10; C8 INT-9; D2, F7 OBS-1; D4 CHG-1, CHG-4; D5 CHG-5; D6 CHG-6, MCP-6; D7 CHG-2; D8 CHG-3; E1 TSK-1; E2 FLT-10, LIF-8;
E4 TSK-3, API-2; E6 LIF-8; E7 TSK-2; F1 INB-2; F2 MCP-1; F4 LIF-3, LIF-5; F6 GOV-3, GOV-5, MCP-9; F8 GOV-4; F9 GOV-1, GOV-2; G1 OBS-2; G2 OBS-4; G3 OBS-3;
H1 API-1; H2 plugins (not required: covered by TSK-3 CLI); H3 NOD-3; H4 NOD-2; H5 MCP-1 to MCP-3, MCP-10; H6 MCP-3, MCP-6, MCP-8; H7 MCP-4, MCP-5, INB-8; I1 LIF-7, NOD-1, NOD-4, NOD-5; I2 FLT-8, MCP-7.
