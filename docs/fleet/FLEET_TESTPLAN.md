# Fleet console: test plan

Status: draft 1, 2026-12-10. Verifies the phase 1 requirements of the [SRS](FLEET_SRS.md), built by the [development plan](FLEET_DEVPLAN.md).

## 1. Strategy

- **Automated first.** Every phase 1 requirement has at least one automated test that needs no docker, no network, no real AWS (NFR-11). Docker, AWS, time, the filesystem under `~/.airlock` and the network are faked.
- **Levels.**
  1. Unit: pure functions (state derivation, permission table, config validation, numstat parsing, collision detection, audit classification).
  2. Component: modules with fake docker (`session.docker` patched to record argv and return canned output), fake state files and fake audit files in `tmp_path`.
  3. API and UI: FastAPI `TestClient` through the existing `client` fixture, asserting JSON and rendered HTML (escaping, chips, badge counts, two-click buttons).
  4. Security: extends `tests/test_ui_hardening.py` style checks to every new endpoint (token, Origin, role, escaping, redaction).
  5. Integration (marked `integration`, optional, needs docker): tmux in a real agent image, peek and send round trip, kill leaves nothing behind.
  6. Browser (marked `ui`, needs Playwright and Chromium, NFR-12): the real app on a loopback port with fakes; checks console errors, failed requests, overflow at 1280 and 390 px, key interactions and screenshots (section 3, F10).
  7. Manual acceptance on the shared host (section 6).
- **Baseline.** Before F0 the suite has 306 tests, 305 pass, 1 fails (`test_source_changes_are_audited`). F0 makes it 0 failures. Each step's exit criterion includes: all earlier tests still pass, count of tests only grows.
- **Where.** New files `tests/test_fleet_*.py`, one per area. Shared helpers in `tests/fleet_helpers.py` (fake sessions, fake docker, fake clock, planted-secret constant).

## 2. Test data and fakes

| Helper | Purpose |
|---|---|
| `fake_session(tmp, id, mode, status, **fields)` | already exists in `tests/test_ui_prod.py`; moved to `fleet_helpers` and extended with owner, group, template, mcp. |
| `FakeDocker` | records `docker(...)` calls, returns scripted stdout for `inspect`, `stats`, `exec ... tmux capture-pane`, `exec ... tmux send-keys`, `exec ... git diff --numstat`. |
| `FakeClock` | patched `time.time` for TTL, stuck and stale-hook tests. |
| `write_hook_state(sid, state, ts)` | writes `agent-state.json`. |
| `fake_approval(session, tool, risk)` | creates `inbox/approvals/<id>.json` through the real `ApprovalQueue` file format. |
| `SECRET = "sk-planted-0123456789"` | registered with `register_secret`; asserted absent from every API response, state file, audit line and peek output. |

## 3. Test cases by step

IDs: `T-<step>-<n>`. "Req" links to the SRS. All are automated unless marked (I) integration or (M) manual.

### F0. Baseline

| ID | Case | Req |
|---|---|---|
| T-F0-1 | `uv run pytest -q` reports 0 failures and at least 306 passed. | - |

### F1. State model and API

| ID | Case | Req |
|---|---|---|
| T-F1-1 | Stopped or error status gives `stopped`, whatever else exists. | FLT-2 |
| T-F1-2 | Fresh hook file `working` gives `working`, source `hook`; `idle` gives `idle`. | FLT-3 |
| T-F1-3 | Hook file older than 10 min is ignored and the heuristic is used. A corrupted JSON file is ignored without error. | FLT-3 |
| T-F1-4 | A pending approval gives `blocked`, source `gateway`, reason naming the tool; deciding it removes `blocked`. | FLT-3, 4 |
| T-F1-5 | Heuristic path never returns `blocked` for any input combination (property-style loop over CPU, last-event ages). | FLT-4 |
| T-F1-6 | `working` then idle becomes `done` and `unseen`; `mark_seen(user)` makes it `idle`; another user still sees it unseen. | FLT-5 |
| T-F1-7 | `working` with last event older than `stuck_after_s` gets the `stuck` flag; a fresh event clears it. | FLT-6 |
| T-F1-8 | `collect()` makes exactly one `inspect` and one `stats` call for 50 fake sessions. | NFR-6 |
| T-F1-9 | Sessions written by the old format (no owner, group, ...) load and show owner of the controller user. | NFR-8 |
| T-F1-10 | A session whose container is gone is reported, not dropped; one failing session does not fail `collect`. | LIF-11, NFR-7 |
| T-F1-11 | `GET /api/fleet` returns rows and summary for sandbox and gateway sessions; `airlock fleet --json` matches it. | FLT-1, API-1, API-2 |
| T-F1-12 | The session tables render state chip, owner, flags; a task name `<script>x</script>` is escaped. | FLT-1, NFR-5 |
| T-F1-13 | Group can be set and appears in the API; summary counts per state are right. | FLT-11, FLT-9 |

### F2. Inbox

| ID | Case | Req |
|---|---|---|
| T-F2-1 | Pending approvals of two gateway sessions appear oldest first with tool, risk, owner, age. | INB-1 |
| T-F2-2 | Approve via `POST /api/fleet/inbox/{id}/decide` flips the file to approved; audit has `inbox.decide`, user, decision. | INB-2, NFR-4 |
| T-F2-3 | Reject needs the confirm field set (two-click pattern: the first POST without it is refused with the question). | INB-2 |
| T-F2-4 | Deciding an unknown or already decided id returns a clear error, no change. | INB-2 |
| T-F2-5 | Args containing the planted secret are redacted in page and API. A tool name with markup is escaped. | NFR-3, NFR-5 |
| T-F2-6 | Nav badge on `/`, `/prod`, `/settings`, `/inbox` equals the item count and is absent at 0. | INB-3 |
| T-F2-7 | A done-unseen session is listed; "Mark seen" removes it. | INB-4 |
| T-F2-8 | Pending proposals appear and decide through `proposals.decide`. | INB-1 |
| T-F2-9 | No token cookie or wrong Origin on the decide POST gives 403. | NFR-1 |

### F3. Peek, send, broadcast

| ID | Case | Req |
|---|---|---|
| T-F3-1 | `peek` runs `docker exec air-agent-<sid> tmux capture-pane -p -t main -S -N` (argv asserted) and returns the text. | INT-2 |
| T-F3-2 | Peek output with the planted secret is redacted; output above the cap is truncated with a marker. | INT-2, NFR-3 |
| T-F3-3 | `send` issues `send-keys -l` with the text and then `Enter`; text with newlines and quotes is passed as one argv element, not through a shell. | INT-3 |
| T-F3-4 | `send` to a `blocked` session is refused with the reason; to a session without tmux is refused with "not available". | INT-3, INT-1 |
| T-F3-5 | `send` writes audit `session.send` with user and text (redacted). | NFR-4 |
| T-F3-6 | Broadcast to three ids sends three times and writes three audit rows; ids the user does not own are skipped and reported. | INT-4 |
| T-F3-7 | `Dockerfile` contains `tmux`; the claude command wraps in `tmux new-session -A -s main`; the shell command does not. | INT-1 |
| T-F3-8 | `detached` flag set when tmux reports zero clients, cleared with one. | FLT-7 |
| T-F3-9 | Pages and endpoints reject missing token and Origin; the Peek panel escapes terminal text (ANSI and markup). | NFR-1, NFR-5 |
| T-F3-10 | Keyboard handler ignores keys while an input has focus (static check of the script and a DOM test if available). | INT-10 |
| T-F3-11 (I) | Real image: start tmux, send `echo hi`, peek shows `hi`, kill the client, the process survives. | INT-1 |

### F4. Ownership, roles, quotas

| ID | Case | Req |
|---|---|---|
| T-F4-1 | Table test: for roles {owner, operator, viewer, stranger} x actions {see, peek, send, stop, kill, decide, rename} x visibility {private, team, everyone}, the allowed set equals the specified matrix. | GOV-1 |
| T-F4-2 | `acting_user` from the configured header; missing header falls back to the OS user; header ignored unless configured. | GOV-2 |
| T-F4-3 | Every state-changing endpoint writes the user into the audit record. | GOV-2, NFR-4 |
| T-F4-4 | A user at `max_sessions_per_user` is refused at start with a message naming the limit. | LIF-7 |
| T-F4-5 | A node at `node_slots` is refused and names the holders. | LIF-7 |
| T-F4-6 | A private session of A is absent from B's `/api/fleet`, `/` and peek (404, not 403). | NFR-10 |
| T-F4-7 | Default config (no `fleet:` block) behaves as before: single user sees and does everything. | NFR-8 |
| T-F4-8 | Mine/all filter and group-by owner; the filter survives in the URL. | FLT-8 |
| T-F4-9 | Quota edit by an operator persists in the config file; by a non-operator is refused. | NOD-4 |
| T-F4-10 | The nodes page and README contain the shared-host notice. | NOD-5 |

### F5. Templates, spawn, TTL, kill

| ID | Case | Req |
|---|---|---|
| T-F5-1 | A template with an unknown key, a negative budget or a missing field fails `config validate` with the key named. | LIF-1 |
| T-F5-2 | Spawn from a template calls `start_session` with the template's image, egress and mounts. | LIF-2 |
| T-F5-3 | Request asks for wider egress, extra mount or higher budget than the template: refused. | LIF-2, NFR-2 |
| T-F5-4 | `count` 0 or 9 refused; 3 starts three, names suffixed, all in the same group. | LIF-2 |
| T-F5-5 | F4 limits apply to spawn (quota refusal midway stops the rest and reports how many started). | LIF-7 |
| T-F5-6 | Sweep with FakeClock: idle past `idle_sleep_s` is stopped with workspace kept; past `remove_after_s` removed; busy sessions untouched; both audited. | LIF-4 |
| T-F5-7 | Kill: ssh key revoked, MCP tokens dropped, egress and containers removed (fake docker calls asserted), state `stopped`, audit `session.kill`. | LIF-5 |
| T-F5-8 | Kill is two-click in the UI (first POST refused without confirm). | LIF-5 |
| T-F5-9 | `airlock spawn --template T --node N --json` prints the new ids. | API-2 |
| T-F5-10 | Group edited in place; blank clears it. | FLT-11 |

### F6. Nodes view

| ID | Case | Req |
|---|---|---|
| T-F6-1 | Page renders load, cores, memory, disk, slots from fake stats; load above cores and disk 85% or more carry a text marker as well as a class. | NOD-1, NFR-9 |
| T-F6-2 | A stopped instance shows the start chip, which posts to the existing endpoint; an in-progress action shows the pulsing state. | NOD-2 |
| T-F6-3 | One failing node (stats error) shows "unreachable" and does not break the page. | NFR-7 |
| T-F6-4 | Summary strip numbers equal `summary(rows)`; each count links to a filter. | FLT-9 |

### F7. MCP

| ID | Case | Req |
|---|---|---|
| T-F7-1 | Valid registry loads; unknown tool risk, missing URL, plaintext token key, duplicate id all fail validation with the key named. | MCP-1 |
| T-F7-2 | Production server defaults: read tools allow, mutating ask; explicit policy overrides. | MCP-1 |
| T-F7-3 | Spawn requesting a server not in the template: refused. Narrowing allowed. | MCP-2, NFR-2 |
| T-F7-4 | Session `.mcp.json` lists only its servers; auth uses `${MCP_TOKEN_<ID>}`; no token value in the file. | MCP-2, 6 |
| T-F7-5 | Egress allowlist contains each server host and no extra host. | MCP-2 |
| T-F7-6 | Disconnect removes the server from `.mcp.json` and the allowlist and audits `mcp.disconnect`; connect likewise. | MCP-3, 5 |
| T-F7-7 | Planted secret as a token: absent from state JSON, audit, `/api/fleet`, `/mcp` page, peek. Present only in the container env of the fake docker call. | MCP-6, NFR-3 |
| T-F7-8 | User B's session never reads user A's token store entry (path and env var assertions). | MCP-7 |
| T-F7-9 | Stop and kill drop the session's token env and audit it. | MCP-6 |
| T-F7-10 | Replay and peek wrap MCP-originated text with the "untrusted" label. | MCP-9 |
| T-F7-11 | `/mcp` page lists servers, tools with risk, users; escapes names. | MCP-1, NFR-5 |

### F8. Changes, collisions, gate

| ID | Case | Req |
|---|---|---|
| T-F8-1 | numstat parser on fixtures: normal, rename `a => b`, binary `-\t-`, no changes, non-git workspace. | CHG-1 |
| T-F8-2 | Untracked files are listed. Paths with markup are escaped. | CHG-1, NFR-5 |
| T-F8-3 | Two live sessions on the same repo with an intersecting file: both flagged, naming file and peer; different repos or disjoint files: no flag; a stopped peer: no flag. | CHG-2 |
| T-F8-4 | `pause` sets the peer flag and notifies, and does not stop or remove anything (fake docker saw no stop). | CHG-2 |
| T-F8-5 | Gate runs each template command via `sh -c` inside the container only; pass, fail (exit code), timeout recorded; output redacted. | CHG-3 |
| T-F8-6 | Gate commands never run on the host (no `subprocess` call outside `docker`). | CHG-3, NFR-2 |

### F9. Replay

| ID | Case | Req |
|---|---|---|
| T-F9-1 | Fixture audit file classified into tool, egress, approval, git, message, mcp, system. | OBS-1 |
| T-F9-2 | Denied egress is marked with the text "DENIED", not only color. | OBS-1, NFR-9 |
| T-F9-3 | Chain verified marker; a flipped byte shows "chain broken". | OBS-1 |
| T-F9-4 | A 20,000-event file is paged (page size 500); page 2 works. | NFR-6 |
| T-F9-5 | Replay respects visibility (F4): another user's private session is 404. | GOV-1 |
| T-F9-6 | The page uses no external script or style. | NFR-1 |

### F10. Browser tests

| ID | Case | Req |
|---|---|---|
| T-F10-1 | Every page loads at 1280 and 390 px with no console error, page error or failed request, and no horizontal overflow. | NFR-12 |
| T-F10-2 | A screenshot per page and width is written; the run fails if one is missing. | NFR-12 |
| T-F10-3 | Inbox: Approve posts and the row disappears; Reject needs a second click; Mark seen removes a done row; the nav badge updates. | INB-2, INB-3, INB-4 |
| T-F10-4 | Peek: text refreshes after a change in the fake pane; markup in the pane stays text; send posts and the box clears; send is disabled when blocked. | INT-1, INT-2 |
| T-F10-5 | Session tables: state chip text per state, bulk bar select and broadcast, Enter in the broadcast field never stops sessions. | FLT-1, INT-3 |
| T-F10-6 | Keys j k x Enter b n ? work and are ignored while an input has focus. | NFR-9 |
| T-F10-7 | Roles: a viewer sees no write buttons; a hidden session gives the same 404 page as a missing one; quota edit works for an operator and is absent for others. | GOV-1, GOV-2, NOD-4 |

### F11. Network access requests

| ID | Case | Req |
|---|---|---|
| T-F11-1 | `request_access` files a pending request and returns its id at once; `access_status` follows it through granted, denied and expired. Nothing is added to the allow file until a person approves. | NET-1 |
| T-F11-2 | The inbox lists the request with host:port, reason, session, owner and age; Approve and two-click Reject use the decision path; the nav count includes it. | NET-2, INB-1 |
| T-F11-3 | Approve appends exactly `host:port` (and nothing else) to the allow file; the proxy allows it on the next connection without restart (test the proxy function with the file). Expiry removes the line. Audit has `egress.grant` with the user. | NET-3 |
| T-F11-4 | Reject and expiry audit `egress.deny` and `expired`; the agent sees `denied` or `expired`. | NET-3 |
| T-F11-5 | Validation table: IP literals, wildcards, schemes, userinfo, paths, ports 0 and 65536, over-long names, loopback, metadata, private ranges and control-plane names are refused when filed and again when approved (a hand-edited request file is refused too). | NET-4 |
| T-F11-6 | Reason: control characters removed, truncated at 300, secrets redacted, markup stays text in the inbox page. | NET-4, NFR-5 |
| T-F11-7 | Six pending requests: the sixth is refused; a host denied a minute ago is answered `denied` with no new item. | NET-5 |
| T-F11-8 | A viewer sees the item with no buttons; a POST by a viewer or a stranger is refused; the owner and an operator can decide; a hidden session is a 404. | NET-5, GOV-1 |
| T-F11-9 | The proxy writes a bounded denied log (size cap, folded repeats, no secrets); the controller turns it into `egress.denied` audit events; Replay shows them marked DENIED in the egress lane. | NET-6, OBS-1 |
| T-F11-10 | Stop, sleep and kill remove grants and keep the MCP lines; a woken session starts without grants; `egress.revoke` is audited once. | NET-7 |
| T-F11-11 | The refused CONNECT body names `request_access`. | NET-8 |
| T-F11-12 | CLI `airlock access list|grant|deny|add`, `--json`; `add` applies the same validation and audit. | NET-9 |
| T-F11-13 | Browser: the request appears in the inbox, Approve removes the row, a second request is rejected with two clicks, markup in the reason stays text, 1280 and 390 px with no overflow. | NET-2, NFR-12 |
| T-F11-14 | Docker integration (`integration`): a session's agent gets 403 for a host, files a request, a grant lets `curl` through the proxy, a revoke closes it again. | NET-1, NET-3, NET-7 |

### F12. Session names in headings, titles and URLs

| ID | Case | Req |
|---|---|---|
| T-F12-1 | A named session's peek, replay, audit and terminal pages have the name first and the id second in the heading and `name - Page` as the title; an unnamed one shows the id only, as before. | FLT-13 |
| T-F12-2 | Markup in a name (set through the rename route or written into the session file) stays text on every page, title included. | FLT-13, NFR-5 |
| T-F12-3 | Rename changes the heading and title on the next load. | FLT-13 |
| T-F12-4 | `/sessions/<name>/peek`, `/term?cmd=claude`, `/replay/<name>`, `/audit/<name>` answer 303 to the id URL, query kept. | FLT-14 |
| T-F12-5 | Ambiguous name, unknown name, name of a hidden session and a name equal to another session's id: no redirect, the same 404 body as a missing id. | FLT-14, GOV-2 |
| T-F12-6 | A name visible once to this user but also used by a hidden session still redirects, to the visible one. | FLT-14, GOV-2 |
| T-F12-7 | POST to a name path is not routed; the API and websocket routes accept ids only. | FLT-14 |
| T-F12-8 | `Location` contains only the hex id, never the name. | FLT-14 |
| T-F12-9 | Browser (1280 and 390 px): `/sessions/<name>/peek` lands on the id URL, heading and tab title show the name; same for the terminal title and replay. | FLT-13, FLT-14 |

## 4. Cross-cutting tests (run at every step)

| ID | Case | Req |
|---|---|---|
| T-X-1 | `tests/test_ui_hardening.py` passes unchanged. | NFR-1 |
| T-X-2 | New endpoints are enumerated from the app routes; each is called without token, with a bad Origin (POST), and as a stranger: all refused. | NFR-1 |
| T-X-3 | Markup injection sweep: a session whose every string field is `"><img src=x onerror=1>` renders with no unescaped `<img`. | NFR-5 |
| T-X-4 | Planted-secret sweep over every JSON endpoint and page. | NFR-3 |
| T-X-5 | Audit chain verifies after a scripted run of spawn, send, decide, kill. | NFR-4 |
| T-X-6 | Old config and old session files from `tests/fixtures/` load unchanged. | NFR-8 |
| T-X-7 | Performance: `collect` + render of 50 fake sessions under 1 s (generous bound, run as a smoke test). | NFR-6 |
| T-X-8 | Every state is distinguishable without color (text label present in each chip). | NFR-9 |

## 5. Exit criteria

Per step: the step's table passes; the whole suite passes; test count increased by at least the number of cases in the step's table;
T-X tests pass; from F10 on `uv run pytest -m ui` passes; the squash commit lists the requirement IDs covered. Per release (after F9): every phase 1 requirement of the SRS
has at least one passing test in section 3 (generated check: a script greps the SRS IDs against `tests/` docstrings or markers
`@pytest.mark.req("FLT-3")`; any phase 1 ID without a marker fails the check), the manual script of section 6 is done once, and the integration tests pass on a host with docker.

## 6. Manual acceptance (M) on the shared host or a dev host

1. Start two sessions as two users from templates; confirm each sees only their own (private default) and an operator sees both.
2. Make one wait for an approval; confirm the badge, the inbox row and the `blocked` chip with its reason; approve; confirm it resumes.
3. Peek a working session; send a prompt; close the browser tab; reopen and confirm the session continued and shows `detached` while no client is attached.
4. Start sessions until a quota refuses one; confirm the message names the limit and holder.
5. Let a session idle past its TTL; confirm sleep, then removal; check the audit.
6. Kill a session; confirm no container, ssh key, or MCP env remains.
7. Edit the same file from two sessions on one repo; confirm both rows flag the overlap.
8. Open the replay of a finished session; deny an egress call from inside it; confirm the DENIED row.
9. Connect and disconnect an MCP server on a running session; confirm `.mcp.json` and the egress allowlist change, and that no token value is visible in peek or replay.

## 7. Defect handling

A failing test blocks the merge of its step. A bug found later gets a test first, then a fix commit on a `fleet/fix-<slug>` branch squash-merged like a step.
A requirement found untestable is escalated to the SRS owner for rewording, not skipped.
