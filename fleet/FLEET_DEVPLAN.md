# Fleet console: development plan

Status: draft 1, 2026-12-10. Implements the phase 1 requirements of the [SRS](FLEET_SRS.md). Verified by the
[test plan](FLEET_TESTPLAN.md). Phase 2 requirements are listed at the end and are not scheduled here.

## 1. Working method

One step at a time, in order. Each step is done by one agent working on its own branch:

1. Create `fleet/<step>-<slug>` from the current `main`.
2. The agent reads the SRS requirements named in the step and the files named in its brief, writes the tests first (or with the code),
   implements, and runs the **whole** suite (`uv run pytest -q`) until it is green apart from the known baseline failure (step F0 fixes that).
3. The agent commits on the branch (small commits are fine) and does **not** merge or push.
4. The controller of the plan (the person or session driving it) reviews the diff against the brief and the NFRs, re-runs the whole suite,
   then **squash-merges** into `main` with one commit message `Fleet F<n>: <title>` (body: requirement IDs, what changed, tests added),
   and pushes `main`.
5. The branch is deleted. The next step starts from the new `main`.

Browser tests (NFR-12): from F10 on, every step that adds or changes a page also adds a case to `tests/ui/` (Playwright, marked `ui`). F10 adds the suite and backfills F1 to F4 and the existing pages. Playwright and Chromium are a dev dependency only (dependency group `dev`), never a runtime one.

Definition of done for every step: acceptance criteria met; the step's tests in the test plan exist and pass; the whole suite passes;
no new dependency without a line in the commit message; NFR-1 (UI hardening tests) still pass; docs updated where behaviour changed
(README section "Fleet", the SPEC section that the step touches, the config example); the SRS traceability still true.

Constraints for every agent brief:

- Python 3.12, FastAPI, existing helpers (`ui_kit.py` patterns P1 to P9, `Audit`, `redact`, `session.py` state files). No new service, no database.
- No secret values in state, logs, responses or tests. No `confirm()` in the UI. Text from sessions, nodes, MCP servers is escaped.
- Tests use fakes for docker, AWS and the network. Anything needing real docker is marked `integration`.
- Do not touch `medium/` (untracked, not ours).
- New config keys are optional; an old config file must load unchanged (NFR-8).

## 2. Steps (phase 1)

### F0. Baseline: green suite

Status: done. Commit subject: "Fleet F0: green baseline, shared test fakes, req marker, coverage script".

Goal: the suite starts and ends green so every later failure is ours.
Work: find why `tests/test_sources.py::test_source_changes_are_audited` fails (the audit row has no `node` key where the test expects one,
or the reverse) and fix the code or the test, whichever is wrong, with a one-line reason in the commit.
Also: register a `req` pytest marker in `pyproject.toml`; create `tests/fleet_helpers.py` with the fakes of the test plan section 2 (`fake_session` moved from `tests/test_ui_prod.py`, `FakeDocker`, `FakeClock`, `write_hook_state`, `fake_approval`, `SECRET`); add `scripts/check_req_coverage.py` that lists phase 1 SRS requirement IDs that no test marks with `@pytest.mark.req("ID")` (report only until F9, then it fails the release check).
Acceptance: `uv run pytest -q` passes with 0 failures; the helpers import; the coverage script runs and prints the uncovered IDs.
Size: small.

### F1. Fleet state model and API (FLT-1, 2, 3, 4, 5, 6, 7, 11, LIF-11, API-1 part)

Status: done. Commit subject: "Fleet F1: state model, GET /api/fleet, airlock fleet, state chip and owner in session tables".

Goal: one function answers "what state is each session in, and why".
Work:
- `airlock/fleet.py`: `SessionRow` (id, mode, owner, group, template, parent, status, state, state_source, reason, since, unseen, flags, node(s), task, harness, mcp, budget, spend, ctx), `collect(cfg) -> list[SessionRow]`, `summary(rows)`.
- State derivation in this order: stopped or error status; hook state file `<session dir>/agent-state.json` (schema `{"state": "working|idle|blocked", "ts": float, "detail": str}`, ignored if older than 10 minutes); pending approvals of the session (blocked, source `gateway`); heuristic from container CPU and last audit event (working or idle, never blocked). `done` is a transition: a session that was `working` and is now `idle` is `done` until `mark_seen(user)`.
- `stuck` (no audit event or state ts for `fleet.stuck_after_s`, default 900, while `working`) and `detached` (live agent container, no `docker exec` client; for now: no tmux client, detected in F3, until then always false) as flags.
- Optional session-state fields from SRS section 7, set at start: `owner` from `AIRLOCK_USER`, else the OS user; `group`, `template`, `parent`, `mcp`, `budget_usd`, `ttl`, `seen`.
- Rediscovery (LIF-11): `collect` works from state files and one `docker inspect` plus one `docker stats` call, so it survives a controller restart.
- `GET /api/fleet` (rows + summary) and `airlock fleet [--json]`.
- The EC2 and PROD session tables gain an owner column and the state chip (with reason as tooltip) and the flag tags; the existing running/stopped chip logic is replaced, not duplicated.
Acceptance: unit tests for every derivation branch and ordering; `/api/fleet` returns rows for sandbox and gateway sessions from fake state files; a corrupted or stale hook file is ignored; `blocked` is never returned from the heuristic; the tables render the chip and escape every field.
Size: large.

### F2. Needs-you inbox (INB-1, 2, 3, 4, API-1 part)

Status: done. Commit subject: "Fleet F2: needs-you inbox (page, API, nav badge, CLI)".

Goal: every pending decision in one page.
Work:
- `airlock/inbox.py`: `items(cfg)` aggregating `gateway.list_approvals` of every gateway session, pending proposals (`proposals.py`) and finished-unseen sessions; item = id, kind (`approval`, `proposal`, `done`), session, owner, tool, args (redacted), risk (`read`, `mutating`, `question`), age.
- `decide(item_id, decision, user)` calling `gateway.decide_approval` or `proposals.decide`; audited with the acting user; unknown or already decided items refuse with a message.
- `GET /inbox` page, `GET /api/fleet/inbox`, `POST /api/fleet/inbox/{id}/decide`; nav badge with the count on all pages; two-click Reject (P6); Peek link; "Mark seen" for done items.
- `airlock inbox [--json]`.
Acceptance: approvals created by a fake `ApprovalQueue` appear, get decided, disappear; the audit has user and decision; a stranger without the UI token gets 403; args are redacted and escaped; badge count equals item count.
Size: medium.

### F3. Peek, send, broadcast, tmux-backed harness (INT-1, 2, 3, 4, 10, FLT-7, API-2 part)

Status: done. Commit subject: "Fleet F3: peek, send, broadcast, tmux-backed claude terminal, detached flag".

Goal: talk to a session without attaching, and survive a closed tab.
Work:
- `agent-image/Dockerfile` installs `tmux`. The "claude" terminal command becomes `tmux new-session -A -s main <claude command>`; the "shell" command stays a plain shell. `session.CLAUDE_CMD` is updated accordingly; sessions on an old image fall back to the old command (probe `command -v tmux`).
- `airlock/fleet.py` (or `peek.py`): `peek(sid, lines)` = `docker exec air-agent-<sid> tmux capture-pane -p -t main -S -N`, passed through `redact()`, truncated; `send(sid, text, user)` = `tmux send-keys -l` then `Enter`, refused when the session's state is `blocked` or tmux is missing, audited (`session.send`, user, text); `broadcast(ids, text, user)` one `send` per id, owners only unless operator (F4 adds roles; until then owner only).
- `detached` flag: tmux reports zero attached clients.
- Endpoints `GET /api/fleet/sessions/{sid}/peek`, `POST .../send`, `POST /api/fleet/broadcast`; a Peek panel on the session (live refresh every 2 s while open); the broadcast field in the bulk bar (P4); keys `j k x Enter b n ? 1-9` as in the mock.
- `airlock peek <session>`, `airlock send <session> <text>`.
- Follow-up from F2: the inbox's Peek and Review links point at `/audit/<session>` until this step; repoint them to the new peek panel (one line in `ui_inbox.row_html`).
Acceptance: with a fake docker, the exact argv for capture and send is asserted; output with a planted secret is redacted; send to a blocked session is refused; audit rows exist; image has tmux (a static check of the Dockerfile text); keys never run while typing in an input.
Size: large.

### F4. Ownership, roles, visibility, quotas (GOV-1, 2, LIF-7, NOD-4, NOD-5, FLT-8, MCP-7 part)

Status: done. Commit subject: "Fleet F4: roles, visibility, quotas, acting user in the audit".

Goal: safe to share one host.
Work:
- Config `fleet:` block (all optional): `users: {name: operator|viewer}` (default role owner-or-operator rules below), `default_visibility: private|team|everyone` (default `private`), `max_sessions_per_user`, `quotas: {user: n}`, `node_slots: {node: n}` and a `stuck_after_s`.
- `fleet.acting_user(request)` (config `fleet.user_header` for a reverse proxy, else the OS user of the controller) and `fleet.can(user, action, row)`; every state-changing endpoint of the fleet console and the existing session stop, remove, name, bulk actions check it.
- Enforcement in `start_session`: per-user and per-node limits; a refused start names the limit and the holders.
- Fleet list: "mine / all" filter and group-by owner; visibility hides rows from users who may not see them (API and UI), including peek.
- Shared-host notice (NOD-5) text on the nodes page and in the README.
Acceptance: a table-driven permission test (role x action x ownership x visibility); a user at quota cannot start; a viewer cannot send or stop; a session of user A is absent from user B's `/api/fleet` when private; existing single-user setups behave exactly as before (default config).
Size: large.

Follow-ups from F4: the node, environment and source-folder edit endpoints and the Settings page are not role-checked (only session endpoints and the quota edit are); extend `can` with an `admin` action for them in F5, since spawn touches the same pages. Spend per user (NOD-4) is n/a until a cost source exists (phase 2, OBS-2).

Follow-ups from F10: node-row controls and the PROD decision buttons are still shown to viewers (the server refuses with 403); hide them, and add a PROD-as-viewer browser case. The peek API does not expose the blocked state, so the send button is not disabled for a blocked session (the server refuses); expose `state` in the peek response and disable the button. The browser fixture runs a locally installed Chromium revision; pin the Playwright version to match when CI exists.

### F5. Templates, spawn, groups, idle TTL, kill (LIF-1, 2, 4, 5, FLT-11, API-2 part)

Status: done. Commit subject: "Fleet F5: templates, spawn, idle TTL, kill switch, group edit, admin action".

Goal: one-click, bounded starts and a real stop button.
Work:
- Config `templates:`: `{name: {harness, image, egress, mounts, budget_usd, idle_sleep_s, remove_after_s, mcp: [ids], setup (ignored in phase 1, validated), secrets: [names], description}}`; unknown keys refused; `airlock config validate` covers it.
- `POST /api/fleet/spawn`, a Spawn form in the UI (template cards, node, count 1 to 8, name, group, task), `airlock spawn --template T --node N [--count K] [--task ...]`. Spawn goes through `start_session` (so F4 limits apply). The template cannot be loosened by the request.
- Idle TTL: `sweep` puts idle sessions past `idle_sleep_s` to sleep (stop containers, keep workspace) and removes them after `remove_after_s`; both audited.
- Kill switch `POST /api/fleet/sessions/{sid}/kill` and a two-click button: revoke ssh key, MCP tokens (F7), egress, stop; audited as `session.kill`.
- Group field editable in place (P1 pattern).
Acceptance: a spawn request that asks for a wider egress or more budget than the template is refused; count above 8 refused; sweep behaviour under a fake clock; kill leaves no key and no container (fakes) and writes the audit record.
Size: large.

Follow-ups from F5: `env_refresh` and the per-session `kube-refresh` are not admin-gated; sleep has no wake action (add Wake to the session menu in F6 or later); budget is recorded only (hard stop is phase 2); `revoke_mcp_tokens` in kill is a stub to fill in F7; a gateway or stopped session's peek poll answers 409 and logs a browser console error (return 200 with `state` instead).

### F6. Nodes view and summary strip (NOD-1, 2, FLT-9)

Status: done. Commit subject: "Fleet F6: nodes view, summary strip, collect cache, wake, admin gates".

Goal: capacity at a glance.
Work: `GET /nodes` page and `/api/fleet/nodes` joining `nodestats` (load, cores, memory, disk), EC2 state (existing AWS helpers), and session slot use; red thresholds (load above cores, disk 85% or more) shown with text as well as color; "▶ start" chip for a stopped instance using the existing `/nodes/aws/start`; the summary strip (state counts, stuck, overlapping, spend today, slots) above the fleet list, each count a filter.
Follow-up from F2: the nav badge calls `inbox.count()` (a full `fleet.collect`) on every page render; add the 2 s cache of NFR-6 for the whole `collect` result (keep an uncached path for tests that assert exact docker call counts).
Acceptance: rendering from fake stats; thresholds; the start chip posts to the existing endpoint; the strip counts equal `summary()`.
Size: medium.

### F7. MCP registry and session wiring (MCP-1, 2, 3, 5 part, 6, 9, 7 part)

Status: done. Commit subject: "Fleet F7: MCP registry, per-user tokens, session wiring, connect and disconnect".

Goal: sessions use only the MCP servers their template allows, and nothing else.
Work:
- Config `mcp_servers:` `{id: {name, url, auth: token|oauth-gateway, production: bool, tools: {name: read|mutating}, policy: {tool: off|allow|ask}}}`; validation; production servers default read=allow, mutating=ask. No token values in the file: `token_env` names an environment variable at most.
- At start the session's MCP list = template `mcp` narrowed by the request. The session directory gets a generated `.mcp.json` listing only those servers with `Authorization: Bearer ${MCP_TOKEN_<ID>}` (the value is passed as a container environment variable from the owner's token store, never written to the workspace); the egress allowlist gains each server's host and nothing else.
- Connect and disconnect for a running session (owner or operator): updates the list, `.mcp.json` and allowlist, audited (`mcp.connect`, `mcp.disconnect`); tokens of a killed or stopped session are dropped.
- `GET /mcp` page: registry table, tools with risk, who uses what; the session list shows an MCP column; `/api/fleet` carries `mcp`.
- The replay and peek views label MCP-originated text as untrusted (MCP-9) via a shared helper.
Acceptance: a session never gets a server outside its template; a disconnected server disappears from `.mcp.json` and from the egress allowlist; token values never appear in state files, audit, API output or peek (planted-secret test); one user's token store is not read for another user's session (MCP-7); config validation refuses unknown tools and missing hosts.
Size: large.

Follow-up from F6: Wake restarts a slept session without the `mirrors` egress profile because the session record does not store `egress` (the safe direction: narrower); record the profile in `fleet_fields` when a template sets it and pass it on wake. The Wake of a session whose node was removed from the config fails with the start error and stays asleep.

Follow-ups from F7: MCP `ask`/`off` policies are recorded but not enforced on direct connections (needs the gateway, phase 2, MCP-4); a `claude` already running in a pane must be restarted to see a connected server's token; sessions started before F7 have no egress file and refuse connect until restarted; spawn does not pre-check the owner's tokens in `plan()` (the start refuses and reports "started 0 of N"): pre-check and say which server lacks a token.

### F8. Changes, collisions and gate (CHG-1, 2, 3)

Status: done. Commit subject: "Fleet F8: changes, collisions, gate (CHG-1, 2, 3)".

Goal: see what an agent changed, avoid two agents editing the same file, and know if it is fit to merge.
Work:
- `changes(sid)`: `git -C <workspace> diff --numstat` plus untracked files, per repository in the workspace; output escaped.
- `collisions(rows)`: two live sessions whose changed file sets on the same repository (same origin URL or same source path) intersect; flags on both rows naming file and peer; `POST /api/fleet/sessions/{sid}/pause` only sets the peer's `paused: true` flag, shown on its row and in the owner's inbox; the console never stops or deletes work for a collision.
- Gate: template `gate: {tests: cmd, lint: cmd, types: cmd}`; `POST .../gate/run` runs each in the sandbox with a timeout and records pass, fail, or not run in the session state; output redacted.
- UI: Changes tab on the session panel with file list, collision banner, gate chips; the fleet list shows the overlap tag.
Acceptance: numstat parsing on fixtures including renames and binary files; collision detection table test; gate runner with a fake docker (pass, fail, timeout); every command string from a template is run as a single argv via `sh -c` inside the container only, never on the host.
Size: medium.

### F9. Replay (OBS-1)

Status: done. Commit subject: "Fleet F9: replay (OBS-1)". `scripts/check_req_coverage.py` now exits 1 for an uncovered phase 1 requirement; API-4 (hook installation) is listed in its `WAIVED` table, not counted as covered, because the session directory is mounted read-only into the agent container and the plan does not say where a hook may write: it needs a decision (options: a small writable state mount used only for `agent-state.json`, or a controller-side channel such as `docker exec` writing the file). Until then the state heuristic and gateway approvals drive the chips; the hook path is read by the controller but nothing installs the writer. The egress lane of Replay stays empty until the egress proxy emits audit events.

Goal: show what a session did.
Work: `replay(sid)` reads the session's audit chain, classifies events (tool, egress, approval, git, message, mcp, system), marks denied egress, verifies the chain; `/replay/{sid}` page with a scrubbable timeline (plain HTML and a little JS, no external script) and lanes per kind; `/api/fleet/sessions/{sid}/replay`; a Replay link on every session.
Acceptance: fixture audit files classify correctly; a tampered file shows "chain broken"; denied egress is visible without color; large files are paged.
Size: medium.

### F10. Browser tests (NFR-12)

Status: done. Commit subject: "Fleet F10: Playwright browser tests for the console pages (NFR-12)".

Work: `tests/ui/` with a session-scoped fixture that starts the real app (uvicorn) on a free loopback port with a temporary `~/.airlock` (fake session records, audit files, hook state files, a fake `docker` on PATH that returns canned output) and the UI token cookie; Playwright (sync API, Chromium) added to dependency group `dev`; pytest marker `ui`, deselected by default and run with `uv run pytest -m ui`. A helper `visit(page, path, width)` that fails the test on any console error, page error or failed request, and on horizontal overflow (`scrollWidth > innerWidth`), and saves a screenshot to `tests/ui/shots/<name>-<width>.png` (git-ignored).
Cases: every page (`/`, `/prod`, `/inbox`, `/sessions/<id>/peek`, `/settings`, `/audit/<id>`) at 1280 and 390 px; state chips carry text; inbox approve, two-click Reject (first click arms, second posts), Mark seen; peek refresh updates text, send box posts, injected markup stays text; bulk bar select and broadcast, Enter in the broadcast field does not stop sessions; keys j k x Enter b n ? work and are ignored while an input has focus; rename in place; viewer role sees no write buttons and a hidden session is a 404 page; quota edit on Settings.
Acceptance: `uv run pytest -m ui` passes on a dev host; default `uv run pytest -q` is unchanged and still passes; screenshots exist for every page and width.
Size: medium.

### F11. Network access requests (NET-1 to NET-9)

Status: done. Commit subject: "Fleet F11: network access requests (NET-1 to NET-9)".

Work: `airlock/netaccess.py` (validation of host and port with the never-grant list; request files under `<session dir>/access/`; grant, deny and expiry; `egress/allow` rewritten atomically as MCP lines plus unexpired grants; the denied-log reader). Tools `request_access` and `access_status` on the session's `airlock` MCP server: reuse the host-side relay the git MCP already uses (the agent talks only to `egress`); if the git MCP is not started for a session without writable git folders, start a small MCP server for every sandbox session (it must hold no credentials and file requests only). `egress_proxy.py`: a bounded denied log (cap file size and line length, fold repeats) and a 403 body that names `request_access`. Inbox: a new item kind with Approve and two-click Reject through the existing decision path and the `net` role action. Replay: `egress.denied`, `egress.grant`, `egress.deny`, `egress.revoke` classified into the egress lane (the lane stops being empty). Revoke on stop, sleep and kill. CLI `airlock access`. README section "Network access requests". UI strings are plain text; the reason never becomes markup.
Acceptance: T-F11-1 to T-F11-14 pass; an old session without `access/` loads unchanged; the proxy still starts with only `ALLOW`.
Size: large.

Follow-ups left out on purpose:
- The proxy does not refuse a granted name that later resolves to a private range (DNS rebinding): it only refuses loopback and link-local, because MCP registry servers are written to the same file and may legitimately sit on private addresses. The controller checks the resolution at approval. Fix: write grants and MCP lines to separate files, or mark the dynamic lines, and block private ranges for the dynamic ones.
- Port restrictions: a grant is any port the agent names (validated 1-65535); a deny-list of risky ports (22, 25, 3306 ...) or an allow-list per template is not built.
- The host-side MCP process and the controller both append to the audit chain (as the git tool did before); a lock file around `Audit.log` would remove the rare fork.
- Sessions started before F11 cannot ask; there is no in-place upgrade (stop and start again). Gateway (PROD) sessions are out of scope.
- The inbox "Approve" always uses the default expiry (one hour); a custom expiry is available through the API field `ttl` of `inbox.decide`, the CLI `--ttl` and "Until session stops", not as a field in the page.
- T-F11-14 drives the proxy, the allow file and the controller with real docker, and files the request through the function the MCP tool calls; it does not run a full session (ssh node, agent image) or the relay and bearer-token transport (covered by the gwserver and gitmcp unit tests).

### F12. Session names in headings, titles and URLs (FLT-13, FLT-14)

Status: done. Commit subject: "Fleet F12: session names in headings, titles and URLs (FLT-13, FLT-14)".

Goal: a session called `finviz` is called `finviz` on every page about it, and `/sessions/finviz/peek` works.
Work: `airlock/ui_names.py` (`display_name`, `heading`, `title`, `resolve`, `redirect_for_name`); the peek, replay, audit and terminal pages use it for the heading and the `<title>` and for the name to id 303 on their GET route. The resolver sees only sessions the acting user may see, refuses ambiguous names and names equal to a session id, and puts only the hex id in `Location`. README Fleet section.
Acceptance: T-F12-1 to T-F12-9 pass.
Size: small.

Follow-ups left out on purpose:
- The links the UI generates still use the id (stable across renames); the session table could show the name in the URL bar only through the redirect.
- The changes panel has no heading of its own; it sits under the peek heading, which carries the name.

## 3. Order and dependencies

F0 -> F1 -> F2 -> F3 -> F4 -> F10 -> F5 -> F6 -> F7 -> F8 -> F9 -> F11 -> F12 (F11 needs F2 inbox, F4 roles, F7 egress file, F9 replay). F4 sits before F5 and F7 because spawn, kill and MCP all need the acting user and
the permission checks. F6 and F9 are independent of each other and could swap.

## 4. Phase 2 (specified, not scheduled)

Approvals and audit ingestion for MCP servers outside AirlockAI (MCP-4, 5 part, 8, 10, INB-8), subagents and crews (FLT-10, LIF-8), fork and side chat
(INT-6, 7), share link (INT-8), palette and transcript search (INT-9, OBS-4), phone layout and notification settings (INB-6, 7), budgets as a hard stop
(LIF-3), setup scripts (LIF-6), teleport (LIF-9), schedules and triggers (LIF-10), add machine (NOD-3), PR creation and CI feedback and secret scan (CHG-4 to 6),
tasks board, learnings and the agent CLI (TSK-1 to 3), canary secrets, vetting and the injection suite (GOV-3 to 5), usage and OpenTelemetry (OBS-2, 3), settings page (API-3), `INB-5`.

## 5. Risks

| Risk | Mitigation |
|---|---|
| State heuristics wrong | Hook first; heuristics never say `blocked`; every state shows its source and reason. |
| tmux changes how users reach claude | The shell command is unchanged; old images keep the old command; F3 tests both. |
| Shared-host permission mistakes | F4 table-driven test over every role, action and visibility; default `private`. |
| MCP token leakage | Tokens only in container env, never in files; planted-secret tests in F7 across state, audit, API, peek. |
| Scope growth | Phase 2 is explicit. A step that needs a phase 2 item stops and reports. |
| Docker not available in CI | Fakes for all unit tests; `integration` tests optional. |
