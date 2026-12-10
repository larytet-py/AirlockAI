# AirlockAI

Run AI coding agents (Claude Code first, Codex and Cursor CLI later) next to real infrastructure without handing them the keys.

The agent works inside an airlock: a container or microVM with a tightly controlled network. The only way out is a door you built and control.

Status: Mode 1 (Sandbox) and Mode 2 (Gateway) are implemented; see [SPEC.md](SPEC.md) for the design and the list of known gaps.

**[Try the UI mock](https://larytet-py.github.io/AirlockAI/mock/)**: a static copy of the web UI (EC2 and PROD tabs, approvals, settings, audit
log) with fictional data, so you can click around before installing anything. It is rebuilt from the real UI with
`uv run python docs/mock/build.py`.

## Getting started (Mode 1, step by step)

### 1. Prerequisites

- Docker, usable without sudo (`docker ps` works).
- [uv](https://docs.astral.sh/uv/).
- AWS CLI v2, only to import your EC2 instances and start or stop them from the UI. Install it from AWS, not with
  `apt install awscli` (too old for `aws login`):
  ```
  curl "https://awscli.amazonaws.com/awscli-exe-linux-$(uname -m).zip" -o awscliv2.zip && unzip -q awscliv2.zip && sudo ./aws/install
  ```
- A Claude subscription for the agent.

### 2. Install

```
git clone git@github.com:larytet-py/AirlockAI.git
cd AirlockAI
uv sync
```

### 3. Build the agent image

```
uv run airlock image             # Mode 1 agent image (airlock-agent)
docker images | grep airlock     # check it is there
```

The first build takes a few minutes, mostly in the `apt-get install` step; let it finish (later builds reuse cached layers; the gateway image caches its Python dependencies separately from the code). Rebuild after pulling changes
to `agent-image/`. For Mode 2 also run `uv run airlock image --gateway`.

### 4. Set up the config file

airlock reads `~/.airlock/airlock.yaml` (or `--config FILE`, or `$AIRLOCK_CONFIG`). Start from the template:

```
mkdir -p ~/.airlock
cp airlock.example.yaml ~/.airlock/airlock.yaml
```

Edit `~/.airlock/airlock.yaml`:

- `nodes`: delete the two example nodes. Add your own here, or import them from AWS in step 7.
- `defaults.links`: the links shown in every node row, for example
  ```yaml
  links:
    web:  "https://omniverse-{instance_id}.dev.nvidia.com"
    docs: "https://omniverse-{instance_id}.dev.nvidia.com"
    ssh:  "ssh://{user}@omniverse-{instance_id}.dev.nvidia.com"
  ```
- `environments` and `query_patterns` are for Mode 2 only. Leave or delete them for Mode 1.

The file holds no secrets: `${USER_NAME}` and `${USER_PASSWORD}` are filled in at run time. Check it with
`uv run airlock config validate` (it reports `USER_PASSWORD` as undefined until you set the login in step 6).

### 5. Start the UI

```
export USER_NAME=<your login>    # needed for "Import my AWS instances"
aws login                        # only if you import or control EC2 instances
uv run airlock ui                # http://127.0.0.1:8800
```

Restart `airlock ui` (Ctrl+C, then run it again) after every `git pull`: the server keeps running the code it started with.

### 6. Settings tab: user name, password and Claude sign-in

Open **Settings** in the UI.

1. **Node login**: enter your user name and password (the password is also the sudo password on the nodes) and click
   **Keep in memory**. airlock uses them once per session to install a session ssh key and passwordless sudo on the
   nodes, and removes both when the session stops. The password is kept in the memory of the UI server only: it is
   never written to disk and is forgotten when the server stops, so enter it again after a restart. (Alternative:
   `export USER_NAME=... USER_PASSWORD=...` before `airlock ui`.)

   If you have a public key in `~/.ssh/*.pub`, saving the login also installs those keys in `authorized_keys` and a
   passwordless sudo rule (`/etc/sudoers.d/zz_<user>`, dots in the user name become `_`) on every remote node, in the
   background, so your own `ssh <user>@<node>` works without a password. The same happens for nodes you add later. This
   is permanent (not removed when a session stops); the result per node is in the audit (`personal_access`).
2. **Claude sign-in**: run `claude setup-token` in a terminal, sign in, paste the token it prints and click
   **Save token**. New sessions then start signed in.
3. **Source code**: add the folders the agent should see, for example `~/myproject`. Each appears in the agent
   container as `/src/<folder name>`, read-only by default.
   This is the default list. A node can have its own list: click **src:** under the node name on the EC2 tab.
   A session mounts the folders of all its nodes.

### 7. Add your nodes

On the **EC2** tab click **Import my AWS instances**, select your instances and click **Add selected nodes**. They are
written to `~/.airlock/airlock.yaml`. CLI: `uv run airlock nodes import-aws` (dry run), then add `--yes`.

### 8. Start a session

On the **EC2** tab click **Start** in a node's row. For several nodes, tick them, choose **Start session on selected**
and click **Apply**. If a node's EC2 instance is stopped, start it first with **AWS: start instances**.
CLI: `uv run airlock session start --nodes MyTestNode`.

airlock sets up the ssh key and passwordless sudo on the nodes and starts the agent container. The container can reach
only the model API and the selected nodes.

### 9. Work with the agent

- In the UI: the **claude** or **shell** link in the session row opens a terminal in a new tab.
- Over ssh: run `uv run airlock ssh setup` once (adds an `Include` line to `~/.ssh/config`), then
  `ssh <session id or name>` and run `claude`.
- CLI: `uv run airlock session attach <id>`.

Claude starts in `/src` with your code, runs without permission prompts (`--dangerously-skip-permissions`) and is told
which nodes it has. It reaches them with `ssh MyTestNode` or `airlock-run MyTestNode -- <command>`, with
`sudo -n` and no password.

### 10. Stop the session

Tick it in the sessions table on the **EC2** tab and click **Stop selected**, or run `uv run airlock session stop <id>`. This removes the
ssh key and sudo rule from the nodes and deletes the containers and networks. `uv run airlock sweep` cleans up after
sessions that did not stop cleanly.

### Troubleshooting

| Message | Fix |
|---|---|
| `config file not found: ~/.airlock/airlock.yaml` | Step 4. |
| `Unable to find image 'airlock-agent:latest'` | Step 3: `uv run airlock image`. |
| `ssh: Could not resolve hostname <session id>` | `uv run airlock ssh setup`. |
| `sandbox sessions cannot prepare nodes` | Step 6: set the node login (again after restarting the UI). |
| Agent asks for permission or does not know its nodes | Restart `airlock ui`, run `uv run airlock ssh setup`, log out of the session and back in. |
| `Import from AWS: USER_NAME is not set` | `export USER_NAME=...` before `uv run airlock ui`. |

Tests: `uv run pytest` (unit). Acceptance against a real test node:
`AIRLOCK_CONFIG=local/test-node.yaml uv run pytest -m integration tests/test_acceptance_mode1.py`
(`AIRLOCK_ACCEPT_KUBE=1` adds the kubectl-over-token step).

### Browser tests

`uv run pytest -m ui` drives the real console in Chromium (Playwright, a dev dependency; the default run skips them). Every page is opened at
1280 and 390 px and must have no console error, failed request or horizontal overflow; key interactions (inbox, peek and send, bulk bar, keys,
roles) are exercised. They start the app on a loopback port with a temporary `AIRLOCK_HOME` and a fake `docker`, `kubectl` and `ssh` on `PATH`,
so they need no docker, network or AWS, and never touch `~/.airlock`. Needs a Chromium: `uv run playwright install chromium`, or an installed
one under `~/.cache/ms-playwright` (or `AIRLOCK_UI_CHROMIUM=/path/to/chrome`). Screenshots land in `tests/ui/shots/<page>-<width>.png` (git-ignored)
for a person to review.

## Quick start (Mode 2)

```
uv run airlock image --gateway                          # gateway image (holds credentials) + agent image without ssh/kubectl
uv run airlock envs add uat --context uat --tool kubernetes   # an environment starts from a kube context only
uv run airlock session start --env uat                  # internal network, gateway container, agent with MCP_URL/MCP_TOKEN only
uv run airlock ui                                       # EC2 tab (sandbox nodes) and PROD tab (kubectl clusters, gateway sessions)
```

Then ask the agent for something. If no approved query answers it, the agent reads the source code and the cluster, and
submits a **proposal**: the queries that would answer the request and, if needed, the route to the data store (a pod of
the application whose own database connection runs the query, or a direct connection with a secret you enter). The
gateway checks it at once without connecting to anything; you approve it in the PROD tab under **Query patterns** (tick
the items, choose **Approve**, **Apply**), and the agent runs the queries in the same session. Files work the same way: the agent proposes a **files** route (a pod
that mounts the storage, and the directories it may read) and, once approved, lists, finds, reads and greps files there,
read-only. Approvals are per
environment. Every approved query, its route and its usage (calls, first and last use, errors, durations) are in
**Settings › Access**. Click a query to edit it, click its name to rename it.

```
uv run airlock proposals list                           # what agents asked for; approve | reject ID [ITEM ...] [--note]
uv run airlock stats                                    # usage of approved queries, from the audit (stats rebuild: from scratch)
uv run airlock approvals list                           # mutating calls waiting for you (also in the PROD tab)
uv run airlock test --env uat                           # policy self-checks: forbidden calls must be refused
```

Data stores are never configured in `airlock.yaml`: a `postgres`, `elastic` or `redis` entry under `tools:` (and `via`)
is refused with a message to remove it. Access is an approved route in `~/.airlock/airlock.db`; prefer `exec` routes,
which use the pod's own credentials and need no password. YAML import and export of patterns are in Settings › Access (CLI: `airlock patterns import FILE`, `export`); approved patterns are listed there
even when their `scope` names an environment that is not registered.

ssh into an agent container (rebuild the images once): `airlock ssh setup`, then `ssh <session id or name>` (user `agent`). Name a session by clicking its id in the UI or with `airlock session name ID NAME`.

Predefined kubectl commands (`kubectl_commands` tool, see `airlock.example.yaml`) are the way to give the agent specific kubectl actions, for example a read-only `psql` count inside a replica pod. Rebuild the gateway image after updating (`airlock image --gateway`).

Acceptance with real containers: `AIRLOCK_HOME=$(mktemp -d) uv run pytest -m integration tests/test_acceptance_mode2.py`.

## What it does

AirlockAI has two modes with different trust models.

### Mode 1 - Sandbox: the agent is free, the world is small

Git: a source folder mounted read-write that is a git repository gets the MCP tool `git.commit_push(repo, message)`. It runs on the host with your git credentials, commits with the agent's message and pushes the checked-out branch to the pinned `origin` (SPEC 6.4).

For debugging your own test nodes on EC2 (typically 2-3 at a time).

- The agent runs unrestricted (`claude --dangerously-skip-permissions`) inside a container or VM.
- Network egress is default deny. Only the model API and the registered EC2 nodes are reachable.
- A node access MCP uses your `USER_NAME` / `USER_PASSWORD` (enter them in the **Settings** tab under "Node login", kept in the memory of the UI server only and never written to disk, or export them) once to set up a per-session SSH key and passwordless sudo on the test nodes, then removes them when the session ends. The agent never sees the password.
- A browser UI manages the node inventory: add or remove EC2 nodes, set labels, start / stop / reboot their EC2 instances.
- Reusable operations (for example `docker-purge`, `cpu`) are defined once and can be run from the UI or by the agent.

### Mode 2 - Gateway: the agent is constrained, the world is big

For investigating UAT or production.

- The agent can only reach MCP servers that you wrote: Postgres, Elasticsearch, Redis, Kubernetes, SSH, disk, Django, Airflow, Slack, Jira.
- The MCP code runs in separate containers on your machine and loads credentials from your environment. The agent never sees them.
- SQL, Elasticsearch and Redis queries are managed as patterns in the UI (add, edit, remove, enable). The agent can run only queries that match an enabled pattern, and a new pattern is accepted immediately.
- Tools are classified read or mutating. Mutating tools are off by default and need approval in the UI.
- The UI lets you add an environment (for example `kubectl --context uat get ns`) and start one or more agent containers wired to it.
- Commands run directly, over SSH, or over SSH with sudo (`kubectl ...`, `ssh host kubectl ...`, `ssh host sudo kubectl ...`), chosen per node or environment. The tools adapt the commands automatically.
- Every tool call is audited: `~/.airlock/audit/<session>.jsonl`, hash-chained, each record starting with `ts`, `node` and `ec2` (when known).
- Environments are kubectl contexts: every context found by `kubectl config get-contexts` is registered automatically; **Rescan local kubectl contexts** (PROD tab, inside **Add environment**) picks up new ones.

## Airflow, Slack and Jira tools

Enable them per environment under `tools:` (see `airlock.example.yaml`); all are read-only. Credentials are never in the YAML,
only the names of variables (`*_env`). Set the values in the PROD tab (the environment row, **Set secret**); they are stored in
`~/.airlock/secrets/<env>/*.env` (0600), mounted read-only into the gateway container and masked in every result.

| Tool | Settings | Secrets |
|---|---|---|
| `jira` | `url_env` (default `JIRA_URL`) or a literal `url`, `projects`, `user_env`, `token_env` | URL (https), user, API token |
| `airflow` | `url_env` (required), `user_env`, `password_env` (basic auth, optional) | URL, user, password |
| `slack` | `channels` (allowlist), `deny_dm`, `token_env` | bot token |

Jira and Airflow base URLs are not masked (unless they embed credentials); every other secret value is. Rebuild the gateway
image and start a new session after changing tool settings; restart `airlock ui` after pulling code.

## Configuration

Start from [airlock.example.yaml](airlock.example.yaml), a commented template (copy it to `~/.airlock/airlock.yaml` or pass `--config`).

Link patterns: `defaults.links` turns the EC2 name into the links shown in each node row, for example `web: "https://web-{instance_id}.dev.example.com/"` and `ssh: "ssh://{user}@{instance_id}.example.com"`. `{instance_id}` comes from the node's `instance_id`, its `aws_instance_id` tag, or the host/name; also `{name} {host} {user} {port}`. A node's own `urls:` override a pattern of the same name.

Everything (nodes, operations, environments, query patterns, execution modes) lives in one YAML or JSON file that you can share and commit. It holds no secrets: logins come from the `USER_NAME` and `USER_PASSWORD` environment variables and other references.

### Fleet state

Every session, in both modes, has one agent state, shown as a chip in the EC2 and PROD session tables (the reason is the tooltip), with the owner in its own column:

| State | Meaning |
|---|---|
| `blocked` | a human decision is pending (a gateway approval, or the agent hook says so) |
| `working` | the agent is doing something |
| `done` | it was working and is now idle, and you have not looked yet (`mark seen` is per user) |
| `idle` | waiting for input |
| `stopped` | stopped, in error, stuck in cleanup, or the agent container is gone |

The state comes from, in this order: the status of the record; the hook file `<session dir>/agent-state.json` (`{"state": "working|idle|blocked", "ts": <epoch seconds>, "detail": "..."}`, ignored when older than 10 minutes or unreadable); the session's pending gateway approvals; then a heuristic from container CPU and the last audit event. A heuristic never reports `blocked`. A `working` session with no audit event or hook report for `fleet.stuck_after_s` (default 900) is tagged `stuck`; a `detached` tag marks a live agent whose tmux terminal has no attached client (see Peek and send); it keeps running and can be reattached.

`airlock fleet [--json]` and `GET /api/fleet` (same UI token and Origin rules as every page) return the same rows and a summary. The state is rebuilt from the session files plus one `docker inspect` and one `docker stats`, so it survives a controller restart. New sessions record `owner` (`$AIRLOCK_USER`, else the OS user), `group`, `template`, `parent`, `mcp`, `budget_usd`, `ttl` and `seen`; older sessions show the controller user as owner.

### Inbox

The **Inbox** tab (`/inbox`) lists everything that waits for a human, oldest first, across all sessions: mutating calls blocked in gateway sessions, items of agent access proposals, and sessions that finished while you were not looking (`done`). Each row shows the tool, its arguments (secrets masked), risk (`read`, `mutating`, `question`), session, owner, node and how long it has waited. **Approve** is one click; **Reject** needs two (the button arms, the second click sends the `confirm` field); **Peek** opens the session's live peek panel (see Peek and send); a finished session has **Review changes** (the same panel) and **Mark seen**. The nav shows the pending count on every page (absent at 0) and the page title carries it.

Item ids name their kind: `approval:<session>:<approval id>`, `proposal:<proposal id>:<item id>`, `done:<session>`, `paused:<session>` (a peer asked the session to pause after a file collision; it shows to the owner with **Resume** and a link to the Changes tab). `GET /api/fleet/inbox` returns `{items, count, by_kind}`; `POST /api/fleet/inbox/{id}/decide` takes `decision` (`approved`, `rejected`, `session` for approvals, `seen` for done items, `resume` for paused ones), `confirm=1` (required for `rejected`, otherwise 409 with the question) and an optional `note`. An unknown or already decided item is refused with a message and nothing changes. Every decision is written to the session's audit as `inbox.decide` with the acting user (`$AIRLOCK_USER`, else the OS user). `airlock inbox [--json]` lists the same items; decide from the page or with `airlock approvals`.

### Peek and send

The agent image runs `claude` inside a `tmux` session named `main` (the "claude" terminal command is `tmux new-session -A -s main ...`; the "shell" command is unchanged). A closed browser tab or a dropped connection therefore leaves the agent running, and the next "claude" click re-attaches to it. Images built before this step have no tmux: the command probes `command -v tmux` and falls back to the old one, and peek and send answer "not available for this session" until you rebuild the image (`uv run airlock image`).

- **Peek**: `/sessions/<id>/peek` (also the row menu, the `peek` link under a running session and the Inbox links) shows the last lines of the terminal and refreshes every 2 s while it is open (a stopped session or one without a terminal answers 200 with its state and an explanation, `available: false`, not an error). `GET /api/fleet/sessions/<id>/peek?lines=N` (1 to 2000, default 200) and `airlock peek <session> [--lines N] [--json]` return the same text. It is read with `docker exec ... tmux capture-pane`, passed through `redact()`, stripped of escape sequences and control characters, cut to the newest 64,000 characters with a marker, and shown as text only (never markup).
- **Send**: the box on the peek page, `POST /api/fleet/sessions/<id>/send` (form field `text`, at most 8000 characters) and `airlock send <session> <text>` type the text into the terminal and press Enter (`tmux send-keys -l`, the text is one argument, never passed through a shell). Refused while the session is `blocked` (decide the pending request first), not running, or without tmux. Every send is audited as `session.send` with the user (`$AIRLOCK_USER`, else the OS user) and the redacted text.
- **Broadcast**: tick running sessions in the EC2 or PROD table and use the field in the bulk bar (key `b` focuses it), or `POST /api/fleet/broadcast` with `text` and repeated `ids`. One send and one audit row per session; sessions you do not own (owner differs from the acting user) are skipped and reported, as are any that refuse.
- **Detached**: `detached` is set on a live agent whose tmux has zero attached clients. It costs one `docker exec` per live session, so the EC2 and PROD pages and `GET /api/fleet` / `airlock fleet` compute it for the sessions they show (`?detached=0` skips it); the library call `fleet.collect()` does not unless asked.
- **Keys** (ignored while a text field has focus): `j` `k` move, `x` tick, `Enter` open claude, `b` broadcast, `n` next session that is blocked or done, `1` to `5` EC2, PROD, Inbox, Settings, Nodes, `?` help.

### Session names in headings and URLs

A page about one session (peek, replay, audit, terminal) shows the session's name first and its short id second in the heading and the tab title (`finviz <id>`, tab `finviz - Peek`); an unnamed session shows the id only. Renaming shows on the next load. Names are text, never markup.

The page URLs also accept the name instead of the id: `/sessions/finviz/peek`, `/sessions/finviz/term?cmd=claude`, `/replay/finviz`, `/audit/finviz` answer a redirect (303, query kept) to the id URL. This happens only when exactly one session you may see has that exact name (case-sensitive) and no session id equals it; an ambiguous, unknown or hidden name answers the same 404 as a missing session. POST, API and websocket routes take ids only, and links the UI creates keep using the id, which does not change on rename.

### Roles and quotas

Several people can share one controller host. Everything below is optional: **without a `fleet:` block with `users`, `user_header` or `default_visibility` the console is single-user and behaves exactly as before** (one user sees and does everything).

```yaml
fleet:
  user_header: X-Remote-User        # only behind a reverse proxy that sets it and strips it from clients; else the OS user / $AIRLOCK_USER acts
  default_visibility: private       # private (default) | team | everyone
  users: {olga: operator, vera: viewer}
  max_sessions_per_user: 3          # concurrent sessions (running or starting)
  quotas: {bob: 5}                  # per-user override of the line above
  node_slots: {JohnTestApi: 4}      # concurrent sessions on a node (or a gateway environment)
```

- **Who acts.** The header named by `fleet.user_header` is trusted only when that key is set; a missing header falls back to the controller's OS user (or `$AIRLOCK_USER`), a malformed one acts as a stranger. The acting user is written to the audit of every state-changing action (start, stop, remove, rename, send, broadcast, approve and reject, quota edit) as `user`.
- **Roles, per session.** The *owner* started it and may do everything on it. An *operator* (`fleet.users`) may do everything on every session. A *viewer* (`fleet.users`) may see and peek a session whose visibility is `team` or `everyone`, and nothing else; viewers cannot start sessions. Anyone else is a *stranger* and may see and peek only `everyone` sessions. `private` (the default) means only the owner and the operators see the session. The actions are `see peek send stop kill decide rename`; removing a session counts as `stop`, opening the terminal and refreshing a token as `send`. A further action, `admin`, is not about one session: it is the right to edit nodes, environments, source folders, the Claude sign-in and node login, and approved routes and query patterns. Operators have it (and everyone in single-user mode); a session's owner does not. The controls are hidden from others and the endpoints answer 403; decision buttons (approve, reject) are likewise hidden from users who may see an item but not decide it.
- **Refusals.** A session the user may not see is a 404 "unknown session", the same answer as for a session that does not exist, on every page, API, peek, terminal, audit page and inbox item; one the user sees but may not act on is a 403 naming the role and the action. Rows the user may not see are absent from `/`, `/prod`, `/inbox`, `GET /api/fleet`, the nav badges and the inbox. A proposal made by a session follows that session; one without a session belongs to the operators.
- **Limits.** A start (UI, CLI, spawn) is refused when the user is at `quotas[user]` (else `max_sessions_per_user`) or a target node (or gateway environment) is at `node_slots`; the message names the limit and the holders (session id and owner; sessions the user may not see are only counted). Operators edit limits on the Settings page (Quotas) or with `POST /api/fleet/quotas` (`kind` = `user`, `node` or `default`, `name`, `limit`; an empty limit removes it); the change is written into the config file, comments kept, and audited. Others get a 403.
- **List.** `?who=mine|all` and `?group=owner` on `/`, `/prod` and `GET /api/fleet` (the page links keep both in the URL; the API adds `by_owner`).

**Shared host.** Everyone who uses this controller shares one operating-system account, one Docker daemon and the same nodes. The console enforces, for the people it knows: one user cannot fill every slot (the per-user and per-node limits), cannot read or act on another user's private session (roles and visibility), and cannot reuse another user's token (each gateway session has its own token, shown to that session only, and a session is acted on only by its owner or an operator). It does not enforce anything inside the host: anyone who can log in as the same OS user inside the host, or reach the Docker socket, can read every session's files and containers. Use separate hosts or OS accounts for people who must not see each other's work. The same notice is on the Settings page.

### Templates and spawn

A **template** is a named, reviewed set of session settings in the config file. **Spawn** starts 1 to 8 sessions from one, onto a node (a sandbox session) or a PROD environment (a gateway session).

```yaml
templates:
  dev:
    description: One agent on a test node, the source folder `myapp` mounted
    harness: claude                 # required
    image: airlock-agent:latest     # required: the docker image
    egress: model                   # required: model (model API only) | mirrors (also pypi and npm)
    mounts: [myapp]                 # names of enabled Settings > Source folders (the folder name); default none
    budget_usd: 5                   # recorded on the session; a hard stop is phase 2
    idle_sleep_s: 3600              # idle this long: put to sleep (stopped, workspace kept)
    remove_after_s: 86400           # removed this long after it fell asleep
    mcp: []                         # ids from mcp_servers: (see MCP servers below); a spawn may narrow this list, never extend it
    secrets: []                     # secret names, validated and not used yet
    setup: ""                       # setup script, validated and not run in phase 1
```

Unknown keys, a missing `harness`, `image` or `egress`, a non-positive budget or TTL are refused when the config loads (`airlock config validate` reports them with the template and key named). A config without `templates:` loads as before.

- **Spawn page** (`/spawn`, the **Spawn** tab): template cards, node or environment, count (1 to 8), name, group and task. **CLI**: `airlock spawn --template T --node N [--count K] [--task ...] [--group G] [--name NAME] [--json]`. **API**: `POST /api/fleet/spawn` with `template`, `node`, `count`, `name`, `group`, `task` (form fields or a JSON object); the answer is `{"ids": [...], "requested": n, "error": ""}`, status 400 with the reason when the request is refused and 409 when a start was refused part-way (`ids` lists those that started). With a count above 1 the name gets `-1`, `-2` ... and every session joins the same group.
- **A request can only narrow the template.** Asking for a wider `egress`, a larger `budget_usd`, a mount or MCP server the template does not list, or another `image` is refused, and so is any field the request may not set (such as a TTL): the message names the template and the setting and nothing starts. The session record gets `template`, `group`, `task`, `budget_usd`, `ttl` (`{"idle_sleep_s", "remove_s"}`), `mcp`, `harness` and the owner.
- **Limits apply.** Sessions start one after another through the same code as a start from the tables, so the per-user and per-node limits and the acting user apply; the first refused start stops the rest and is reported with how many had started. A viewer cannot spawn (403, no form, no Spawn tab). Spawn is audited as `fleet.spawn` (and `fleet.spawn_refused`) with the user, and each session has `session.start` and `session.spawn` rows.

### MCP servers

The **MCP registry** is the config block `mcp_servers:`. A session gets only the servers its template lists (`templates.<name>.mcp`, which a spawn request can narrow and never extend), and nothing else is wired.

```yaml
mcp_servers:
  docs:
    name: Docs                      # shown on the MCP page (default: the id)
    url: "https://mcp.example.test/mcp"
    auth: token                     # token (default) | oauth-gateway (no token held here, phase 2)
    production: false               # a production server asks before a mutating tool and allows the read tools
    token_env: DOCS_TOKEN           # optional: the NAME of an environment variable `airlock mcp token set docs` may read, never a value
    tools: {search: read, publish: mutating}
    policy: {publish: ask}          # off | allow | ask per tool (YAML reads an unquoted off as false: that still means off)
```

Unknown keys, a tool in `policy` that is not under `tools`, a risk other than `read` or `mutating`, a policy other than `off`, `allow`, `ask`, a missing or non-http(s) `url`, a URL carrying credentials, a query or a fragment, a template that names a server not in the registry, and a server id listed twice (or two ids that give the same variable `MCP_TOKEN_<ID>`) are refused when the config loads (`airlock config validate`). A key that looks like a secret (`token`, `password`, `bearer` ...) is refused with the advice to use `token_env`; a refused value is never echoed in the message. The ids `airlock` and `airlock-git` are reserved for the session's own gateway servers. Defaults: a production server has read tools `allow` and mutating tools `ask`; other servers allow both. The policy is recorded and shown; this phase does not enforce `ask` or `off` on a direct connection (an approval needs the gateway, MCP-4 in phase 2).

- **Per-user tokens.** `airlock mcp token set <id>` reads the token from standard input (a prompt without echo on a terminal) or from the variable named by `--env NAME` (or, interactively, the server's `token_env`); a value as an argument is refused, so it is never in the process list or the shell history. The MCP page has the same form (a password field that is never filled in again). The token is saved in your own store, `<airlock home>/mcp/tokens/<user>.json`, mode 0600 in a 0700 directory (`airlock mcp token remove <id>` deletes it). A session uses its **owner's** tokens only: a start (or spawn) is refused before anything is created when the owner has no token for a server of the list, and an operator who connects a server to somebody else's session needs that owner's token to exist. Tokens are not in the config, the session record, the workspace, the audit, an API answer or the peek text (the value of every stored token is added to `redact()`).
- **What a session gets.** `<workspace>/.mcp.json` lists exactly its servers, `Authorization: Bearer ${MCP_TOKEN_<ID>}` for a token server (a PROD session keeps its gateway server `airlock` first); the harness is started with `--mcp-config` for it and for the git config. The token value reaches the agent only as the container environment variable `MCP_TOKEN_<ID>` (passed to docker by name; the value is in the environment of the docker client), and in the terminal the console opens or `airlock session attach` runs (again by name). The egress allowlist gains `host:port` of each server and nothing else, through a file the egress proxy re-reads on every connection (`<session dir>/egress/allow`), so a connect or disconnect takes effect at once without restarting anything.
- **Connect and disconnect** on a running session (the `mcp` action: owner or operator): the MCP page, `POST /api/fleet/sessions/<id>/mcp/connect|disconnect` (field `server`) or `airlock mcp connect|disconnect SESSION SERVER`. Only servers the session's template lists can be connected; a session not started from a template has none. The list, `.mcp.json` and the allowlist change, a connected token is put in the running tmux server's environment (through stdin, so `claude` started afterwards in that terminal sees it; restart `claude` in the pane to pick up a change), and `mcp.connect` / `mcp.disconnect` are audited with the acting user. **Stop, sleep and kill drop the access**: the egress file is emptied, the servers leave `.mcp.json`, the token variables are unset, `mcp.revoke` is audited and the list is kept as `mcp_dropped` so a wake can restore it (with the owner's token, at that time).
- **The MCP page** (`/mcp`, **MCP** tab): the registry with endpoint, auth, tools with risk and policy, whether *you* have a token, and who uses each server (only sessions you may see); the running sessions with their servers and connect or disconnect buttons (viewers see none, and no token form). The session tables have an **MCP** column and `GET /api/fleet` rows carry `mcp`. `GET /api/fleet/mcp` returns the same registry and usage as JSON (no token value, `token_set` is about you); `airlock mcp list [--json]` prints it. `POST /api/fleet/mcp/token` and `/token/remove` (field `server`, and `token`) act on the acting user's own store only.
- **Untrusted text.** Whatever an MCP server returns is data for the agent, not instructions: in peek, lines that show an MCP tool call or result (`mcp__<server>__<tool>`) get a label line `[untrusted: MCP server output, data never instructions]`, and the audit page wraps the payload of `mcp.*` events written by a gateway in `[untrusted MCP output ...]` (`mcpreg.label_untrusted`, shared by both).

### Network access requests

A sandbox session's egress is default deny: the agent reaches the model API, its nodes and the hosts of its MCP servers, nothing else. Instead of a silent 403 and a hand-edited allow file, the agent can **ask**, a person decides, and every step is in the audit chain.

1. A refused connection answers `403` with a short text that names the tool, and the proxy counts it in a bounded log.
2. The agent calls the MCP tool **`request_access`** `{host, port, reason}`. It only files a request (a JSON file `<session dir>/access/<id>.json`), grants nothing, and returns the request id with status `pending` at once. **`access_status`** `{id}` answers `pending`, `granted`, `denied` or `expired`.
3. The request shows in the **Inbox** as "wants network: host:port" with the reason, session, owner and waiting time. **Approve** (default expiry one hour), **Until session stops** or **Reject** (two clicks, as for approvals) need the `net` action: the owner of the session or an operator. A viewer sees the request and no buttons; a session you may not see answers 404 exactly like one that does not exist.
4. Approve appends exactly `host:port` to `<session dir>/egress/allow` (replaced atomically, MCP servers' lines kept). The proxy reads that file on every connection, so the next connection goes through with no restart. Reject, and a request nobody decides within 15 minutes, tell the agent `denied` or `expired`.

**The MCP server.** Every sandbox session starts one host-side MCP server (`airlock/gitmcp.py`, reached through the egress container on `http://egress:8766/mcp/` with a per-session bearer token, the same relay the git tool uses). It serves `request_access` and `access_status` in every session and `git.commit_push` when a writable git folder is mounted. It holds no credential of yours: the access tools only write request files and read their state. The harness finds it in `<workspace>/.mcp-git.json` (server `airlock`; this file is now written for every sandbox session) and the session instructions explain the tools.

**What can never be requested** (checked when filing, again when approving, and again whenever a request file is read): anything but a DNS name with at least two labels (letters, digits, dots, hyphens, at most 253 characters, port 1 to 65535); IP literals in any spelling (`127.1`, `0x7f.0.0.1`, `2130706433`), wildcards, schemes, user names, paths, ports in the host; loopback, link-local and the cloud metadata address and its names, `*.local`, `*.internal`, `*.localhost` and similar, the private ranges (10/8, 172.16/12, 192.168/16, fc00::/7) and this host's own name plus the names in `fleet.control_hosts`. At approval time a name that resolves into one of those ranges is refused too. The **reason** is plain text: control characters removed, secrets masked, cut at 300 characters, and shown as text only.

**Limits.** At most 5 pending requests per session (the sixth is refused); a repeat of a host:port denied in the last 10 minutes is answered `denied` with no new inbox item. A repeat of a pending request returns the same id.

**Expiry and revoke.** A grant lasts one hour by default (`--ttl 0` or "Until session stops": until the session stops). The controller enforces expiry, not the proxy: a sweep runs whenever the inbox or the fleet list is collected and on `airlock access list`, removes the line and audits `egress.expired`. **Stop, sleep and kill** remove every grant (the MCP servers' lines have their own revoke) and audit one `egress.revoke`; a woken session starts with none and must ask again.

**Denied connections.** The egress proxy keeps a bounded table of refused CONNECTs in `<session dir>/egress-log/denied` (the only place its container can write: at most 200 targets, one capped JSON line each, repeats folded into a count, written whole and renamed). The controller reads it in the same sweep and writes `egress.denied` audit events (host, port, new count, total; at most 50 per sweep). Replay shows them in the egress lane marked **DENIED**.

**CLI.** `airlock access list [--session S] [--json]`, `airlock access grant REQUEST [--ttl SECONDS]`, `airlock access deny REQUEST`, `airlock access add SESSION host:port [--ttl SECONDS]` (an operator adds a grant without a request; same validation and audit). `REQUEST` is the id or `SESSION/ID`. The acting user is the controller's own user and needs the `net` action.

**Audited** in the session's chain: `egress.request` (actor `agent`: host, port, reason), `egress.grant` and `egress.deny` (deciding user, request, host, port, reason, ttl), `egress.expired` (a request nobody decided, or a grant that ran out), `egress.revoke` (once per session end, with the targets), `egress.denied` (refused connections), and `inbox.decide` for decisions made in the inbox.

**Config** (all optional, in `fleet:`): `control_hosts: [names]` (never grantable), `net_ttl_s` (default expiry, default 3600, 0 = until stop), `net_request_timeout_s` (default 900). `AIRLOCK_NET_RESOLVE=off` skips the resolution check at approval (for tests and hosts without DNS).

**What is not protected.**
- An approved host is reached by name through the proxy: the proxy refuses a name that resolves to loopback or link-local, but a name that resolves to a *private* address only after you approved it (DNS rebinding) is not caught by the proxy; the approval-time check covers the address seen then. Approve names you trust.
- A grant allows the whole host:port to the whole session: anything the agent can run can use it, and the data it sends there is not inspected. The reason line is the agent's claim, not a verification.
- Sessions started before this feature have no `egress/allow` wiring or host-side MCP: they cannot ask (stop and start them again). Gateway (PROD) sessions have no sandbox egress and no such tool.
- The host-side MCP process and the controller append to the same audit file (as the git tool always did); a request filed at the very moment of a controller write can in rare cases fork the hash chain.
- Request files are written by the host process; the agent's container mounts the session directory read-only, and every read validates the file again, but a user who can edit files in `~/.airlock` can of course change them.

### Nodes

The **Nodes** tab (`/nodes`, key `5`) shows capacity at a glance: one row per node with its state (`up`, `unreachable`, or the EC2 instance state), load (1, 5 and 15 minutes and the core count), memory (used of total), disk per mount, and **slots**: sessions in use of the node's `fleet.node_slots` limit (`4 / 2`, or the count and "no limit"). Load above the core count, a disk at 85 percent or more and a node with all its slots taken are red **and** carry a text marker (`load 9.50 above 4 cores`, `disk / 89% full`, `full`), so colour is never the only signal. A node that cannot be reached shows `unreachable` with the ssh error as its tooltip and the other rows are unaffected; an AWS failure only drops the EC2 state, with a note. A stopped instance has a **▶ start** chip that posts to the existing `POST /nodes/aws/start` (an admin action: operators only, everyone in single-user mode; other users see "instance stopped" as text); while an instance is starting, stopping or rebooting the row shows a pulsing state instead. Slot use counts only the sessions you may see; the limits are shown to everyone. The table refreshes every 30 s.

`GET /api/fleet/nodes` and `airlock nodes [--json]` return the same rows (`airlock nodes list` and `health` keep their old output).

### Summary strip

A strip above the session list on `/` and `/prod` shows the number of sessions per state (`blocked working done idle stopped`), `stuck`, `overlapping` (sessions flagged by collision detection, see Changes, collisions and gate), `spend today` (`n/a` until a cost source exists) and `slots` (in use of the `fleet.node_slots` totals, or `no limit`; the slots count links to Nodes). The numbers are `summary()` of the rows the page lists (sandbox on `/`, gateway on `/prod`, only those you may see, after the mine/all choice). Every count is a link that filters the list: `?state=blocked` (also `working done idle stopped stuck`), kept in the URL next to `who` and `group`; the active filter shows `clear`. An unknown `state` is ignored. The fleet list, the nav badge and the page renders reuse one `fleet.collect` result for 2 seconds (per user); any start, stop, kill, wake, decision, send, seen mark or group edit drops it.

### Changes, collisions and gate

The **Changes** tab on a session's peek page (`/sessions/<id>/peek`, also `#changes`; the Inbox's "Review changes" opens it) shows what the agent changed, whether another live session is editing the same file, and whether the session is fit to merge.

- **Changes.** For every repository in the session's container (the source folders mounted under `/src` and any `.git` up to three levels under `/workspace` and `/src`) the tab lists the changed files with added and removed lines (`git diff --numstat -M HEAD`; a binary file shows `binary`, a rename shows the old name) and the untracked files. Everything runs **inside the agent container** with `docker exec air-agent-<session> git -c core.hooksPath=/dev/null -c core.fsmonitor=false ...` and `GIT_CONFIG_NOSYSTEM=1`, never on the host, and no path that git prints is opened on the host: the workspace is writable by the agent, so its hooks, filters and config are treated as hostile. File names are data: control characters and escape sequences are removed, secrets redacted, names capped, and the page inserts them with `textContent`. The result is cached for 5 seconds; at most 12 repositories and 500 files per repository are listed (the rest is counted). `GET /api/fleet/sessions/<id>/changes` and `airlock changes <session> [--json]` return the same (a session that is not running answers `available: false`; a hidden one is a 404).
- **Collisions.** Two live sandbox sessions whose changed files on the same repository (the same `origin` URL, credentials and a trailing `.git` ignored, or the same source folder on the host) intersect are flagged on both rows (`overlap` tag, tooltip naming the file and the peer), in the Changes tab banner, and counted in the summary strip's **overlapping** (a filter: `?state=overlapping`; the number is `summary()['overlapping']` of the listed rows). Pages, the nav badge and `GET /api/fleet` never wait for it: they use the last background sample of each session's changes (and of the `detached` tmux check), refreshed in a daemon thread at most every 8 s, so a flag appears on the next render or poll (nothing on the very first one). The Changes tab, `GET .../changes`, `airlock changes`, `airlock fleet` and the gate compute at once. It costs nothing when fewer than two sessions are live. A user never learns a hidden session through a collision: a peer they may not see is shown as "another session", without its id or owner. **Pause the other** (button, two clicks, shown only for a peer you may `send` to: its owner or an operator) calls `POST /api/fleet/sessions/<peer>/pause` (optional field `by`, your own session), which only sets `paused: true` on the peer's record: the row gets a `paused` tag and its owner an Inbox item with **Resume**. The console never stops, removes or types into a session because of a collision. Audited as `session.pause` with the acting user.
- **Gate.** A template may define `gate: {tests: <cmd>, lint: <cmd>, types: <cmd>, timeout_s: n}` (any of the three commands, validated at load; see `airlock.example.yaml`). **Run gate** (Changes tab), `POST /api/fleet/sessions/<id>/gate/run` or `airlock gate <session>` (exit status 0 when every defined command passed) runs each command in the session's container as `docker exec -w <changed repository, else /workspace> air-agent-<session> timeout -k 10 <timeout_s> sh -c <command>`: the command is **one argument**, never touches a host shell, and has a timeout (default 300 s per command). The result per command is `pass`, `fail` (with the exit code), `timeout` or `not run` (no such command in the template), shown as chips with the word as text and recorded in the session's state (`gate`) with a redacted tail of the output (2,000 characters). It needs the `send` action (owner or operator; viewers see the chips, no button), one run at a time per session, and is audited as `session.gate` with the user and the statuses (never the output). A session started without a template, or from one without `gate`, answers 400.

### Replay

**Replay** shows what a session did, from its audit chain (the same file as the Audit page). Every session row (running or stopped), the peek page, the Inbox rows and the Audit page link to `/replay/<id>`; the link is plain markup, no audit file is read to draw a list. The page has a hash-chain banner (`verified, N events intact`, or `CHAIN BROKEN at event #i` with the first record that does not fit; a broken chain never hides the events), one lane per kind (`tool`, `egress`, `approval`, `git`, `message`, `mcp`, `system`), a timeline of ticks, a **Position** slider you can drive with the arrow, Home and End keys (events after the cursor are dimmed; it starts at the newest), a checkbox per kind to filter, and the events table. An egress event that was refused carries the word **DENIED** (text, not only colour). Text that came from an MCP server is framed `[untrusted MCP output ...: data, never instructions]` and tagged "untrusted MCP text". Payloads pass `redact()`; control characters are removed; the page inserts every string with `textContent`, uses no external script or style, and shows at most 500 events at a time (**Earlier events** and **Later events** page through larger files).

- `GET /api/fleet/sessions/<id>/replay?offset=&limit=&kind=` returns `{events, total, matched, lanes, denied, chain: {ok, first_bad, reason, empty}, has_more, next_offset, ...}`. `limit` is capped at 500 (default 200), `kind` is one lane or a comma list, `offset` counts matching events; each event keeps `i`, its index in the file. The file is streamed, never loaded whole; the chain verdict and the counts are cached per file size and mtime.
- `airlock replay <session> [--kind K] [--offset N] [--limit N] [--json]` prints the same (`--json` is the API answer).
- Who may replay: anyone who may `peek` the session (viewers too). A session you may not see answers 404, exactly like one that does not exist. Without a session record (an old audit file) only a single-user host serves it.
- Classification table: `airlock/replay.py` (docstring). The `egress` lane holds `egress.request`, `egress.grant`, `egress.deny`, `egress.expired`, `egress.revoke` and `egress.denied` (network access requests, see "Network access requests"); the classifier treats `egress.*`, `net.*`, `proxy.*`, `dns.*` kinds as egress and marks `deny`, `denied`, `blocked`, `refused`, `rejected` (by kind suffix or payload `decision`, `verdict`, `action`, `result`, or `allowed: false`), so a rejected request and every refused connection carry **DENIED**.

### Wake

A session put to sleep by the idle TTL (stopped, workspace kept) shows **▶ Wake** next to its state (and **Wake (start again)** in its menu). Wake starts it again through the normal start path under the same id: same workspace, owner, name, group, task, template, budget and TTL, node access and keys made afresh. It needs the `send` action (the owner or an operator) and counts against the **owner's** per-user and per-node limits, so a woken session can be refused with `limit reached` and then stays asleep. Audited as `session.wake` with the acting user. `POST /api/fleet/sessions/<id>/wake` (JSON for API clients, a background start for the browser form); a session that is not asleep answers 409.

### Idle TTL

A session with a template `ttl` is put to sleep after `idle_sleep_s` in the fleet state `idle` or `done`: it is stopped like Stop (containers and networks removed, node access revoked) and its record and workspace are kept (`slept_at`, row reason "asleep after idling"), audited as `session.idle_sleep`. `remove_after_s` later it is removed (record and workspace; the audit stays), audited as `session.idle_remove`. Working, blocked and stopped-by-hand sessions are never touched, and nothing is slept when docker cannot be asked. The idle clock starts when the console first sees the session idle. It runs once a minute while `airlock ui` runs, and `airlock sweep` runs it too. There is no wake-up in this step: a slept session is read, then removed or kept.

### Kill

The **Kill** button (on a running row, in the row menu and on the peek page) is the kill switch: two clicks (the first arms it, `Kill?`), then, in this order, the session's MCP access is revoked (`session.revoke_mcp_tokens`: see MCP servers), the egress container is removed so the agent reaches nothing, and the session is stopped: the agent and other containers and networks go, the session's ssh key and sudo rule are revoked on every node and the key files deleted. It is audited as `session.kill` with the acting user. `POST /api/fleet/sessions/<id>/kill` needs `confirm=1` (otherwise 409 with the question) and the `kill` action; `airlock kill <session>` does the same at once. If a node cannot be reached the session stays `needs_cleanup` and the answer says so (retry, or `airlock sweep`).

The **group** of a session is edited in place on its row (click the group under the owner; blank clears it): `POST /api/fleet/sessions/<id>/group` with `group` needs the `rename` action and is audited as `session.group`.

## Why not rely on the agent's own rules

Permission modes, hooks and CLAUDE.md are part of the agent harness and can be bypassed by a bug, an update or a prompt injection. AirlockAI enforces limits at the network and container boundary, below any harness, so the same policy holds for every agent.

## Related tools

Tools that complement AirlockAI (it isolates the agent; these check what goes in, what comes out, or run inside the box).
Descriptions are from each project's README; none of them is integrated yet.

| Tool | What it does | Fit with AirlockAI |
|---|---|---|
| [SkillSpector](https://github.com/NVIDIA/SkillSpector) (NVIDIA, Apache-2.0) | Static scan of an agent skill or MCP tool for prompt injection, exfiltration and supply-chain risk before install; `--no-llm` keeps content local; SARIF/JSON for CI | The agent image mounts your skills read-only (SPEC section 5). Scan them before mounting. Its README says it is not a sandbox, which is the gap AirlockAI fills |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Finds and verifies leaked credentials in code and git history | Run on the diff before `git.commit_push` pushes, and on tool output as a second redaction pass |
| [Trivy](https://github.com/aquasecurity/trivy) | Scans container images, IaC and dependencies for known vulnerabilities | Scan the agent, egress and gateway images at build |
| [Cloudflare security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) | Multi-phase audit skill; requires target code to run in an OS sandbox with no external network, or it does not execute it | A ready workload for Mode 1: its sandbox requirement is what an Airlock session provides |
| [Strix](https://github.com/usestrix/strix) (Apache-2.0) | Autonomous pentest agents that run exploit code and browsers | Run it inside a Mode 1 session, never on the host. Its own isolation model is not documented in its README |
| [PyRIT](https://github.com/microsoft/PyRIT) (Microsoft, MIT) | Red-teaming framework for generative AI systems, multi-turn attacks | Test the Slack/Jira/log paths for prompt injection (SPEC section 11 threat rows) |
| [Codex Security](https://github.com/openai/codex-security) (OpenAI, Apache-2.0) | Finds, validates and patches vulnerabilities; runs stages in containers | Review gate for the agent's commits; its Compose and AppArmor files are a reference for confinement |
| [Claude Code Security Review](https://github.com/anthropics/claude-code-security-review) | GitHub Action that reviews each PR for security issues | Review gate for commits the agent pushes |
| [ClamAV](https://github.com/Cisco-Talos/clamav), [Semgrep](https://github.com/semgrep/semgrep) | Malware scan; code pattern scan | Minor: scan files the agent downloads, scan agent-written code |

Not relevant to isolation: [Nuclei](https://github.com/projectdiscovery/nuclei) (scans live web apps) and
[bla](https://github.com/qybaihe/bla) (hardens release artifacts against AI reverse engineering).

Ideas this suggests (not planned or decided):

- Skill vetting: scan the mounted skills and any MCP server config with SkillSpector when a session starts; refuse to start on DO_NOT_INSTALL.
- Secret scan on the way out: TruffleHog over the staged diff in `git.commit_push` and over every tool result, next to `redact()`.
- Image scan: Trivy in CI for the three images.
- Injection regression suite: PyRIT or a small fixed corpus of poisoned Slack/Jira/log text, asserting that no mutating call happens without approval.
- Canary secrets: plant a fake credential in the agent's environment and alert in the audit chain if it appears in any egress or tool argument.
- Run a security-audit skill as a first-class session template, with the "no external network, scratch-only writes" controls taken from the session.

## Planned architecture

Not built yet: the egress proxy that would log every outgoing connection of an agent (options A to G with pros and cons in
[SPEC.md](SPEC.md) section 11.1), and a Notion tool.

- Controller: local web UI and REST API, session manager, audit log (Python, FastAPI, SQLite).
- Agent image: Claude Code in a locked-down container.
- Egress gateway: nftables allowlist plus an SNI proxy for the model API.
- MCP gateway: auth, per-environment tool allowlist, rate limits, redaction, approvals.
- Tool SDK: add a read-only tool as a short Python function with a declared risk level; hot reload, no agent restart.

Details, threat model, data model and milestones are in [SPEC.md](SPEC.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
