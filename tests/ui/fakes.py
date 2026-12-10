"""Builds a throw-away AIRLOCK_HOME (sessions, audit, hook state), a config file and a fake `docker`, `kubectl` and `ssh` for the browser tests.

Nothing here touches the real ~/.airlock: the app subprocess gets AIRLOCK_HOME, AIRLOCK_CONFIG and HOME pointing into a temp directory."""
import json
import os
import stat
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from fleet_helpers import fake_approval, fake_session, write_chain, write_hook_state  # noqa: E402

BASE = """version: 1
nodes:
  - {name: JohnTestApi, host: 10.0.1.11}
  - {name: JaneTestApi, host: 10.0.1.12}
environments:
  - name: uat
    kube_context: uat-ctx
    exec: {mode: direct}
    tools:
      - kubernetes: {mode: read, namespaces: [app]}
templates:
  dev:
    description: One agent, model API only
    harness: claude
    image: agent:dev
    egress: model
    budget_usd: 5
    idle_sleep_s: 3600
    remove_after_s: 86400
  wide:
    description: With the package mirrors
    harness: claude
    image: agent:wide
    egress: mirrors
  tooled:
    description: With the docs and wiki MCP servers
    harness: claude
    image: agent:dev
    egress: model
    mcp: [docs, wiki]
mcp_servers:
  docs:
    name: Docs
    url: "https://mcp.example.test/mcp"
    tools: {search: read, publish: mutating}
  wiki:
    name: Wiki
    url: "https://wiki.example.test:8443/mcp"
    production: true
    tools: {read_page: read, edit_page: mutating}
  gate:
    url: "https://gate.example.test/mcp"
    auth: oauth-gateway
    tools: {ping: read}
"""
ROLES = """fleet:
  user_header: X-Remote-User
  default_visibility: private
  users: {olga: operator, vera: viewer}
"""

GATED = BASE.replace("templates:\n", """templates:
  gated:
    description: With a quality gate
    harness: claude
    image: agent:dev
    egress: model
    gate:
      tests: "pytest -q"
      lint: "ruff check ."
      types: "mypy ."
""", 1)

# ids: the app wants hex ids for peek and the audit page
RUNNING, BLOCKED_GW, DONE, STOPPED, MARKUP, BLOCKED_SB = "aaaaaa11", "bbbbbb22", "cccccc33", "dddddd44", "eeeeee55", "ffffff66"
HIDDEN = "abcabc77"
NETS = "ab99ab99"                                  # a sandbox session of the network-access app: it has pending requests
MCPS, MCPS_HIDDEN = "ab12ab12", "cd34cd34"      # sessions of the MCP app: started from template `tooled` with docs connected
CA, CB, CC, CH = "a1a1a1a1", "b2b2b2b2", "c3c3c3c3", "d4d4d4d4"     # the Changes app: alice's session, bob's (same file), a loner, carol's private one (same file)
EVIL_FILE = "<img src=x onerror=\"window.__pwned=1\">.py"
EVIL = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>'

DOCKER = r'''#!__PY__
"""fake docker: answers from the canned files in $FAKE_DOCKER_DIR (running.txt, panes/<sid>.txt, sends.log)."""
import json, os, sys
d = os.environ["FAKE_DOCKER_DIR"]
a = sys.argv[1:]
running = set(open(d + "/running.txt").read().split()) if os.path.exists(d + "/running.txt") else set()
wd = ""
if a[:1] == ["exec"]:                      # `docker exec [-e K=V] [-w DIR] air-agent-<sid> cmd...`: drop the options
    i = 1
    while i < len(a) and a[i] in ("-e", "-w"):
        if a[i] == "-w":
            wd = a[i + 1]
        i += 2
    a = ["exec"] + a[i:]
if a[:1] == ["inspect"]:
    for n in a[1:]:
        if n.startswith("air-agent-") and n[len("air-agent-"):] in running:
            print("/" + n + " true")
elif a[:1] == ["stats"]:
    for n in a[1:]:
        if n.startswith("air-agent-") and n[len("air-agent-"):] in running:
            print(n + "|2.5%|120MiB / 2GiB")
elif a[:1] == ["exec"] and len(a) > 2 and a[2] in ("find", "git", "timeout"):
    sid = a[1].removeprefix("air-agent-")
    if sid not in running:
        sys.stderr.write("Error response from daemon: No such container: " + a[1] + "\n"); sys.exit(1)
    gp = d + "/git/" + sid + ".json"
    repos = json.load(open(gp)) if os.path.exists(gp) else {}
    if a[2] == "find":
        sys.stdout.write("".join(p + "/.git\0" for p in repos))
    elif a[2] == "git":
        rest, i = [], 3
        while i < len(a):
            if a[i] == "-c":
                i += 2
                continue
            rest.append(a[i]); i += 1
        path, sub = rest[1], rest[2:]
        r = repos.get(path)
        if r is None:
            sys.stderr.write("fatal: not a git repository\n"); sys.exit(128)
        if sub[0] == "diff":
            sys.stdout.write(r.get("numstat", ""))
        elif sub[0] == "ls-files":
            sys.stdout.write(r.get("untracked", ""))
        elif sub[0] == "config":
            if r.get("origin"):
                print(r["origin"])
            else:
                sys.exit(1)
    else:                                  # timeout -k 10 N sh -c CMD
        cmd = a[-1]
        with open(d + "/gate.log", "a") as f:
            f.write(json.dumps([sid, wd, a[3:]]) + "\n")
        gf = d + "/gate/" + sid + ".json"
        says = json.load(open(gf)) if os.path.exists(gf) else {}
        rc, out = says.get(cmd, [0, ""])
        sys.stdout.write(out)
        sys.exit(rc)
elif a[:1] == ["exec"] and len(a) > 3 and a[2] == "tmux":
    sid = a[1].removeprefix("air-agent-")
    if sid not in running:
        sys.stderr.write("Error: no such container\n"); sys.exit(1)
    if a[3] == "capture-pane":
        p = d + "/panes/" + sid + ".txt"
        if not os.path.exists(p):
            sys.stderr.write("can't find session: main\n"); sys.exit(1)
        sys.stdout.write(open(p).read())
    elif a[3] == "send-keys":
        with open(d + "/sends.log", "a") as f:
            f.write(json.dumps([sid] + a[4:]) + "\n")
    elif a[3] == "list-clients":
        p = d + "/clients/" + sid + ".txt"
        sys.stdout.write(open(p).read() if os.path.exists(p) else "/dev/pts/1: main [80x24 xterm]\n")
else:
    pass
'''
KUBECTL = '#!/bin/sh\nif [ "$1" = config ] && [ "$2" = view ]; then echo \'{"clusters":[{"name":"c","cluster":{"server":"https://k.invalid"}}],"users":[{"name":"u","user":{"token":"t"}}],"contexts":[{"name":"uat-ctx","context":{"cluster":"c","user":"u"}}]}\'; exit 0; fi\nif [ "$1" = config ]; then echo uat-ctx; exit 0; fi\necho "Unable to connect to the server (fake)" >&2\nexit 1\n'


SSH = r'''#!/bin/sh
# fake ssh: prints $FAKE_SSH_DIR/<host>.txt for the host (the last argument before --), else fails like an unreachable host
h=""
for a in "$@"; do [ "$a" = "--" ] && break; h="$a"; done
h="${h##*@}"
if [ -n "$FAKE_SSH_DIR" ] && [ -f "$FAKE_SSH_DIR/$h.txt" ]; then cat "$FAKE_SSH_DIR/$h.txt"; exit 0; fi
echo 'ssh: fake, no network' >&2
exit 255
'''
AWS = r'''#!/bin/sh
# fake aws: describe-instances answers from $FAKE_AWS_DIR/states.json, start-instances is logged and flips the state to pending
d="$FAKE_AWS_DIR"
case "$*" in
  *describe-instances*) cat "$d/states.json" 2>/dev/null || echo '[]' ;;
  *start-instances*) echo "$*" >> "$d/calls.log"; echo '{}' ;;
  *) echo '{}' ;;
esac
'''
NODES_BASE = BASE.replace("  - {name: JohnTestApi, host: 10.0.1.11}\n  - {name: JaneTestApi, host: 10.0.1.12}\n",
                          "  - {name: JohnTestApi, host: 10.0.1.11, instance_id: i-0aaa}\n  - {name: JaneTestApi, host: 10.0.1.12, instance_id: i-0bbb}\n"
                          "  - {name: JoeTestApi, host: 10.0.1.13, instance_id: i-0ccc}\n  - {name: JillTestApi, host: 10.0.1.14}\n")
NODES_ENV = {"USER_NAME": "tester", "USER_PASSWORD": "not-a-secret"}
LOAD_OK = "0.50 0.40 0.30 2/913 77\nCORES 4\nMemTotal: 16777216 kB\nMemAvailable: 8388608 kB\nFilesystem 1K-blocks Used Available Use% Mounted on\n/dev/a 104857600 52428800 52428800 50% /\n"
LOAD_HOT = "9.50 8.40 7.30 12/913 77\nCORES 4\nMemTotal: 16777216 kB\nMemAvailable: 1048576 kB\nFilesystem 1K-blocks Used Available Use% Mounted on\n/dev/a 104857600 93323264 11534336 89% /\n"


def write_exe(path: Path, text: str) -> None:
    path.write_text(text.replace("__PY__", sys.executable))
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class Site:
    """One home directory plus the config and fakes of one app instance."""

    def __init__(self, root: Path, extra_cfg: str = "", visibility: str = "", base: str | None = None, extra_env: dict | None = None):
        self.extra_env = extra_env or {}
        self.root = root
        self.home = root / "home"
        self.bin = root / "bin"
        self.docker = root / "docker"
        for p in (self.home / "sessions", self.home / "audit", self.bin, self.docker / "panes", self.docker / "clients", self.docker / "git", self.docker / "gate"):
            p.mkdir(parents=True)
        write_exe(self.bin / "docker", DOCKER)
        write_exe(self.bin / "kubectl", KUBECTL)
        write_exe(self.bin / "ssh", SSH)
        write_exe(self.bin / "aws", AWS)
        (self.root / "ssh-out").mkdir()
        (self.root / "aws").mkdir()
        self.config = root / "airlock.yaml"
        self.config.write_text((BASE if base is None else base) + extra_cfg)
        self.running: list[str] = []
        self.seed(visibility)

    def env(self) -> dict:
        e = {k: v for k, v in os.environ.items() if k not in ("USER_NAME", "USER_PASSWORD", "AIRLOCK_USER", "CLAUDE_CODE_OAUTH_TOKEN")}
        e.update(AIRLOCK_HOME=str(self.home), AIRLOCK_CONFIG=str(self.config), HOME=str(self.root / "userhome"), AIRLOCK_USER="alice", AIRLOCK_NET_RESOLVE="off",
                 FAKE_DOCKER_DIR=str(self.docker), PATH=f"{self.bin}{os.pathsep}{e.get('PATH', '')}", PYTHONUNBUFFERED="1")
        (self.root / "userhome").mkdir(exist_ok=True)
        e.update(FAKE_SSH_DIR=str(self.root / "ssh-out"), FAKE_AWS_DIR=str(self.root / "aws"), **self.extra_env)
        return e

    # ---- the Nodes page: what the fake ssh answers for a host, and what the fake aws reports
    def ssh_says(self, host: str, text: str | None) -> None:
        f = self.root / "ssh-out" / f"{host}.txt"
        f.unlink(missing_ok=True) if text is None else f.write_text(text)

    def ec2_states(self, states: dict) -> None:
        (self.root / "aws" / "states.json").write_text(json.dumps([[i, s] for i, s in states.items()]))

    def aws_calls(self) -> list[str]:
        f = self.root / "aws" / "calls.log"
        return f.read_text().splitlines() if f.exists() else []

    # ---- records
    def session(self, sid, mode="sandbox", status="running", up=True, **kw):
        extra = {"started_at": time.time() - 3600, "owner": "alice", **kw}
        if mode == "gateway":
            extra.setdefault("environment", "uat")
        st = fake_session(self.home, sid, mode, status, **extra)
        if up:
            self.running.append(sid)
            self.flush()
        return st

    def token(self, user: str, server: str, value: str) -> None:
        """A token in the user's own store (the file the product reads: <home>/mcp/tokens/<user>.json, 0600 in a 0700 directory)."""
        d = self.home / "mcp" / "tokens"
        d.mkdir(parents=True, exist_ok=True)
        for p in (d.parent, d):
            p.chmod(0o700)
        f = d / f"{user}.json"
        cur = json.loads(f.read_text()) if f.exists() else {}
        f.write_text(json.dumps({**cur, server: value}))
        f.chmod(0o600)

    def mcp_session(self, sid: str, servers=("docs",), **kw):
        """A running session started from template `tooled` with `servers` connected (record, workspace, .mcp.json and egress file)."""
        ws = self.home / "ws" / sid
        ws.mkdir(parents=True, exist_ok=True)
        hosts = {"docs": "mcp.example.test:443", "wiki": "wiki.example.test:8443"}
        st = self.session(sid, template="tooled", mcp=list(servers), egress_file=True, allow_base=["api.anthropic.com:443"],
                          allow=["api.anthropic.com:443"] + [hosts[s] for s in servers], **kw)
        egress = self.home / "sessions" / sid / "egress"
        egress.mkdir(parents=True, exist_ok=True)
        (egress / "allow").write_text("".join(hosts[s] + "\n" for s in servers))
        (ws / ".mcp.json").write_text(json.dumps({"mcpServers": {s: {"type": "http", "url": "x"} for s in servers}}))
        return st

    def net_session(self, sid: str, **kw):
        """A running sandbox session with the network-access wiring (egress file and the state fields a start writes)."""
        st = self.session(sid, egress_file=True, allow_base=["api.anthropic.com:443"], allow=["api.anthropic.com:443"], **kw)
        egress = self.home / "sessions" / sid / "egress"
        egress.mkdir(parents=True, exist_ok=True)
        (egress / "allow").write_text("")
        return st

    def net_request(self, sid: str, host: str, port: int = 443, reason: str = "fetch a file", state: str = "pending", age: float = 30.0) -> str:
        """A request file as the host-side MCP writes it (`<session dir>/access/<id>.json`); returns the request id."""
        import secrets
        d = self.home / "sessions" / sid / "access"
        d.mkdir(parents=True, exist_ok=True)
        rid = secrets.token_hex(6)
        (d / f"{rid}.json").write_text(json.dumps({"id": rid, "host": host, "port": port, "reason": reason, "state": state, "asked_at": time.time() - age,
                                                   "decided_by": "", "decided_at": 0, "expires_at": 0, "ttl": 0}))
        return rid

    def net_state(self, sid: str, rid: str) -> str:
        return json.loads((self.home / "sessions" / sid / "access" / f"{rid}.json").read_text())["state"]

    def allow_lines(self, sid: str) -> list[str]:
        return (self.home / "sessions" / sid / "egress" / "allow").read_text().split()

    def flush(self) -> None:
        (self.docker / "running.txt").write_text("\n".join(f"{s}" for s in self.running))

    def pane(self, sid: str, text: str) -> None:
        (self.docker / "panes" / f"{sid}.txt").write_text(text)

    def git(self, sid: str, repos: dict) -> None:
        """What `git` says in the container of `sid`: {repo path: {"numstat", "untracked", "origin"}} (the fake docker answers from it)."""
        (self.docker / "git" / f"{sid}.json").write_text(json.dumps(repos))

    def gate_says(self, sid: str, says: dict) -> None:
        """{command: [exit code, output]} for the gate commands run in the container of `sid`."""
        (self.docker / "gate" / f"{sid}.json").write_text(json.dumps(says))

    def gate_runs(self) -> list:
        f = self.docker / "gate.log"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def sends(self) -> list:
        f = self.docker / "sends.log"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def audit(self, sid: str, n: int = 3) -> None:
        """A real hash-chained audit file (written with the product's own Audit class, in this process, into the temp home)."""
        from airlock import audit as A  # noqa: PLC0415
        old, A.HOME = A.HOME, self.home
        try:
            a = A.Audit(sid)
            for i in range(n):
                a.log("agent", "tool.call" if i % 2 == 0 else "egress.allow", tool="kubectl_get", host="example.invalid")
        finally:
            A.HOME = old

    def chain(self, sid: str, events: list):
        """A hash-chained audit file with no session record (an old session's audit is still replayable in single-user mode)."""
        return write_chain(self.home, sid, events)

    def hook(self, sid: str, state: str, detail: str = "") -> None:
        """The agent hook state file; stamped hours ahead so a long test run never makes it stale (older than 10 minutes is ignored)."""
        write_hook_state(self.home / "sessions" / sid, state, ts=time.time() + 6 * 3600, detail=detail)

    def approval(self, sid: str, **kw) -> dict:
        return fake_approval(self.home / "sessions" / sid / "inbox", **kw)

    def new_done(self, sid: str) -> None:
        """A running session that finished and was not seen yet (hook idle after a remembered working)."""
        self.session(sid, name=f"fin-{sid[:4]}", task="finished task")
        self.hook(sid, "idle", "finished")
        (self.home / "sessions" / sid / "fleet-state.json").write_text(json.dumps({"raw": "working", "since": time.time() - 600, "done_at": None}))

    def seed(self, visibility: str = "") -> None:
        v = {"visibility": visibility} if visibility else {}
        self.session(RUNNING, name="build-api", task="refactor the api", **v)
        self.hook(RUNNING, "working", "editing files")
        self.pane(RUNNING, "$ claude\nhello from the fake pane\n")
        self.session(BLOCKED_GW, mode="gateway", name="gw-uat", task="check pods", **v)
        fake_approval(self.home / "sessions" / BLOCKED_GW / "inbox", tool="kubectl_delete", risk="mutating", args={"pod": "web-1", "ns": "app"})
        self.session(DONE, name="docs", task="write the docs", **v)
        self.hook(DONE, "idle", "finished")
        (self.home / "sessions" / DONE / "fleet-state.json").write_text(json.dumps({"raw": "working", "since": time.time() - 600, "done_at": None}))
        self.session(STOPPED, status="stopped", up=False, name="old", ended_at=time.time() - 7200, **v)
        self.session(MARKUP, name=EVIL, task=EVIL, **v)
        self.hook(MARKUP, "working", EVIL)
        self.pane(MARKUP, EVIL + "\n<b>bold</b> &amp; text\n")
        self.session(BLOCKED_SB, name="needs-ok", task="waiting", **v)
        self.hook(BLOCKED_SB, "blocked", "waiting for a permission")
        self.pane(BLOCKED_SB, "Allow this command? (y/n)\n")
        for sid in (RUNNING, BLOCKED_GW, DONE, STOPPED):
            self.audit(sid)
