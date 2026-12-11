"""Sandbox sessions (SPEC 4 Mode 1): per-session key, egress allowlist, agent container, mandatory cleanup."""
from __future__ import annotations

import contextvars
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import threading
import subprocess
import time
from pathlib import Path
from urllib.parse import urlparse

from . import gitmcp, mcpreg, netaccess, nodeaccess, sources, sshaccess
from .audit import Audit
from .config import HOME, Config, ConfigError, Node, claude_oauth_token, redact, resolve
from .runner import KNOWN_HOSTS

IMAGE = "airlock-agent:latest"
EGRESS_IMAGE = "python:3.12-slim"
SESSIONS = HOME / "sessions"
PROXY = "http://egress:3128"
# Hosts Claude Code needs: API, and sign-in / OAuth (claude.ai, claude.com, platform.claude.com).
MODEL_API = ["api.anthropic.com", "claude.ai", "claude.com", "platform.claude.com"]
PROXY_SRC = Path(__file__).with_name("egress_proxy.py")
# `claude` for attach and the UI: starts in /src next to the code like a shell does, so it cannot pick up /workspace/CLAUDE.md;
# pass the session instructions (and a gateway session's MCP server) explicitly, as the ssh profile does.
_CLAUDE_SCRIPT = ('cd /src 2>/dev/null || cd /workspace; '
                  # every MCP config of the session: `.mcp.json` (the gateway of a PROD session and the registry servers of the
                  # template, written by airlock/mcpreg.py) and `.mcp-git.json` (the git MCP of a sandbox session)
                  'c=""; for f in /workspace/.mcp.json /workspace/.mcp-git.json; do [ -f "$f" ] && c="$c $f"; done; '
                  'p=/workspace/AIRLOCK_ENV.md; [ -f "$p" ] || p=/workspace/AIRLOCK_NODES.md; '
                  'if [ -n "$c" ] || [ -f "$p" ]; then exec claude ${c:+--mcp-config $c} '
                  '--append-system-prompt "$(cat "$p" 2>/dev/null)" "$@"; fi; '
                  'exec claude "$@"')
CLAUDE_ARGS = ["claude", "--dangerously-skip-permissions"]
# The old command, used as is when the image has no tmux (images built before the fleet console).
CLAUDE_CMD_PLAIN = ["bash", "-c", _CLAUDE_SCRIPT, *CLAUDE_ARGS]
TMUX_SESSION = "main"
# The harness runs inside a tmux session named `main` so it survives a closed browser tab and can be peeked at and typed into
# (docs/fleet/FLEET_SRS.md INT-1). `-A` attaches to the running session or creates it. Probe `command -v tmux` inside the exec:
# without tmux in the image the old command runs unchanged. `tmux -u` plus a UTF-8 locale: the container has none (POSIX), and tmux then
# draws the TUI's box lines as `_`. The inner command gets the same arguments through "$@".
CLAUDE_CMD = ["bash", "-c",
              'if command -v tmux >/dev/null 2>&1; then '
              f'exec env LANG=C.UTF-8 LC_ALL=C.UTF-8 tmux -u new-session -A -s {TMUX_SESSION} bash -c {shlex.quote(_CLAUDE_SCRIPT)} "$0" "$@"; fi; ' + _CLAUDE_SCRIPT,
              *CLAUDE_ARGS]


def _audit_nodes(st: dict) -> dict:
    """node / ec2 audit fields for a session's nodes, from the state snapshot (works after a node left the config)."""
    nodes = []
    for name in st.get("nodes", []):
        try:
            nodes.append(Node.model_validate(st.get("node_specs", {}).get(name) or {"name": name, "host": name}))
        except Exception:
            nodes.append(name)
    return {"node": nodes} if nodes else {}


def docker(*args: str, check: bool = True, input: str | None = None, env: dict | None = None,
           timeout: float | None = None) -> subprocess.CompletedProcess:
    """`timeout` (seconds) is for calls made on behalf of a web request: a hung `docker exec` must not hang the page.
    On expiry the result has returncode 124 and "timed out" as stderr (and raises like any failure when `check`)."""
    try:
        p = subprocess.run(["docker", *args], capture_output=True, text=True, input=input, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        p = subprocess.CompletedProcess(["docker", *args], 124, "", f"timed out after {timeout:g}s")
    if check and p.returncode:
        msg = f"docker {' '.join(args[:2])} failed: {p.stderr.strip()}"
        if m := re.search(r"Unable to find image '(airlock-[\w-]+)", p.stderr):
            flag = " --gateway" if m.group(1) in ("airlock-gateway", "airlock-agent-gw") else ""
            msg += f"\nhint: image {m.group(1)} is not built yet, run: uv run airlock image{flag}"
        raise RuntimeError(msg)
    return p


SUBNET_POOL = ipaddress.ip_network("10.200.0.0/16")   # session networks are /24s from here, never overlapping a host route


def _host_routes() -> list:
    """Every route destination on the host (all tables: VPNs such as Tailscale use their own). Empty if `ip` is missing."""
    try:
        out = subprocess.run(["ip", "-o", "route", "show", "table", "all"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    nets = []
    for ln in out.splitlines():
        dst = ln.split()[0] if ln.split() else ""
        dst = ln.split()[1] if dst in ("local", "broadcast", "unicast", "multicast") and len(ln.split()) > 1 else dst
        try:
            n = ipaddress.ip_network(dst, strict=False)
        except ValueError:
            continue   # default, unreachable, ...
        if n.version == 4 and n.prefixlen > 0:
            nets.append(n)
    return nets


def _docker_subnets() -> list:
    p = docker("network", "ls", "-q", check=False)
    ids = p.stdout.split()
    if not ids:
        return []
    p = docker("network", "inspect", "-f", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", *ids, check=False)
    return [ipaddress.ip_network(s) for s in p.stdout.split() if "." in s]


def uplink_mtu() -> int | None:
    """Smallest MTU of the host's up interfaces other than Docker's own. A VPN uplink (Tailscale 1280) below Docker's 1500
    silently drops big packets, such as a TLS certificate, from containers; None if every uplink takes 1500."""
    mtus = []
    for d in Path("/sys/class/net").glob("*"):
        if d.name == "lo" or d.name.startswith(("docker", "br-", "veth")):
            continue
        try:
            if (d / "operstate").read_text().strip() in ("up", "unknown"):
                mtus.append(int((d / "mtu").read_text()))
        except (OSError, ValueError):
            continue
    m = min(mtus, default=1500)
    return m if m < 1500 else None


def network_create(name: str, internal: bool = False) -> None:
    """A session network on a free /24 that overlaps no host route (Docker's default pool collides with VPN-routed
    172.x ranges, and then the cluster becomes unreachable), with the uplink MTU."""
    taken = _host_routes() + _docker_subnets()
    args = ["network", "create"] + (["--internal"] if internal else [])
    if mtu := uplink_mtu():
        args += ["-o", f"com.docker.network.driver.mtu={mtu}"]
    for sub in SUBNET_POOL.subnets(new_prefix=24):
        if not any(sub.overlaps(t) for t in taken):
            p = docker(*args, "--subnet", str(sub), name, check=False)
            if p.returncode == 0:
                return
            if "overlap" not in p.stderr.lower():   # a race with another session takes the next one; anything else is real
                raise RuntimeError(f"docker network create failed: {p.stderr.strip()}")
    docker(*args, name)   # pool exhausted: let Docker choose


def state_path(sid: str) -> Path:
    return SESSIONS / sid / "session.json"


def load_state(sid: str) -> dict:
    p = state_path(sid)
    if not p.exists():
        raise ConfigError(f"unknown session {sid}")
    return json.loads(p.read_text())


_STATE_LOCK = threading.RLock()


def edit_state(sid: str, change) -> dict:
    """Read, change and write the record as one step. Use it for an edit made while the session may be starting: the start holds
    its own copy of the record and writes it whole, so a plain load, change and save of another thread or process could lose
    (or overwrite) a change. `change(st)` returns nothing; the saved record is returned."""
    with _STATE_LOCK:
        st = load_state(sid)
        change(st)
        save_state(st)
        return st


# Fields that people edit while a session is starting (the rename); a start keeps what is on disk for them.
EDITED_WHILE_STARTING = ("name",)


def save_state(st: dict, keep_edits: bool = False) -> None:
    """Write the record. `keep_edits` (the start's own saves, whose copy of the record is older than the file): take the
    fields in EDITED_WHILE_STARTING from the file first, so a rename made during the start is not lost."""
    with _STATE_LOCK:
        p = state_path(st["id"])
        p.parent.mkdir(parents=True, exist_ok=True)
        if keep_edits and p.exists():
            try:
                disk = json.loads(p.read_text())
            except ValueError:
                disk = {}
            for k in EDITED_WHILE_STARTING:
                if k in disk:
                    st[k] = disk[k]
                else:
                    st.pop(k, None)
        tmp = p.with_name(p.name + ".tmp")           # atomic: a concurrent reader (the limit check of a parallel start) never sees half a file
        tmp.write_text(json.dumps(st, indent=2))
        os.replace(tmp, p)
    from . import fleet                          # a changed record makes the 2 s cache of the fleet list stale
    fleet.invalidate()


def list_sessions() -> list[dict]:
    out = []
    for p in sorted(SESSIONS.glob("*/session.json")) if SESSIONS.exists() else []:
        try:
            out.append(json.loads(p.read_text()))
        except (OSError, ValueError):
            continue   # a half-written or damaged record must not hide the other sessions
    return out


ACTING: contextvars.ContextVar[str | None] = contextvars.ContextVar("airlock_acting_user", default=None)


def audit_user() -> str:
    """The user to write into the audit of a state-changing action: the user of the web request being served, else the OS user."""
    return ACTING.get() or current_user()


def current_user() -> str:
    """The acting user: $AIRLOCK_USER, else the OS user."""
    import getpass
    if u := os.environ.get("AIRLOCK_USER", "").strip():
        return u
    try:
        return getpass.getuser()
    except Exception:   # noqa: BLE001 - no passwd entry in a minimal container
        return "unknown"


def fleet_fields(owner: str | None = None, group: str = "", template: str = "", parent: str | None = None,
                 mcp: list[str] | None = None, budget_usd: float | None = None, ttl: dict | None = None,
                 task: str = "", name: str = "", harness: str = "", egress: str = "") -> dict:
    """Optional fleet fields of the session state (docs/fleet/FLEET_SRS.md section 7), set at start. Old records lack them.
    `task`, `name`, `harness` and `egress` (the template's egress profile, so a wake keeps `mirrors`) are written only when given."""
    out = {"owner": owner or current_user(), "group": group, "template": template, "parent": parent, "mcp": list(mcp or []),
           "budget_usd": budget_usd, "ttl": ttl, "seen": {}}
    out.update({k: v for k, v in (("task", task), ("name", name), ("harness", harness), ("egress", egress)) if v})
    return out


def mount_name(m: dict) -> str:
    return str(m["container"]).rsplit("/", 1)[-1]


def pick_mounts(mounts: list[dict], names: list[str] | None) -> list[dict]:
    """The mounts a template allows: those whose folder name is in `names` (None: all). A name that is not an enabled source folder
    is an error, never silently dropped."""
    if names is None:
        return mounts
    have = {mount_name(m) for m in mounts}
    missing = [n for n in names if n not in have]
    if missing:
        raise ConfigError(f"mount(s) {', '.join(missing)}: not an enabled source folder (have: {', '.join(sorted(have)) or 'none'})")
    return [m for m in mounts if mount_name(m) in names]


def live_ids() -> set[str]:
    return {s["id"] for s in list_sessions() if s.get("status") in ("running", "starting")}


def resolve_ip(host: str) -> str:
    return socket.gethostbyname(host)


def host_key_lines(host: str) -> list[str]:
    if not KNOWN_HOSTS.exists():
        return []
    p = subprocess.run(["ssh-keygen", "-F", host, "-f", str(KNOWN_HOSTS)], capture_output=True, text=True)
    return [ln for ln in p.stdout.splitlines() if ln and not ln.startswith("#")]


def instructions(nodes: list[Node]) -> str:
    lines = ["# AirlockAI session nodes", "",
             "You run in a sandbox. Only the model API and these nodes are reachable. ssh keys and passwordless",
             "sudo are already set up for this session; never ask for a password.", ""]
    for n in nodes:
        mode = n.exec.mode
        how = {"direct": "run commands locally", "ssh": f"airlock-run {n.name} -- <command>",
               "ssh_sudo": f"airlock-run {n.name} -- <command>  (runs with sudo -n)"}[mode]
        lines.append(f"- **{n.name}**: `{how}`; or `ssh {n.name}` and `sudo -n ...`")
        if n.kube:
            lines.append(f"  - kubernetes server: {n.kube.server} (the token is read over ssh on the node)")
        for k, u in n.urls.items():
            lines.append(f"  - {k}: {u}")
    return "\n".join(lines) + "\n"


def write_session_files(st: dict, nodes: list[Node], ips: dict[str, str]) -> None:
    d = SESSIONS / st["id"]
    cfg = []
    for n in nodes:
        ex = n.ssh_exec()
        user = resolve(ex.user, f"node {n.name} exec.user") if ex.user else None   # ssh does not expand ${USER_NAME} in `User`
        if user is not None and not nodeaccess.USER_RE.match(user):
            raise ConfigError(f"node {n.name}: unsafe ssh user {user!r}")
        # the IP is an alias too, so `ssh <ip>` also goes through the egress proxy
        cfg.append(f"Host {n.name} {ips[n.name]}\n  HostName {ips[n.name]}\n  Port {ex.port}\n" + (f"  User {user}\n" if user else "") +
                   f"  IdentityFile /airlock/id_ed25519\n  IdentitiesOnly yes\n  StrictHostKeyChecking yes\n"
                   f"  UserKnownHostsFile /airlock/known_hosts\n  HostKeyAlias {ex.host}\n"
                   f"  ProxyCommand nc -X connect -x egress:3128 %h %p\n  ServerAliveInterval 30\n")
    (d / "ssh_config").write_text("\n".join(cfg))
    kh = [ln for n in nodes for ln in host_key_lines(n.ssh_exec().host)]
    (d / "known_hosts").write_text("\n".join(kh) + "\n")
    (d / "nodes.json").write_text(json.dumps([{"name": n.name, "mode": n.exec.mode} for n in nodes]))
    ws = Path(st["workspace"])
    git = (st.get("gitmcp") or {}).get("repos")
    (ws / "AIRLOCK_NODES.md").write_text(instructions(nodes) + sources.instructions(st.get("sources", [])) + (gitmcp.instructions(git) if git else "")
                                         + (netaccess.instructions() if st.get("gitmcp") else ""))
    claude_md = ws / "CLAUDE.md"
    if not claude_md.exists():
        claude_md.write_text("Read AIRLOCK_NODES.md first: it lists the nodes of this session and how to run commands on them.\n")
    for f in ("ssh_config", "known_hosts", "nodes.json"):
        (d / f).chmod(0o644)


def refresh_instructions(cfg: Config, sid: str) -> None:
    """Regenerate per-session files after a node's execution mode changed in the UI."""
    st = load_state(sid)
    nodes = [cfg.node(n) for n in st["nodes"]]
    write_session_files(st, nodes, st["ips"])


def allowlist(cfg: Config, nodes: list[Node], ips: dict[str, str], mirrors: bool) -> list[str]:
    allow = [f"{h}:443" for h in (cfg.defaults.get("egress", {}).get("model_api") or MODEL_API)]
    for n in nodes:
        allow.append(f"{ips[n.name]}:{n.ssh_exec().port}")
        if n.kube:
            u = urlparse(n.kube.server)
            allow.append(f"{u.hostname}:{u.port or 443}")
    if mirrors:
        allow += ["pypi.org:443", "files.pythonhosted.org:443", "registry.npmjs.org:443"]
    return sorted(set(allow))


def model_login_args(args: list[str], d: Path, audit: Audit, model_login: bool) -> str | None:
    """Add the model login to a `docker run` argument list. Returns the OAuth token (to pass in the environment) if any."""
    token = claude_oauth_token() if model_login else None
    if token:
        # Passed by name only (`-e NAME`), so the value is never on a command line. It outranks any login file,
        # which is why the host's own login is not copied: two machines sharing one refresh token break each other.
        args += ["-e", "CLAUDE_CODE_OAUTH_TOKEN"]
        audit.log("controller", "model_login", method="oauth_token")
    elif model_login:
        src = Path.home() / ".claude" / ".credentials.json"
        if src.exists():
            cred = d / "claude-credentials.json"
            shutil.copyfile(src, cred)
            cred.chmod(0o600)
    return token


# The agent's user settings, as on the developer's machine (added at the developer's explicit request): the classic renderer
# (`/tui default`), so terminal selection and Ctrl+Shift+C work, and the SessionStart hook that turns the
# `tengu_pewter_brook` feature flag off in ~/.claude.json.
CLAUDE_SETTINGS = {
    "tui": "default",
    "hooks": {"SessionStart": [{"hooks": [{
        "type": "command", "async": True,
        "command": "jq '.cachedGrowthBookFeatures.tengu_pewter_brook = false' ~/.claude.json > ~/.claude.json.tmp && mv ~/.claude.json.tmp ~/.claude.json"}]}]},
}


def apply_claude_settings(ag: str) -> None:
    """Write ~/.claude/settings.json in the agent container (keeps keys already there, ours win). Never fails a session."""
    code = ("import json,os,sys;f=os.path.expanduser('~/.claude/settings.json');os.makedirs(os.path.dirname(f),exist_ok=True);"
            "cur=json.load(open(f)) if os.path.exists(f) else {};cur.update(json.load(sys.stdin));json.dump(cur,open(f,'w'),indent=2)")
    subprocess.run(["docker", "exec", "-i", ag, "python3", "-c", code], input=json.dumps(CLAUDE_SETTINGS), text=True, capture_output=True)


def finish_model_login(ag: str, d: Path, token: str | None) -> None:
    apply_claude_settings(ag)
    if (d / "claude-credentials.json").exists():
        docker("exec", ag, "sh", "-c", "mkdir -p ~/.claude && cp /airlock/claude-credentials.json ~/.claude/.credentials.json")
    if token or (d / "claude-credentials.json").exists():
        # Interactive `claude` runs first-run onboarding (login picker) and a folder-trust prompt even when a token
        # is set; `claude -p` skips both. The session is already the trust boundary, so pre-accept them.
        seed = ('import json,os;f=os.path.expanduser("~/.claude.json");'
                'j=json.load(open(f)) if os.path.exists(f) else {};j["hasCompletedOnboarding"]=True;'
                'j.setdefault("projects",{}).setdefault("/workspace",{})["hasTrustDialogAccepted"]=True;json.dump(j,open(f,"w"))')
        docker("exec", ag, "python3", "-c", seed, check=False)


def _net_gateway(network: str) -> str:
    """The gateway address of a docker network: where the host-side MCP listens so the egress container can relay to it."""
    out = docker("network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", network).stdout.split()
    if not out:
        raise RuntimeError(f"cannot find the gateway address of network {network}")
    return out[0]


def start_session(cfg: Config, node_names: list[str], *, model_login: bool = True, mirrors: bool = False,
                  image: str = IMAGE, ttl: str | None = None, fleet: dict | None = None, mount_names: list[str] | None = None,
                  resume: str | None = None) -> dict:
    """`mount_names` (a spawn from a template): mount only the source folders with these names (`pick_mounts`); None mounts every
    enabled folder as before. `resume` (a wake): the id of a slept session whose id, record directory and workspace are reused."""
    nodes = [cfg.node(n) for n in node_names]
    if not nodes:
        raise ConfigError("a session needs at least one node")
    nodeaccess.require_login()
    from . import fleet as fleetmod
    ff = fleet_fields(**(fleet or {}))
    if mirrors:
        ff.setdefault("egress", "mirrors")
    prep = mcpreg.prepare(cfg, ff["owner"], ff["mcp"])     # MCP-2, MCP-7: unknown server or no token of the OWNER: refused before anything starts
    sid = resume or secrets.token_hex(4)
    with fleetmod.START_LOCK:       # LIF-7: the limit check and the record of the new session are one step
        fleetmod.check_start(cfg, ff["owner"], node_names)
        d = SESSIONS / sid
        d.mkdir(parents=True, exist_ok=bool(resume))
        ws = HOME / "workspaces" / sid
        ws.mkdir(parents=True, exist_ok=bool(resume))
        audit = Audit(sid)
        st = {"id": sid, "status": "starting", "mode": "sandbox", "nodes": node_names, "image": image,
              "workspace": str(ws), "started_at": time.time(), "containers": [], "networks": [], "needs_cleanup": [],
              **ff,
              # snapshot (references only, no secrets): lets stop revoke access even if the node vanished from the config
              "node_specs": {n.name: n.model_dump(mode="json", exclude_none=True) for n in nodes}}
        save_state(st)
    audit.log("controller", "session.start", node=nodes, nodes=node_names, user=ff["owner"])
    try:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"airlock:{sid}", "-f", str(d / "id_ed25519")],
                       check=True)
        pub = (d / "id_ed25519.pub").read_text()
        ips = {n.name: resolve_ip(n.ssh_exec().host) for n in nodes}
        st["ips"] = ips
        st["sources"] = pick_mounts(sources.mounts(sandbox=True, nodes=node_names), mount_names)
        for n in nodes:
            acc = nodeaccess.enable_access(n, sid, pub, str(d / "id_ed25519"), ttl=ttl, audit=audit)
            if not acc.ready:
                raise RuntimeError(f"{n.name}: {acc.detail}")
            st.setdefault("access", {})[n.name] = {"expires": acc.expires}
            save_state(st, keep_edits=True)
        write_session_files(st, nodes, ips)
        base_allow = allowlist(cfg, nodes, ips, mirrors)
        mcpreg.apply_start(st, prep, base_allow)         # `.mcp.json`, the egress file and the allowlist: the template's servers and their hosts only
        allow = st["allow"]
        internal, outbound = f"air-{sid}", f"air-out-{sid}"
        network_create(internal, internal=True)
        network_create(outbound)
        st["networks"] = [internal, outbound]
        # The host-side MCP (SPEC 6.4, F11): on the host, reached through a relay port of the egress container. It offers `git.commit_push`
        # for writable git folders and, in every sandbox session, `request_access` / `access_status` (they file requests, grant nothing).
        gip = _net_gateway(outbound)
        gtoken = secrets.token_urlsafe(32)
        repos = gitmcp.pins(st["sources"])
        st["gitmcp"] = {**gitmcp.start(sid, repos, hashlib.sha256(gtoken.encode()).hexdigest(), gip, d), "repos": repos}
        save_state(st, keep_edits=True)
        relay = ["-e", f"RELAY={gitmcp.PORT_RELAY}={gip}:{st['gitmcp']['port']}"]
        (ws / ".mcp-git.json").write_text(json.dumps({"mcpServers": {"airlock": {
            "type": "http", "url": "${MCP_URL}", "headers": {"Authorization": "Bearer ${MCP_TOKEN}"}}}}, indent=2))
        write_session_files(st, nodes, ips)
        eg = f"air-egress-{sid}"
        docker("run", "-d", "--name", eg, "--network", outbound, "--user", "65534:65534", "--read-only",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-e", f"ALLOW={','.join(base_allow)}", *relay,
               *mcpreg.egress_args(sid), "-v", f"{PROXY_SRC}:/egress_proxy.py:ro", EGRESS_IMAGE, "python", "/egress_proxy.py")
        st["containers"].append(eg)
        docker("network", "connect", "--alias", "egress", internal, eg)
        ag = f"air-agent-{sid}"
        env = {"HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY, "https_proxy": PROXY, "http_proxy": PROXY,
               "NO_PROXY": "egress", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "HOME": "/home/agent", "AIRLOCK_SESSION": sid,
               "CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN": "1"}   # classic renderer: normal terminal selection and copy
        (d / "gitconfig").write_text(gitmcp.agent_gitconfig())
        (d / "gitconfig").chmod(0o644)
        env["GIT_CONFIG_GLOBAL"] = "/airlock/gitconfig"
        env["MCP_URL"] = f"http://egress:{gitmcp.PORT_RELAY}/mcp/"
        args = ["run", "-d", "--name", ag, "--network", internal, "--user", f"{os.getuid()}:{os.getgid()}",
                "-e", "MCP_TOKEN", *[x for n in prep.names for x in ("-e", n)], "--read-only", "--tmpfs", "/tmp", "--tmpfs", f"/home/agent:uid={os.getuid()},gid={os.getgid()}",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512",
                "-v", f"{d}:/airlock:ro", "-v", f"{ws}:/workspace", *sources.docker_args(st["sources"])]
        token = model_login_args(args, d, audit, model_login)
        for k, v in env.items():
            args += ["-e", f"{k}={v}"]
        docker(*args, image, "sleep", "infinity", env={**os.environ, **({"CLAUDE_CODE_OAUTH_TOKEN": token} if token else {}),
                                                         "MCP_TOKEN": gtoken, **prep.env})
        st["containers"].append(ag)
        finish_model_login(ag, d, token)
        st["ssh"] = sshaccess.provision(sid)
        st["status"] = "running"
        audit.log("controller", "session.running", **_audit_nodes(st), allow=allow, containers=st["containers"])
    except Exception as e:
        st["error"] = redact(str(e))
        save_state(st, keep_edits=True)
        audit.log("controller", "session.error", **_audit_nodes(st), error=st["error"])
        stop_session(cfg, sid)
        raise
    save_state(st, keep_edits=True)
    sshaccess.write_config()
    return st


def stop_session(cfg: Config, sid: str) -> dict:
    """Mandatory cleanup: revoke node access, remove containers and networks, delete the key."""
    st = load_state(sid)
    audit = Audit(sid)
    st["status"] = "stopping"
    save_state(st)
    if mcpreg.revoke(cfg, sid, "stop"):       # MCP-6: the session's MCP access goes first; the record changed, so read it again
        st = load_state(sid)
    netaccess.revoke(sid, "stop", audit_user())      # NET-7: the network grants go with the session (a wake does not get them back)
    gitmcp.stop((st.get("gitmcp") or {}).get("pid"))
    for c in st.get("containers", []):
        docker("rm", "-f", c, check=False)
    for n in st.get("networks", []):
        docker("network", "rm", n, check=False)
    pending = []
    for name in st["nodes"]:
        try:
            try:
                node = cfg.node(name)
            except ConfigError:  # renamed or removed by hand-editing the file: use the snapshot taken at start
                spec = st.get("node_specs", {}).get(name)
                if not spec:
                    raise
                node = Node.model_validate(spec)
            ok, detail = nodeaccess.revoke_access(node, sid, audit)
        except Exception as e:  # node removed from config, unreachable, ...
            ok, detail = False, str(e)
        if not ok:
            pending.append({"node": name, "error": redact(detail)})
    st["needs_cleanup"] = pending
    st["status"] = "needs_cleanup" if pending else "stopped"
    st["ended_at"] = time.time()
    d = SESSIONS / sid
    for f in d.glob("id_ed25519*"):
        f.unlink()
    for f in d.glob("claude-credentials.json"):
        f.unlink()
    save_state(st)
    audit.log("controller", "session." + st["status"], **_audit_nodes(st), pending=pending, user=audit_user())
    sshaccess.write_config()
    return st


def delete_session(sid: str) -> None:
    """Remove a finished session's record and workspace. Audit logs are kept (append-only history)."""
    st = load_state(sid)
    if st["status"] != "stopped":
        raise ConfigError(f"session {sid} is {st['status']}: stop it first so the node access is revoked")
    Audit(sid).log("controller", "session.deleted", **_audit_nodes(st), user=audit_user())
    shutil.rmtree(SESSIONS / sid)
    shutil.rmtree(st.get("workspace") or "", ignore_errors=True)
    from . import fleet
    fleet.invalidate()


def discard_session(sid: str) -> list[dict]:
    """Force removal of a stuck session whose node cannot be reached (needs_cleanup / stopping).

    Containers and networks are removed and the session record and workspace are deleted, but the key and sudo rule are NOT
    removed from the node. Returns what may still be there, `[{"node", "error"}]`, and writes it to the audit log. The key
    line carries an expiry marker and `airlock sweep` removes leftovers once the node is reachable. A running or starting
    session is refused: stop it first."""
    st = load_state(sid)
    if st["status"] in ("running", "starting"):
        raise ConfigError(f"session {sid} is {st['status']}: stop it first")
    left = st.get("needs_cleanup") or [{"node": n, "error": "not verified"} for n in st.get("nodes", [])
                                       if st["status"] != "stopped"]
    gitmcp.stop((st.get("gitmcp") or {}).get("pid"))
    for c in st.get("containers", []):
        docker("rm", "-f", c, check=False)
    for n in st.get("networks", []):
        docker("network", "rm", n, check=False)
    Audit(sid).log("controller", "session.discarded", **_audit_nodes(st), forced=True, node_access_may_remain=left, user=audit_user())
    shutil.rmtree(SESSIONS / sid)
    shutil.rmtree(st.get("workspace") or "", ignore_errors=True)
    sshaccess.write_config()
    return left


def remove_session(cfg: Config, sid: str) -> list[dict]:
    """One-click "Stop & remove": whatever state the session is in, it leaves the list.

    1. Not yet stopped (running, starting, stopping, needs_cleanup, container already dead): stop it, which removes the
       containers and tries to revoke the key and sudo rule on every node.
    2. Revocation succeeded: delete the record and workspace (the normal path).
    3. A node could not be reached (EC2 instance stopped, no route): force-discard anyway and return what may still be on
       the node, `[{"node", "error"}]`. The key line carries an expiry marker and `airlock sweep` removes it later."""
    st = load_state(sid)
    if st["status"] != "stopped":
        st = stop_session(cfg, sid)
    if st["status"] == "stopped":
        delete_session(sid)
        return []
    return discard_session(sid)


def remove_many(cfg: Config, ids: list[str]) -> list[str]:
    """Group "Stop & remove". Returns a note per node where access may remain (empty when everything was clean)."""
    if not ids:
        raise ConfigError("select at least one session")
    left, failed = [], []
    for sid in ids:
        try:
            left += [f"{sid}/{p['node']}" for p in remove_session(cfg, sid)]
        except Exception as e:   # one bad record must not block the rest of the selection
            failed.append(f"{sid}: {redact(str(e))}")
    if failed:
        raise ConfigError(f"removed {len(ids) - len(failed)}; failed: " + "; ".join(failed))
    return left


def dead_sessions(mode: str = "sandbox") -> list[str]:
    """Sessions of `mode` that are not doing anything: stopped, stuck in cleanup, running with the agent container gone, or
    "starting" for longer than any start takes (the controller died mid-start). A start in progress is left alone."""
    stats, now = session_stats(), time.time()

    def dead(s: dict) -> bool:
        if s["status"] == "starting":
            return now - s.get("started_at", 0) > 600
        return s["status"] != "running" or not stats.get(s["id"], {}).get("running")
    return [s["id"] for s in list_sessions() if s.get("mode", "sandbox") == mode and dead(s)]


def prune_sessions(allowed=None) -> list[str]:
    """Delete every stopped session (`allowed(state)` narrows it to the ones the caller may remove)."""
    done = []
    for st in list_sessions():
        if st["status"] == "stopped" and (allowed is None or allowed(st)):
            delete_session(st["id"])
            done.append(st["id"])
    return done


def sessions_using(node: str) -> list[str]:
    return [s["id"] for s in list_sessions() if node in s["nodes"] and s["status"] in ("running", "starting", "needs_cleanup")]


def set_node_mode(config_path, name: str, mode: str) -> Config:
    """Change a node's execution mode in the config file and regenerate the instructions of running sessions."""
    from .config import set_exec_mode
    cfg = set_exec_mode(config_path, name, mode)
    for sid in sessions_using(name):
        try:
            refresh_instructions(cfg, sid)
        except Exception:
            pass
    return cfg


def rename_node_checked(config_path, old: str, new: str) -> Config:
    """Rename a node and carry live sessions along: their records, and the ssh config / instructions the agent sees.

    The agent only reads names from files the controller generates, so nothing in a running session depends on the
    old name once those are rewritten. A session that is starting or stopping is left alone: try again in a moment."""
    from .config import rename_node
    new = new.strip()
    if new == old:
        return rename_node(config_path, old, new)
    sessions = [s for s in list_sessions() if old in s["nodes"] and s["status"] in ("running", "starting", "stopping", "needs_cleanup")]
    transient = [s["id"] for s in sessions if s["status"] in ("starting", "stopping")]
    if transient:
        raise ConfigError(f"session(s) {', '.join(transient)} using {old} are starting or stopping: try again in a moment")
    cfg = rename_node(config_path, old, new)
    sources.rename_node(old, new)
    try:
        for st in sessions:
            st["nodes"] = [new if n == old else n for n in st["nodes"]]
            for key in ("ips", "access", "node_specs"):
                if old in st.get(key, {}):
                    st[key][new] = st[key].pop(old)
            if new in st.get("node_specs", {}):
                st["node_specs"][new]["name"] = new
            st["needs_cleanup"] = [{**p, "node": new} if p["node"] == old else p for p in st.get("needs_cleanup", [])]
            save_state(st)
    except Exception:
        rename_node(config_path, new, old)  # could not update the sessions: undo, never leave them pointing at nothing
        sources.rename_node(new, old)
        raise
    for st in sessions:
        if st["status"] == "running" and st.get("ips"):
            try:
                write_session_files(st, [cfg.node(n) for n in st["nodes"]], st["ips"])
            except Exception:
                pass  # best effort: regenerated on the next refresh
    return cfg


def remove_node_checked(config_path, name: str) -> Config:
    return remove_nodes_checked(config_path, [name])


def remove_nodes_checked(config_path, names: list[str]) -> Config:
    """Group delete: removes the free nodes in one validated write; nodes used by a live session are skipped and reported."""
    from .config import load_config, remove_nodes
    if not names:
        raise ConfigError("select at least one node")
    busy = {n: sessions_using(n) for n in names if sessions_using(n)}
    free = [n for n in names if n not in busy]
    cfg = remove_nodes(config_path, free) if free else load_config(config_path)
    for n in free:
        sources.reset_node(n)
    if busy:
        detail = "; ".join(f"{n} (session {', '.join(s)})" for n, s in busy.items())
        raise ConfigError(f"deleted {len(free)}; not deleted, a running AI session uses it (Stop & remove the session first): {detail}")
    return cfg


def edit_meta_checked(config_path, names: list[str], **kw) -> Config:
    """Labels do not affect policy, so they can change under a live session."""
    from .config import edit_meta
    return edit_meta(config_path, names, **kw)


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def dir_size(path: str) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def _docker_view(names: list[str], agents_of) -> tuple[set[str], dict[str, tuple[str, str]]]:
    """Which of `names` are running, and CPU/memory of the running agents: one `docker inspect` and one `docker stats` call.
    `docker stats --no-stream` samples for about a second per call, which is why pages must not wait for it (see `max_age`)."""
    up: set[str] = set()
    if names:
        p = docker("inspect", "--format", "{{.Name}} {{.State.Running}}", *names, check=False)
        up = {ln.split()[0].lstrip("/") for ln in p.stdout.splitlines() if ln.endswith(" true")}
    agents = agents_of(up)
    stats: dict[str, tuple[str, str]] = {}
    if agents:
        p = docker("stats", "--no-stream", "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}", *agents, check=False)
        for ln in p.stdout.splitlines():
            name, _, rest = ln.partition("|")
            cpu, _, mem = rest.partition("|")
            stats[name] = (cpu, mem.split("/")[0].strip())
    return up, stats


_view_cache: dict = {}          # key (the container names asked about) -> (time, up, stats)
_view_lock = threading.Lock()
_view_refreshing: set = set()


def invalidate_stats() -> None:
    with _view_lock:
        _view_cache.clear()


def _cached_docker_view(names: list[str], agents_of, max_age: float):
    """Stale-while-revalidate: a sample younger than `max_age` is reused; an older one for the SAME set of containers is returned at once
    and refreshed in a background thread; a first call or a changed set (a session started or stopped) is fetched synchronously."""
    key = tuple(names)
    now = time.time()
    with _view_lock:
        hit = _view_cache.get(key)
    if hit and now - hit[0] < max_age:
        return hit[1], hit[2]

    def fetch():
        try:
            up, stats = _docker_view(names, agents_of)
            with _view_lock:
                _view_cache[key] = (time.time(), up, stats)
            return up, stats
        finally:
            with _view_lock:
                _view_refreshing.discard(key)

    if hit:
        with _view_lock:
            start = key not in _view_refreshing
            _view_refreshing.add(key)
        if start:
            threading.Thread(target=lambda: _quiet(fetch), daemon=True, name="airlock-stats").start()
        return hit[1], hit[2]
    return fetch()


def _quiet(fn) -> None:
    try:
        fn()
    except Exception:                       # noqa: BLE001 - a failed background refresh keeps the previous sample
        pass


def session_stats(sizes: bool = True, max_age: float | None = None) -> dict[str, dict]:
    """Live view per session: are the containers actually up, CPU and memory of the agent, workspace disk use.

    One `docker inspect` and one `docker stats` call for all sessions. With `max_age` (seconds; pages and polls) the docker part is
    cached and refreshed in the background so a request never waits a second for the stats sample; without it every call asks docker."""
    sessions = list_sessions()
    live = [s for s in sessions if s["status"] in ("running", "starting", "needs_cleanup", "stopping")]
    names = [n for s in live for n in (f"air-agent-{s['id']}", f"air-egress-{s['id']}")]
    agents_of = lambda up: [f"air-agent-{s['id']}" for s in live if f"air-agent-{s['id']}" in up]      # noqa: E731
    up, stats = _cached_docker_view(names, agents_of, max_age) if max_age else _docker_view(names, agents_of)
    out = {}
    for s in sessions:
        sid = s["id"]
        agent_up = f"air-agent-{sid}" in up
        cpu, mem = stats.get(f"air-agent-{sid}", ("", ""))
        ws = s.get("workspace")
        out[sid] = {"status": s["status"], "running": agent_up, "egress_up": f"air-egress-{sid}" in up,
                    "cpu": cpu or "-", "mem": mem or "-",
                    "workspace": human_bytes(dir_size(ws)) if sizes and ws and os.path.isdir(ws) else "-"}
    return out


def delete_many(ids: list[str], cfg: Config | None = None) -> list[str]:
    """Group delete. With `cfg`, running sessions are stopped first (node access revoked) and then deleted; a session whose
    node cleanup fails stays listed as needs_cleanup so the key and sudo rule are never forgotten. Without `cfg`,
    running sessions are skipped and reported."""
    if not ids:
        raise ConfigError("select at least one session")
    skipped = []
    for sid in ids:
        try:
            if cfg and state_path(sid).exists() and load_state(sid)["status"] in ("running", "starting"):
                st = stop_session(cfg, sid)
                if st["status"] != "stopped":
                    bad = "; ".join(f"{p['node']}: {p['error']}" for p in st["needs_cleanup"])
                    skipped.append(f"{sid} (stopped, but cleanup on the node failed: {bad}. Retry Stop, the key and sudo rule are still there)")
                    continue
            delete_session(sid)
        except ConfigError as e:
            skipped.append(f"{sid} ({load_state(sid)['status']})" if state_path(sid).exists() else str(e))
    if skipped:
        raise ConfigError(f"deleted {len(ids) - len(skipped)}; not deleted: {', '.join(skipped)}")
    return ids


def retry_cleanup(cfg: Config) -> list[str]:
    """Retry revocation for sessions stuck in needs_cleanup."""
    done = []
    for st in list_sessions():
        if st["status"] == "needs_cleanup":
            if stop_session(cfg, st["id"])["status"] == "stopped":
                done.append(st["id"])
    return done


def sweep(cfg: Config) -> dict[str, list[str]]:
    """Controller-start sweeper: remove airlock markers whose session is gone or expired."""
    live = live_ids()
    removed: dict[str, list[str]] = {}
    for n in cfg.nodes:
        try:
            stale = nodeaccess.stale_sessions(n, live)
        except Exception as e:
            removed[n.name] = [f"unreachable: {e}"]
            continue
        for sid in stale:
            nodeaccess.revoke_access(n, sid)
        if stale:
            removed[n.name] = stale
    return removed


def revoke_mcp_tokens(sid: str, st: dict) -> list[str]:
    """LIF-5, MCP-6: drop the MCP access of the session (the egress file, the servers in `.mcp.json`, the token variables of the running
    tmux server; the container env goes with the container). Returns the server ids dropped, [] when it had none. `kill_session` calls
    it first, before egress is closed; `stop_session` calls the same function, so a second call revokes nothing and audits nothing."""
    return mcpreg.revoke(None, sid, "kill", audit_user())


def kill_session(cfg: Config, sid: str, user: str | None = None) -> dict:
    """LIF-5, the kill switch: in this order revoke the MCP tokens (F7 hook), close egress (the egress container goes first, so the
    agent can reach nothing even if a later step is slow), then `stop_session`: remove the agent and the other containers and
    networks, revoke the session's ssh key and sudo rule on every node, delete the key files and the ssh config entry. Audited as
    `session.kill` with the acting user. A session that is already stopped is refused."""
    st = load_state(sid)
    if st["status"] == "stopped":
        raise ConfigError(f"session {sid} is already stopped")
    user = user or audit_user()
    audit = Audit(sid)
    mcp = revoke_mcp_tokens(sid, st)
    netaccess.revoke(sid, "kill", user)
    for c in st.get("containers", []):
        if c.startswith("air-egress-"):
            docker("rm", "-f", c, check=False)
    st = stop_session(cfg, sid)
    audit.log("controller", "session.kill", **_audit_nodes(st), user=user, status=st["status"], mcp_revoked=mcp,
              egress_closed=True, key_revoked=not st.get("needs_cleanup"), pending=st.get("needs_cleanup") or [])
    return st


def sleep_session(cfg: Config, sid: str, idle_s: float | None = None) -> dict:
    """LIF-4: put a session to sleep: stop it (containers and networks removed, node access revoked) and keep its workspace and
    record, marked `slept_at`. Audited as `session.idle_sleep`."""
    st = stop_session(cfg, sid)
    if st["status"] == "stopped":
        st["slept_at"] = time.time()
        save_state(st)
    Audit(sid).log("controller", "session.idle_sleep", **_audit_nodes(st), user="ttl", idle_s=idle_s, status=st["status"],
                   workspace_kept=True)
    return st


WAKE_KEEP = ("group", "template", "parent", "mcp", "budget_usd", "ttl", "task", "name", "harness", "egress")


def wake_session(cfg: Config, config_path, sid: str, user: str) -> dict:
    """LIF-4 (Wake): start a slept session again through the normal start path (`start_session` or `start_gateway_session`), so every
    F4 limit applies to its owner and the node access is enabled afresh. The session keeps its id, workspace, owner, name, group,
    template, budget and TTL. Audited as `session.wake` with the acting user. A session that is not asleep is refused; when the start
    fails the record goes back to asleep (the workspace is still there) and the error is raised."""
    st = load_state(sid)
    if st.get("status") != "stopped" or not st.get("slept_at"):
        raise ConfigError(f"session {sid} is not asleep (only a session put to sleep after idling can be woken)")
    if not Path(st.get("workspace") or "").is_dir():
        raise ConfigError(f"session {sid} has no workspace any more; start a new session instead")
    slept_at = st["slept_at"]
    fl = {k: st[k] for k in WAKE_KEEP if st.get(k) not in (None, "", [])}
    if st.get("mcp_dropped") and not fl.get("mcp"):
        fl["mcp"] = list(st["mcp_dropped"])        # stop and kill moved the servers here; the owner's token must still exist (start checks)
    fl["owner"] = st.get("owner") or current_user()
    try:
        if st.get("mode") == "gateway":
            from . import gwsession
            new = gwsession.start_gateway_session(cfg, config_path, st["environment"], image=st.get("image") or gwsession.AGENT_IMAGE, fleet=fl,
                                                  mount_names=[mount_name(m) for m in st.get("sources") or []], resume=sid)
        else:
            new = start_session(cfg, list(st.get("nodes") or []), image=st.get("image") or IMAGE, fleet=fl,
                                mirrors=st.get("egress") == "mirrors",       # F6 follow-up: a woken session keeps its egress profile
                                mount_names=[mount_name(m) for m in st.get("sources") or []], resume=sid)
    except Exception:
        try:
            cur = load_state(sid)
            cur["slept_at"] = slept_at
            save_state(cur)
        except Exception:      # noqa: BLE001 - the original error is the one to report
            pass
        raise
    if st.get("visibility"):
        new["visibility"] = st["visibility"]
        save_state(new)
    Audit(sid).log("controller", "session.wake", **_audit_nodes(new), user=user, slept_s=int(time.time() - slept_at), workspace_kept=True)
    return new


def sweep_idle(cfg: Config) -> dict[str, list[str]]:
    """LIF-4, the idle TTL. For every session with a `ttl` record: a running session whose fleet state has been idle (or done) for
    `idle_sleep_s` is put to sleep; a sleeping one is removed (record and workspace deleted, audit kept) `remove_s` after it fell
    asleep. Busy, blocked and stopped-by-hand sessions are never touched. The idle clock is the fleet state's `since`, so it starts
    when the console first saw the session idle. Returns {"slept": [ids], "removed": [ids]}; one failing session does not stop the rest."""
    from . import fleet as fleetmod
    now = time.time()
    out: dict[str, list[str]] = {"slept": [], "removed": []}
    try:
        stats = session_stats(sizes=False)
    except Exception:       # noqa: BLE001 - docker unknown: never put anything to sleep on a guess
        stats = None
    stuck = fleetmod.stuck_after_s(cfg)
    for st in list_sessions():
        ttl = st.get("ttl") or {}
        sid = st.get("id", "?")
        try:
            if st.get("status") == "stopped" and st.get("slept_at"):
                rm = ttl.get("remove_s")
                if rm and now - st["slept_at"] >= rm:
                    Audit(sid).log("controller", "session.idle_remove", **_audit_nodes(st), user="ttl", asleep_s=int(now - st["slept_at"]))
                    delete_session(sid)
                    out["removed"].append(sid)
                continue
            lim = ttl.get("idle_sleep_s")
            if st.get("status") != "running" or not lim or stats is None:
                continue
            row = fleetmod._row(st, now=now, user="", stats=stats, stuck_after=stuck)
            if row.state in ("idle", "done") and row.since is not None and now - row.since >= lim:
                if sleep_session(cfg, sid, idle_s=int(now - row.since))["status"] == "stopped":
                    out["slept"].append(sid)
        except Exception as ex:      # noqa: BLE001
            Audit(sid).log("controller", "session.ttl_error", user="ttl", error=redact(str(ex))[:300])
    return out


def exec_in(sid: str, *cmd: str, timeout: float = 60) -> subprocess.CompletedProcess:
    p = subprocess.run(["docker", "exec", f"air-agent-{sid}", *cmd], capture_output=True, text=True, timeout=timeout)
    p.stdout, p.stderr = redact(p.stdout), redact(p.stderr)
    return p
