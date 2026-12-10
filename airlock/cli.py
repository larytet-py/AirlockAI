"""airlock command line."""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

from . import ops, runner, session
from .config import (ConfigError, export_config, load_config, missing_vars, secret_values)

ROOT = Path(__file__).resolve().parent.parent


def cmd_validate(a, cfg) -> int:
    miss = missing_vars(cfg)
    if miss:
        print("undefined environment variables: " + ", ".join(miss), file=sys.stderr)
        return 1
    from . import envs, patterns
    ev = envs.environments(cfg)
    for raw in cfg.query_patterns:
        p = patterns.Pattern.model_validate(raw)
        for env in [x for x in ev if p.in_scope(x.name)] or [None]:
            try:
                patterns.validate(p, patterns.Policy())   # route allowlists apply when the pattern is approved and run
            except patterns.PatternError as e:
                print(f"query pattern {p.name}: {e}", file=sys.stderr)
                return 1
    print(f"ok: {len(cfg.nodes)} nodes, {len(cfg.operations)} operations, "
          f"{len(cfg.environments)} environments, {len(cfg.query_patterns)} query patterns"
          + (f", {len(cfg.templates)} templates" if cfg.templates else "")
          + (f", {len(cfg.mcp_servers)} MCP servers" if cfg.mcp_servers else ""))
    return 0


def health(node, timeout: float = 5) -> dict:
    ex = node.ssh_exec()
    try:
        with socket.create_connection((ex.host, ex.port), timeout=timeout) as s:
            banner = s.recv(64).decode(errors="replace").strip()
        return {"name": node.name, "reachable": True, "banner": banner}
    except OSError as e:
        return {"name": node.name, "reachable": False, "banner": str(e)}


def cmd_nodes_status(a, cfg) -> int:
    """Every node with its state, load, memory, disk and slots (docs/fleet/FLEET_SRS.md NOD-1); `--json` is what GET /api/fleet/nodes returns."""
    from . import nodeview
    snap = nodeview.snapshot(cfg, session.current_user())
    if a.json:
        print(json.dumps(snap, indent=2))
        return 0
    gb = lambda b: "-" if b is None else f"{b / 2 ** 30:.1f}"   # noqa: E731
    for r in snap["nodes"]:
        load = "-" if r["load1"] is None else f"{r['load1']:.2f} {r['load5']:.2f} {r['load15']:.2f}" + (f" /{r['cores']} cores" if r["cores"] else "")
        disk = " ".join(f"{d['mount']}={d['pct']}" for d in r["disks"]) or "-"
        slots = f"{r['slots']['used']}/{r['slots']['max']}" if r["slots"]["max"] is not None else f"{r['slots']['used']}/-"
        print(f"{r['name']:20} {r['state']:11} ec2={r['ec2_state'] or '-':9} load {load:30} mem {gb(r['mem_used'])}/{gb(r['mem_total'])}G  disk {disk}  slots {slots}")
        for w in r["warnings"]:
            print(f"{'':20} ! {w}")
        if r["state"] == "unreachable" and r["error"]:
            print(f"{'':20} {r['error']}")
    s = snap["summary"]
    print(f"{s['up']} of {s['total']} up, {s['unreachable']} unreachable, {s['stopped']} stopped")
    return 0


def cmd_nodes(a, cfg) -> int:
    from .config import add_node, node_spec
    if a.action == "status":
        return cmd_nodes_status(a, cfg)
    if a.action == "add":
        if len(a.args) != 2:
            raise ConfigError("usage: airlock nodes add NAME HOST [--exec-mode M] [--user U]")
        add_node(a.config, node_spec(a.args[0], a.args[1], port=a.port, user=a.user,
                                     mode=a.exec_mode))
        print(f"added {a.args[0]}")
        return 0
    if a.action == "import-aws":
        from . import awsimport
        if not awsimport.available():
            raise ConfigError("the AWS CLI is not installed on this host")
        found = awsimport.new_instances(cfg, awsimport.find_instances(
            cfg, user=a.aws_user, regions=a.region or None, profile=a.profile, include_stopped=not a.running_only))
        if not found:
            print("no new instances found for this user")
            return 0
        taken = {n.name for n in cfg.nodes}
        from .config import add_node
        for i in found:
            spec = awsimport.to_spec(i, cfg, taken)
            taken.add(spec["name"])
            print(f"{'adding ' if a.yes else 'found  '} {spec['name']:28} {i.id} {i.state:8} {spec['host']}  (tag: {i.matched_on})")
            if a.yes:
                add_node(a.config, spec)
        if not a.yes:
            print("dry run: nothing written. Re-run with --yes to add these nodes to the config.")
        return 0
    if a.action == "tag":
        if not a.args:
            raise ConfigError("usage: airlock nodes tag NAME [NAME...] [--label l] [--unlabel l]   (labels only: tags were removed)")
        session.edit_meta_checked(a.config, a.args, add_labels=a.label, remove_labels=a.unlabel)
        print(f"updated {', '.join(a.args)}")
        return 0
    if a.action == "remove":
        session.remove_node_checked(a.config, a.args[0] if a.args else "")
        print(f"removed {a.args[0]}")
        return 0
    if a.action == "set-mode":
        if len(a.args) != 2:
            raise ConfigError("usage: airlock nodes set-mode NAME direct|ssh|ssh_sudo")
        session.set_node_mode(a.config, a.args[0], a.args[1])
        print(f"{a.args[0]}: exec mode is now {a.args[1]}")
        return 0
    for n in cfg.nodes:
        h = health(n) if a.action == "health" else {}
        extra = f"  {'up' if h['reachable'] else 'DOWN'} {h['banner']}" if h else ""
        labels = f" [{','.join(n.labels)}]" if n.labels else ""
        print(f"{n.name:20} {n.host:42} exec={n.exec.mode:8}{labels}{extra}")
    return 0


def cmd_run(a, cfg) -> int:
    node = cfg.node(a.node)
    ex = node.ssh_exec().model_copy(update={"auth": "key", "mode": node.exec.mode})
    r = runner.run(ex, a.command)
    sys.stdout.write(r.out)
    sys.stderr.write(r.err)
    return r.rc


def _require(cfg, action: str, sid: str) -> None:
    """GOV-1 for the CLI: the acting user is the controller's own user ($AIRLOCK_USER, else the OS user). A refusal is an error."""
    from . import fleet
    fleet.require(cfg, session.current_user(), action, sid)


def cmd_session(a, cfg) -> int:
    if a.action == "name":
        from . import sshaccess
        if not a.id:
            raise ConfigError("usage: airlock session name ID [NAME]  (empty NAME clears it)")
        _require(cfg, "rename", a.id)
        nm = sshaccess.set_name(a.id, " ".join(a.command))
        print(f"session {a.id}: " + (f"named {nm}; ssh {nm}" if nm else "name cleared"))
        return 0
    if a.action == "start" and a.env:
        from . import gwsession
        for _ in range(a.count):
            st = gwsession.start_gateway_session(cfg, a.config, a.env, model_login=not a.no_model_login)
            print(f"session {st['id']} running (gateway); environment: {a.env}; tools: {', '.join(st['tools'])}")
            print(f"attach: airlock session attach {st['id']}")
        return 0
    if a.action == "start":
        if not a.nodes:
            raise ConfigError("session start needs --nodes NAME[,NAME...]")
        names = a.nodes.split(",")
        st = session.start_session(cfg, names, model_login=not a.no_model_login, mirrors=a.mirrors)
        print(f"session {st['id']} running; nodes: {', '.join(names)}")
        print(f"egress allowlist: {', '.join(st['allow'])}")
        print(f"attach: airlock session attach {st['id']}")
    elif a.action == "stop":
        _require(cfg, "stop", a.id)
        st = session.stop_session(cfg, a.id)
        print(f"session {a.id}: {st['status']}")
        for p in st["needs_cleanup"]:
            print(f"  needs cleanup on {p['node']}: {p['error']}")
        return 1 if st["needs_cleanup"] else 0
    elif a.action == "rm":
        _require(cfg, "stop", a.id)
        if a.force:
            for p in session.discard_session(a.id):
                print(f"  not removed on {p['node']} (may remain): {p['error']}. Run `airlock sweep` once it is reachable")
        else:
            session.delete_session(a.id)
        print(f"session {a.id} removed" + (" (forced)" if a.force else ""))
    elif a.action == "prune":
        from . import fleet
        me = session.current_user()
        print("removed:", ", ".join(session.prune_sessions(lambda st: fleet.can(me, "stop", st, cfg))) or "nothing")
    elif a.action == "kube-refresh":
        from . import gwsession
        if not a.id:
            raise ConfigError("usage: airlock session kube-refresh ID")
        exp = gwsession.refresh_kube(cfg, a.id)["expires"]
        print(f"session {a.id}: new Kubernetes token" + (f", expires {time.strftime('%Y-%m-%d %H:%M', time.localtime(exp))}" if exp else ""))
    elif a.action == "list":
        for s in session.list_sessions():
            print(f"{s['id']}  {s.get('name', ''):16} {s['status']:14} " + (f"gateway:{s.get('environment')}" if s.get("mode") == "gateway" else ",".join(s["nodes"])))
    elif a.action == "attach":
        cmd = a.command or session.CLAUDE_CMD
        if cmd[0] == "bash":  # a shell starts in /src (the mounted source), falling back to /workspace
            cmd = ["bash", "-lc", "cd /src 2>/dev/null || cd /workspace; exec bash -l"]
        from . import mcpreg
        try:
            tok_args, tok_env = mcpreg.exec_env(session.load_state(a.id))     # the OWNER's MCP tokens, by name (values in the environment only)
        except ConfigError:
            tok_args, tok_env = [], {}
        os.environ.update(tok_env)
        os.execvp("docker", ["docker", "exec", "-it", "-e", "CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN=1", *tok_args, f"air-agent-{a.id}", *cmd])
    return 0


def cmd_ops(a, cfg) -> int:
    catalog = ops.load_operations(cfg)
    if a.action == "list":
        for o in catalog.values():
            ps = ",".join(p.name for p in o.params)
            print(f"{o.name:16} {o.risk:12} {o.description}" + (f"  params: {ps}" if ps else ""))
        return 0
    if a.name not in catalog:
        raise ConfigError(f"unknown operation {a.name!r}; try: airlock ops list")
    if not a.nodes:
        raise ConfigError("ops run needs --nodes NAME[,NAME...]")
    nodes = [cfg.node(n) for n in a.nodes.split(",")]
    params = dict(kv.split("=", 1) for kv in a.param)
    rc = 0
    for name, r in ops.run_operation(cfg, catalog[a.name], nodes, params, confirm=a.yes).items():
        print(f"=== {name} (rc={r.rc})")
        print(r.out, end="")
        if r.err.strip():
            print(r.err, end="", file=sys.stderr)
        rc = rc or r.rc
    return rc


def prompt_claude_token() -> bool:
    """Ask for a `claude setup-token` token and save it. Empty input skips; returns whether a token was saved."""
    import getpass

    from .config import ConfigError, save_claude_oauth_token
    print("To get a token: run `claude setup-token` in another terminal, sign in in the browser, and copy the token it prints.")
    while True:
        t = getpass.getpass("Paste the token (input is hidden, empty to skip): ")
        if not t.strip():
            return False
        try:
            f = save_claude_oauth_token(t)
        except ConfigError as e:
            print(f"error: {e}")
            continue
        print(f"saved to {f} (mode 600). New sandbox sessions sign in with it automatically; running sessions are unchanged.")
        return True


def cmd_auth(a, cfg) -> int:
    from .config import check_claude_token, claude_oauth_token
    if a.action == "status":
        t = claude_oauth_token()
        print("claude token:", f"set, {check_claude_token(t)} (checked with the API)" if t
              else "not set (run: claude setup-token, then: airlock auth claude-token)")
        return 0
    prompt_claude_token()
    return 0


def cmd_sweep(a, cfg) -> int:
    print("retried:", session.retry_cleanup(cfg))
    for node, sids in session.sweep(cfg).items():
        print(f"{node}: removed stale {sids}")
    idle = session.sweep_idle(cfg)                      # LIF-4: the idle TTL of template sessions
    if idle["slept"] or idle["removed"]:
        print(f"idle TTL: put to sleep {idle['slept'] or 'none'}; removed {idle['removed'] or 'none'}")
    return 0


def cmd_spawn(a, cfg) -> int:
    """Start 1 to 8 sessions from a template (docs/fleet/FLEET_SRS.md LIF-2); `--json` prints {"ids", "requested", "error"}."""
    from . import spawn
    req = {"template": a.template, "node": a.node, "count": a.count, "task": a.task or "", "group": a.group or "", "name": a.name or ""}
    out = spawn.spawn(cfg, a.config, req, session.current_user())
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        for sid in out["ids"]:
            print(f"session {sid} started (template {a.template}, {a.node})")
        if out["error"]:
            print(f"started {len(out['ids'])} of {out['requested']}: {out['error']}", file=sys.stderr)
    return 1 if out["error"] else 0


def cmd_kill(a, cfg) -> int:
    """The kill switch (LIF-5): revoke the session's ssh key, close egress, stop it. Audited as session.kill with the acting user."""
    sid = _session_id(a.session)
    _require(cfg, "kill", sid)
    st = session.kill_session(cfg, sid, session.current_user())
    print(f"session {sid}: killed ({st['status']})")
    for p in st.get("needs_cleanup") or []:
        print(f"  key not revoked on {p['node']}: {p['error']}. Run `airlock sweep` once it is reachable", file=sys.stderr)
    return 1 if st.get("needs_cleanup") else 0


def _read_token(env_name: str) -> str:
    """A token for `airlock mcp token set`: from the named environment variable, else from stdin (a prompt without echo when stdin is a
    terminal). Never from the command line, so it is not in the process list or the shell history."""
    if env_name:
        v = os.environ.get(env_name, "")
        if not v.strip():
            raise ConfigError(f"the environment variable {env_name} is not set or empty")
        return v
    if sys.stdin.isatty():
        import getpass
        return getpass.getpass("MCP token (not shown): ")
    return sys.stdin.readline()


def cmd_mcp(a, cfg) -> int:
    """MCP registry (docs/fleet/FLEET_SRS.md MCP-1, 3, 6, 7): list, token set|remove, connect, disconnect. The acting user is the
    controller's own user; the token store is that user's own file."""
    from . import mcpreg
    me = session.current_user()
    args = list(a.args)
    if a.action == "list":
        snap = mcpreg.snapshot(cfg, me)
        if a.json:
            print(json.dumps(snap, indent=2))
            return 0
        if not snap["servers"]:
            print("no MCP servers (add mcp_servers: to the config)")
        for s in snap["servers"]:
            tok = "-" if s["token_set"] is None else ("token set" if s["token_set"] else "NO TOKEN (airlock mcp token set " + s["id"] + ")")
            print(f"{s['id']:16} {'PROD ' if s['production'] else '     '}{s['auth']:13} {s['url']}  {tok}")
            for t in s["tools"]:
                print(f"    {t['name']:28} {t['risk']:9} {t['policy']}")
            for u in s["used_by"]:
                print(f"    used by {u['id']} ({u['owner']})")
        return 0
    if a.action == "token":
        if len(args) != 2 or args[0] not in ("set", "remove"):
            raise ConfigError("usage: airlock mcp token set ID [--env VARIABLE]   (the value comes from stdin or the variable, never an argument)\n"
                              "       airlock mcp token remove ID")
        sid = args[1]
        if args[0] == "set":
            reg = mcpreg.servers(cfg)
            env_name = a.env or ""
            if not env_name and sys.stdin.isatty():           # interactive: the server's own token_env, when that variable is set, saves the prompt
                te = (reg.get(sid) or {}).get("token_env") or ""
                env_name = te if te and os.environ.get(te, "").strip() else ""
            mcpreg.set_token(me, sid, _read_token(env_name), cfg)
            from .audit import Audit
            Audit("settings").log("cli", "mcp.token_set", user=me, server=sid)
            print(f"token for {sid} saved for {me}")
        else:
            gone = mcpreg.remove_token(me, sid)
            if gone:
                from .audit import Audit
                Audit("settings").log("cli", "mcp.token_remove", user=me, server=sid)
            print(f"token for {sid} " + ("removed" if gone else "was not set"))
        return 0
    if a.action in ("connect", "disconnect"):
        if len(args) != 2:
            raise ConfigError(f"usage: airlock mcp {a.action} SESSION SERVER")
        sid = _session_id(args[0])
        st = (mcpreg.connect if a.action == "connect" else mcpreg.disconnect)(cfg, sid, args[1], me)
        done = "connected" if a.action == "connect" else "disconnected"
        print(f"session {sid}: {done} {args[1]}; servers now: {', '.join(st.get('mcp') or []) or 'none'}")
        return 0
    raise ConfigError("usage: airlock mcp list | token set|remove ID | connect SESSION ID | disconnect SESSION ID")


def cmd_image(a, cfg) -> int:
    uid = ["--build-arg", f"UID={os.getuid()}"]
    if not a.gateway:
        return subprocess.call(["docker", "build", *uid, "-t", session.IMAGE, str(ROOT / "agent-image")])
    from . import gwsession  # Mode 2: the agent image without ssh/kubectl, and the gateway image that holds the credentials
    rc = subprocess.call(["docker", "build", *uid, "-f", str(ROOT / "agent-image" / "Dockerfile.gateway"), "-t", gwsession.AGENT_IMAGE,
                          str(ROOT / "agent-image")])
    return rc or subprocess.call(["docker", "build", *uid, "-f", str(ROOT / "gateway-image" / "Dockerfile"), "-t", gwsession.GATEWAY_IMAGE, str(ROOT)])


def cmd_ssh(a, cfg) -> int:
    from . import sshaccess
    if a.action == "setup":
        print(sshaccess.setup_include())
        for line in sshaccess.refresh_sessions():  # re-install the key in running agent containers (repairs a replaced key)
            print(line)
        print("then:  ssh <session id or name>   (user agent; run `airlock session list`)")
        return 0
    print(sshaccess.write_config())
    return 0


def cmd_envs(a, cfg) -> int:
    from . import envs
    if a.action == "list":
        reg = envs.environments(cfg)
        for e in reg:
            ex = e.exec_for("kubernetes")
            tools = ",".join(f"{t}:{(e.tool(t) or {}).get('mode', 'read')}" for t in e.tool_names())
            miss = [v for v, s in envs.secret_status(e).items() if s == "missing"]
            print(f"{e.name:16} ctx={e.kube_context or '-':20} exec={ex.mode:9} tools={tools}" + (f"  missing secrets: {','.join(miss)}" if miss else ""))
        known = {e.kube_context for e in reg}
        for c in envs.kubectl_contexts():
            if c not in known:
                print(f"{c:16} (local kubectl context, not registered: airlock envs add {envs.sanitise_name(c)} --context {c})")
        return 0
    if a.action == "add":
        if len(a.args) != 1:
            raise ConfigError("usage: airlock envs add NAME [--context C] [--exec-mode M] [--host H] [--user U] [--tool name[:k=v,..]] [--no-check]")
        tools = {}
        for t in a.tool or ["kubernetes"]:
            name, _, rest = t.partition(":")
            tools[name] = envs.parse_tool_settings(rest)
        spec = envs.env_spec(a.args[0], context=a.context, mode=a.exec_mode, host=a.host, user=a.user, tools=tools)
        env = envs.Environment.model_validate(spec)
        if not a.no_check and "kubernetes" in env.tool_names():
            err = envs.check_cluster(env)
            if err:
                raise ConfigError(f"check failed: {err} (use --no-check to save anyway)")
        envs.add_environment(a.config, spec)
        print(f"added environment {a.args[0]}")
        return 0
    if a.action == "set-mode":
        if len(a.args) != 2:
            raise ConfigError("usage: airlock envs set-mode NAME direct|ssh|ssh_sudo [--host H]")
        envs.set_env_exec(a.config, a.args[0], a.args[1], a.host)
        print(f"{a.args[0]}: exec mode is now {a.args[1]}")
        return 0
    if a.action == "remove":
        envs.remove_environments(a.config, a.args)
        print("removed " + ", ".join(a.args))
        return 0
    if a.action == "check":
        for e in ([envs.environment(cfg, n) for n in a.args] or envs.environments(cfg)):
            err = envs.check_cluster(e)
            print(f"{e.name:16} {'ok' if not err else 'FAILED: ' + err}")
        return 0
    return 0


def cmd_patterns(a, cfg) -> int:
    from . import envs
    from .patternstore import PatternStore
    from .patterns import Pattern, PatternError
    import yaml
    st = PatternStore()
    if a.action == "list":
        for p in st.list():
            sc = p.scope if p.scope == "global" else ",".join(p.scope)
            flag = "proposed" if p.proposed_by_agent else ("on" if p.enabled else "off")
            tpl = p.template if isinstance(p.template, str) else str(p.template)
            print(f"{p.name:24} {p.kind:14} {flag:8} v{st.version(p.name)} scope={sc} risk={p.risk}  {tpl[:70]}")
        return 0
    if a.action == "export":
        print(st.export_yaml(), end="")
        return 0
    if a.action == "import":
        data = yaml.safe_load(Path(a.args[0]).read_text()) if a.args else {}
        items = data.get("query_patterns") if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise ConfigError("expected a list under query_patterns")
        for raw in items:
            Pattern.model_validate(raw)
        print("imported:", ", ".join(st.import_list(items, by="cli")) or "nothing changed")
        return 0
    if a.action == "sync":  # config file -> store
        print("synced:", ", ".join(st.import_list(list(cfg.query_patterns), by="config")) or "nothing changed")
        return 0
    name = a.args[0] if a.args else ""
    if a.action in ("enable", "disable"):
        st.set_enabled(name, a.action == "enable")
    elif a.action == "rm":
        st.remove(name)
    print(f"{name}: {a.action} ok")
    return 0


def cmd_proposals(a, cfg) -> int:
    """SPEC 7.8: what agents asked for. Approve or reject items: airlock proposals approve ID [ITEM ...] (default: all pending)."""
    from . import proposals as PR
    from .patternstore import PatternStore
    st = PatternStore()
    PR.import_inboxes(st)
    if a.action == "list":
        for x in st.proposals("pending"):
            print(f"{x['id']}  {x['env']:12} {x['by']:8} {x['task'][:80]}")
            for i in x["items"]:
                if i["decision"] == "pending":
                    body = json.loads(i["body_json"])
                    what = body.get("route", {}).get("kind", "") + "/" + body.get("route", {}).get("name", "") if i["kind"] == "route" else \
                        body.get("pattern", {}).get("name") if i["kind"] == "query" else body.get("pattern")
                    print(f"    {i['item_id']:4} {i['kind']:6} {what}")
        return 0
    if not a.args:
        raise ConfigError("usage: airlock proposals approve|reject ID [ITEM ...] [--note TEXT]")
    pid, items = a.args[0], a.args[1:]
    rec = st.proposal(pid)
    if rec is None:
        raise ConfigError(f"unknown proposal {pid}")
    items = items or [i["item_id"] for i in rec["items"] if i["decision"] == "pending"]
    out = PR.decide(st, cfg, pid, approve=items if a.action == "approve" else [], reject=items if a.action == "reject" else [],
                    note=a.note or "", by="cli")
    for i in out["items"]:
        print(f"{i['id']:4} {i['kind']:6} {i['name']:40} {i['decision']}" + (f"  {i.get('result', '')}" if i.get("result") else ""))
    return 0


def cmd_stats(a, cfg) -> int:
    """Usage statistics of approved patterns, derived from the audit (SPEC 7.8)."""
    from . import usage
    from .patternstore import PatternStore
    st = PatternStore()
    if a.action == "rebuild":
        print(f"{usage.rebuild(st)} call(s) read from the audit")
        return 0
    usage.update(st)
    for name, s in sorted(usage.stats(st).items(), key=lambda kv: -kv[1]["last_used"]):
        last = time.strftime("%Y-%m-%d %H:%M", time.localtime(s["last_used"]))
        print(f"{name:32} calls={s['calls']:<6} 7d={s['calls_7d']:<5} errors={s['errors']:<4} last={last} p50={s['p50_ms']}ms")
    return 0


def inbox_state(sid: str) -> dict | None:
    try:
        return session.load_state(sid)
    except Exception:   # noqa: BLE001
        return None


def cmd_approvals(a, cfg) -> int:
    from . import gwsession
    if a.action == "list":
        from . import fleet
        me = session.current_user()
        for x in gwsession.pending_approvals():
            if not fleet.can(me, "see", {"id": x["session"], **(inbox_state(x["session"]) or {})}, cfg):
                continue
            print(f"{x['session']}/{x['id']}  {x['environment']:12} {x['tool']:28} {x['risk']:12} {x['args']}")
        return 0
    if len(a.args) != 1 or "/" not in a.args[0]:
        raise ConfigError("usage: airlock approvals approve|reject|session SESSION/ID")
    sid, aid = a.args[0].split("/", 1)
    _require(cfg, "decide", sid)
    gwsession.decide(sid, aid, {"approve": "approved", "reject": "rejected", "session": "session"}[a.action])
    print("recorded")
    return 0


def cmd_fleet(a, cfg) -> int:
    """Every session with its state and why (docs/fleet/FLEET_SRS.md FLT-1); `--json` is what GET /api/fleet returns."""
    from . import fleet
    snap = fleet.snapshot(cfg, detached=True)
    if a.json:
        print(json.dumps(snap, indent=2))
        return 0
    cut = lambda t, n: t if len(t) <= n else t[:n - 1] + "…"   # noqa: E731
    for r in snap["rows"]:
        flags = ",".join(r["flags"])
        print(f"{r['id']:10} {r['mode']:8} {r['state']:8} {cut(r['owner'], 14):14} {cut(', '.join(r['nodes']), 18):18} {flags:7} "
              f"{r['state_source']}: {r['reason']}")
    s = snap["summary"]
    print(" ".join(f"{k}={v}" for k, v in s["by_state"].items()) + f"  stuck={s['stuck']} detached={s['detached']} unseen={s['unseen']}")
    return 0


def _session_id(ref: str) -> str:
    """A session id, or the name of a session (names are unique enough to be an ssh host)."""
    sessions = session.list_sessions()
    if any(x["id"] == ref for x in sessions):
        return ref
    named = [x["id"] for x in sessions if x.get("name") and x["name"] == ref]
    if len(named) == 1:
        return named[0]
    raise ConfigError(f"unknown session {ref!r}" if not named else f"{ref!r} names more than one session; use the id")


def cmd_peek(a, cfg) -> int:
    """The last lines of a session's terminal without attaching (docs/fleet/FLEET_SRS.md INT-2); redacted, no escape sequences."""
    from . import peek
    sid = _session_id(a.session)
    text = peek.peek(sid, a.lines, user=session.current_user(), cfg=cfg)
    if a.json:
        print(json.dumps({"id": sid, "lines": a.lines, "text": text}, indent=2))
    else:
        print(text)
    return 0


def cmd_replay(a, cfg) -> int:
    """What a session did, from its audit chain (OBS-1): events by kind, denied egress marked DENIED, the chain verdict. `--json` is what
    GET /api/fleet/sessions/<id>/replay returns (paged: --offset, --limit up to 500)."""
    from . import replay
    sid = _session_id(a.session)
    v = replay.view(sid, session.current_user(), cfg, a.offset, a.limit, a.kind)
    if a.json:
        print(json.dumps(v, indent=2))
        return 0
    t = lambda x: re.sub(r"[\x00-\x1f\x7f]", "?", str(x))   # noqa: E731 - text from the audit file never reaches the terminal as control codes
    c = v["chain"]
    print("chain: " + ("no events" if c["empty"] else f"verified ({v['total']} events)") if c["ok"] else f"chain: BROKEN at event #{c['first_bad']} ({t(c['reason'])})")
    for e in v["events"]:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])) if e["ts"] else "-"
        print(f"{e['i']:>6}  {when}  {e['lane']:<8} {'DENIED ' if e['denied'] else ''}{t(e['kind'])}  {t(e['actor'])}  {t(e['detail'])[:200]}")
    if v["has_more"]:
        print(f"... {v['matched'] - v['offset'] - v['count']} more; use --offset {v['next_offset']}")
    if v["denied"]:
        print(f"{v['denied']} denied egress event(s)")
    return 0


def cmd_send(a, cfg) -> int:
    """Type text into a session's terminal and press Enter (INT-3); audited with the acting user."""
    from . import peek
    sid = _session_id(a.session)
    peek.send(sid, " ".join(a.text), session.current_user(), cfg)
    print(f"sent to {sid}")
    return 0


def cmd_changes(a, cfg) -> int:
    """The files a session changed per repository, its collisions with other live sessions and its gate state (CHG-1, 2, 3); `--json` is
    what GET /api/fleet/sessions/<id>/changes returns."""
    from . import changes
    sid = _session_id(a.session)
    v = changes.view(sid, session.current_user(), cfg)
    if a.json:
        print(json.dumps(v, indent=2))
        return 0
    t = lambda x: re.sub(r"[\x00-\x1f\x7f]", "?", str(x))   # noqa: E731 - text from the agent never reaches the terminal as control codes
    if not v["available"]:
        print(t(v["reason"]) or "changes are not available for this session")
        return 0
    for r in v["repos"]:
        if not r["files"] and not r["error"]:
            continue
        print(f"{t(r['path'])}" + (f"  ({t(r['origin'])})" if r["origin"] else ""))
        for f in r["files"]:
            cnt = "binary" if f["binary"] else "untracked" if f["status"] == "?" else f"+{f['added']} -{f['removed']}"
            print(f"  {cnt:>14}  {t(f['path'])}" + (f"  (renamed from {t(f['old'])})" if f["old"] else ""))
        if r["error"]:
            print(f"  error: {t(r['error'])}")
    tot = v["totals"]
    print(f"{tot['files']} file(s) changed, +{tot['added']} -{tot['removed']}" + ("  PAUSED" if v["paused"] else ""))
    for c in v["collisions"]:
        print(f"COLLISION: {t(c['file'])} is also changed by {t(c['label'])}")
    g = v["gate"]
    if g["defined"]:
        print("gate: " + "  ".join(f"{k}={g['results'][k]['status']}" for k in ("tests", "lint", "types")))
    return 0


def cmd_gate(a, cfg) -> int:
    """Run the template's gate (tests, lint, types) inside the session's container (CHG-3). Exit 0 when every defined command passed."""
    from . import changes
    sid = _session_id(a.session)
    out = changes.gate_run(cfg, sid, session.current_user())
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        for k in ("tests", "lint", "types"):
            r = out["results"][k]
            print(f"{k:6} {r['status']}" + (f"  (exit {r['exit']}, {r['seconds']} s)" if r.get("exit") is not None else ""))
            if r.get("tail") and r["status"] != "pass":
                print("\n".join("    " + x for x in re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "?", r["tail"]).splitlines()[-15:]))
    return 0 if all(out["results"][k]["status"] in ("pass", "not run") for k in out["results"]) else 1


def cmd_inbox(a, cfg) -> int:
    """Everything waiting for you, oldest first (docs/fleet/FLEET_SRS.md INB-1); `--json` is what GET /api/fleet/inbox returns."""
    from . import inbox
    snap = inbox.snapshot(cfg)
    if a.json:
        print(json.dumps(snap, indent=2))
        return 0
    clean = lambda t: re.sub(r"[\x00-\x1f\x7f]", " ", str(t))   # noqa: E731 - text from sessions never reaches the terminal as control codes
    cut = lambda t, n: t if len(t) <= n else t[:n - 1] + "…"   # noqa: E731
    for i in snap["items"]:
        what = clean(i["tool"] or i["text"])
        print(f"{cut(clean(i['id']), 34):34} {i['kind']:9} {i['risk'] or '-':9} {cut(clean(i['owner']), 14):14} {int(i['age']):>6}s  {cut(what, 40)}")
    print(f"{snap['count']} waiting" + ("  (decide with: airlock approvals approve|reject SESSION/ID, or the Inbox page)" if snap["count"] else ""))
    return 0


def cmd_access(a, cfg) -> int:
    """Network access requests of sandbox sessions (docs/fleet/FLEET_SRS.md NET-9): list, grant, deny, add. The acting user is the
    controller's own user; the same checks and audit as the inbox (the `net` action: owner or operator)."""
    from . import netaccess
    me = session.current_user()
    args = list(a.args)
    clean = lambda t: re.sub(r"[\x00-\x1f\x7f]", " ", str(t))   # noqa: E731 - text from agents never reaches the terminal as control codes
    sid = _session_id(a.session) if a.session else None
    if a.action == "list":
        if args:
            raise ConfigError("usage: airlock access list [--session S] [--json]")
        rows = netaccess.snapshot(cfg, me, sid)
        if a.json:
            print(json.dumps({"requests": rows, "count": len(rows)}, indent=2))
            return 0
        for r in rows:
            exp = "until stop" if r["state"] == "granted" and not r["expires_at"] else (
                time.strftime("until %H:%M:%S", time.localtime(r["expires_at"])) if r["state"] == "granted" else "")
            print(f"{r['session']:10} {r['id']} {r['state']:8} {r['host']}:{r['port']:<5} {exp:16} {clean(r['reason'])[:60]}")
        print(f"{len(rows)} request(s)")
        return 0
    if a.action in ("grant", "deny"):
        if len(args) != 1:
            raise ConfigError(f"usage: airlock access {a.action} REQUEST [--ttl SECONDS]   (REQUEST is the id or SESSION/ID from `airlock access list`)")
        s_id, req = netaccess.find(cfg, me, args[0])
        out = netaccess.decide(cfg, s_id, req["id"], "approved" if a.action == "grant" else "rejected", me, ttl=a.ttl if a.action == "grant" else None)
        out["session"] = s_id
    elif a.action == "add":
        if len(args) != 2:
            raise ConfigError("usage: airlock access add SESSION host:port [--ttl SECONDS]   (0 = until the session stops)")
        out = netaccess.add(cfg, _session_id(args[0]), args[1], me, ttl=a.ttl)
        out["session"] = _session_id(args[0])
    else:
        raise ConfigError("usage: airlock access list|grant|deny|add")
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"session {out['session']}: {out['state']} {out['host']}:{out['port']} (request {out['id']})")
    return 0


def cmd_test(a, cfg) -> int:
    """Policy self-checks: forbidden calls through the gateway code must fail and never reach a connector."""
    from . import envs
    from .selftest import run_selftest
    targets = [envs.environment(cfg, a.env)] if a.env else envs.environments(cfg)
    bad = 0
    for e in targets:
        fails = run_selftest(e, cfg)
        print(f"{e.name}: {'ok, forbidden calls refused' if not fails else str(len(fails)) + ' FAILURES'}")
        for f in fails:
            print("  " + f)
        bad += len(fails)
    return 1 if bad else 0


def cmd_ui(a, cfg) -> int:
    import uvicorn

    from .config import check_claude_token, claude_oauth_token, claude_token_status
    from .ui import make_app
    state = claude_token_status()[0]
    if state in ("env", "file") and check_claude_token(claude_oauth_token() or "") == "invalid":
        print("The saved Claude token was rejected (revoked or expired), so agent sessions would start unauthorized.")
        if state == "env":
            print("It comes from the CLAUDE_CODE_OAUTH_TOKEN variable: unset or replace it, then restart.")
        elif sys.stdin.isatty():
            prompt_claude_token()
    elif state == "none" and not (Path.home() / ".claude" / ".credentials.json").exists() and sys.stdin.isatty():
        print("Claude is not signed in: no saved token and no login on this machine, so agent sessions would start unauthorized.")
        prompt_claude_token()
    app = make_app(a.config)
    import threading

    def ttl_loop():           # LIF-4: the idle TTL needs someone to look; once a minute while the UI runs
        while True:
            time.sleep(60)
            try:
                session.sweep_idle(load_config(a.config))
            except Exception:  # noqa: BLE001 - never let the sweeper die; the next round tries again
                pass
    threading.Thread(target=ttl_loop, daemon=True, name="idle-ttl").start()
    print(f"\nOpen the UI with this link (it carries a token that is new on every start; do not share it):\n"
          f"  http://127.0.0.1:{a.port}/?token={app.state.ui_token}\n")
    uvicorn.run(app, host="127.0.0.1", port=a.port, log_level="info")
    return 0


def cmd_export(a, cfg) -> int:
    print(export_config(cfg), end="")
    return 0


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="airlock")
    p.add_argument("--config", help="config file (default $AIRLOCK_CONFIG or ~/.airlock/airlock.yaml)")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("config")
    c.add_argument("action", choices=["validate", "export"])
    n = sub.add_parser("nodes")
    n.add_argument("action", choices=["status", "list", "health", "add", "remove", "set-mode", "tag", "import-aws"], nargs="?", default="status",
                   help="status (the default): load, memory, disk, EC2 state and slots of every node")
    n.add_argument("--json", action="store_true", help="status: the same JSON as GET /api/fleet/nodes")
    n.add_argument("args", nargs="*")
    n.add_argument("--label", action="append", default=[], help="tag: add a label")
    n.add_argument("--unlabel", action="append", default=[], help="tag: remove a label")
    n.add_argument("--aws-user", metavar="NAME", help="import-aws: user to match (default $USER_NAME)")
    n.add_argument("--region", action="append", default=[], help="import-aws: AWS region (repeatable)")
    n.add_argument("--profile", help="import-aws: AWS profile")
    n.add_argument("--running-only", action="store_true", help="import-aws: skip stopped instances")
    n.add_argument("--yes", action="store_true", help="import-aws: write the nodes (default is a dry run)")
    n.add_argument("--port", type=int, default=22)
    n.add_argument("--user", default="")
    n.add_argument("--exec-mode", default="ssh", choices=["direct", "ssh", "ssh_sudo"])
    r = sub.add_parser("run", help="run a command on a node with its execution mode")
    r.add_argument("node")
    r.add_argument("command", nargs="+")
    s = sub.add_parser("session")
    s.add_argument("action", choices=["start", "stop", "list", "attach", "rm", "prune", "name", "kube-refresh"])
    s.add_argument("id", nargs="?")
    s.add_argument("--nodes")
    s.add_argument("--force", action="store_true", help="rm: discard a stuck session without removing its key and sudo rule from the node")
    s.add_argument("--env", help="start a Gateway (Mode 2) session on this environment")
    s.add_argument("--count", type=int, default=1, help="with --env: number of agent sessions (each has its own gateway and audit trail)")
    s.add_argument("--no-model-login", action="store_true", help="do not copy Claude subscription credentials")
    s.add_argument("--mirrors", action="store_true", help="allow pypi/npm egress")
    s.add_argument("command", nargs="*")
    o = sub.add_parser("ops", help="named operations on nodes")
    o.add_argument("action", choices=["list", "run"])
    o.add_argument("name", nargs="?")
    o.add_argument("--nodes")
    o.add_argument("--param", action="append", default=[], metavar="K=V")
    o.add_argument("--yes", action="store_true", help="confirm a destructive operation")
    au = sub.add_parser("auth", help="sign the sandbox agent in automatically")
    au.add_argument("action", choices=["claude-token", "status"])
    sh = sub.add_parser("ssh", help="ssh into agent containers by session id or name")
    sh.add_argument("action", choices=["setup", "config"])
    sub.add_parser("sweep")
    im = sub.add_parser("image")
    im.add_argument("--gateway", action="store_true", help="build the Mode 2 images (gateway and agent without ssh/kubectl)")
    ev = sub.add_parser("envs", help="Mode 2 environments (kubectl contexts)")
    ev.add_argument("action", choices=["list", "add", "set-mode", "remove", "check"])
    ev.add_argument("args", nargs="*")
    ev.add_argument("--context", default="")
    ev.add_argument("--exec-mode", default="direct", choices=["direct", "ssh", "ssh_sudo"])
    ev.add_argument("--host", default="")
    ev.add_argument("--user", default="")
    ev.add_argument("--tool", action="append", default=[], metavar="NAME[:k=v,..]")
    ev.add_argument("--no-check", action="store_true")
    pt = sub.add_parser("patterns", help="query patterns (SQL, Elasticsearch, Redis)")
    pt.add_argument("action", choices=["list", "export", "import", "sync", "enable", "disable", "rm"])
    pt.add_argument("args", nargs="*")
    pr = sub.add_parser("proposals", help="access and queries proposed by agents, waiting for a human (SPEC 7.8)")
    pr.add_argument("action", choices=["list", "approve", "reject"])
    pr.add_argument("args", nargs="*")
    pr.add_argument("--note", help="reject: a note returned to the agent")
    sa = sub.add_parser("stats", help="usage of approved query patterns, from the audit")
    sa.add_argument("action", choices=["show", "rebuild"], nargs="?", default="show")
    ap = sub.add_parser("approvals", help="mutating calls waiting for a human")
    ap.add_argument("action", choices=["list", "approve", "reject", "session"])
    ap.add_argument("args", nargs="*")
    fl = sub.add_parser("fleet", help="every session with its state (blocked, working, done, idle, stopped) and why")
    fl.add_argument("--json", action="store_true", help="the same JSON as GET /api/fleet")
    ib = sub.add_parser("inbox", help="everything waiting for you: blocked calls, access requests, finished sessions")
    ib.add_argument("--json", action="store_true", help="the same JSON as GET /api/fleet/inbox")
    pk = sub.add_parser("peek", help="the last lines of a session's terminal, without attaching")
    pk.add_argument("session", help="session id or name")
    pk.add_argument("--lines", type=int, default=200, help="1 to 2000 (default 200)")
    pk.add_argument("--json", action="store_true")
    chg = sub.add_parser("changes", help="files a session changed (+/- lines), collisions with other sessions, gate state")
    chg.add_argument("session", help="session id or name")
    chg.add_argument("--json", action="store_true", help="the same JSON as GET /api/fleet/sessions/<id>/changes")
    rp = sub.add_parser("replay", help="what a session did: its audit events by kind, denied egress, the hash-chain verdict")
    rp.add_argument("session", help="session id or name")
    rp.add_argument("--kind", help="only this kind: tool, egress, approval, git, message, mcp, system (comma-separated for several)")
    rp.add_argument("--offset", type=int, default=0)
    rp.add_argument("--limit", type=int, default=200, help="1 to 500 (default 200)")
    rp.add_argument("--json", action="store_true", help="the same JSON as GET /api/fleet/sessions/<id>/replay")
    gt = sub.add_parser("gate", help="run the template's gate commands (tests, lint, types) inside the session's container")
    gt.add_argument("session", help="session id or name")
    gt.add_argument("--json", action="store_true")
    sp = sub.add_parser("spawn", help="start 1 to 8 sessions from a template of the config")
    sp.add_argument("--template", required=True)
    sp.add_argument("--node", required=True, help="a node (sandbox session) or an environment (PROD gateway session)")
    sp.add_argument("--count", type=int, default=1, help="1 to 8 (default 1)")
    sp.add_argument("--task", help="what the sessions are for (shown in the fleet list)")
    sp.add_argument("--group", help="a group name for the fleet list")
    sp.add_argument("--name", help="session name (ssh host); with --count above 1 a suffix -1, -2 ... is added")
    sp.add_argument("--json", action="store_true")
    kl = sub.add_parser("kill", help="kill switch: revoke the session's ssh key, close egress, stop it (audited)")
    kl.add_argument("session", help="session id or name")
    sd = sub.add_parser("send", help="type text into a session's terminal and press Enter (audited)")
    sd.add_argument("session", help="session id or name")
    sd.add_argument("text", nargs="+", help="the text (several words are joined with spaces)")
    mc = sub.add_parser("mcp", help="MCP servers of the registry: list, token set|remove, connect, disconnect")
    mc.add_argument("action", choices=["list", "token", "connect", "disconnect"])
    mc.add_argument("args", nargs="*")
    mc.add_argument("--env", help="token set: read the token from this environment variable (default: standard input)")
    mc.add_argument("--json", action="store_true")
    ac = sub.add_parser("access", help="network access requests of sandbox sessions: list, grant, deny, add (audited)")
    ac.add_argument("action", choices=["list", "grant", "deny", "add"])
    ac.add_argument("args", nargs="*", help="grant|deny: REQUEST (id or SESSION/ID); add: SESSION host:port")
    ac.add_argument("--session", help="list: only this session (id or name)")
    ac.add_argument("--ttl", type=int, help="grant|add: seconds the access lasts (default 3600; 0 = until the session stops)")
    ac.add_argument("--json", action="store_true")
    te = sub.add_parser("test", help="policy self-checks of the gateway")
    te.add_argument("--env")
    u = sub.add_parser("ui")
    u.add_argument("--port", type=int, default=8800)
    a = p.parse_args(argv)
    try:
        cfg = None if a.cmd == "ssh" else load_config(a.config)   # ssh setup needs no config file
        code = {"config": lambda: cmd_validate(a, cfg) if a.action == "validate" else cmd_export(a, cfg),
                "nodes": lambda: cmd_nodes(a, cfg), "run": lambda: cmd_run(a, cfg),
                "session": lambda: cmd_session(a, cfg), "auth": lambda: cmd_auth(a, cfg), "ops": lambda: cmd_ops(a, cfg), "sweep": lambda: cmd_sweep(a, cfg),
                "image": lambda: cmd_image(a, cfg), "envs": lambda: cmd_envs(a, cfg), "ssh": lambda: cmd_ssh(a, cfg), "patterns": lambda: cmd_patterns(a, cfg),
                "proposals": lambda: cmd_proposals(a, cfg), "stats": lambda: cmd_stats(a, cfg),
                "approvals": lambda: cmd_approvals(a, cfg), "fleet": lambda: cmd_fleet(a, cfg), "inbox": lambda: cmd_inbox(a, cfg), "peek": lambda: cmd_peek(a, cfg), "replay": lambda: cmd_replay(a, cfg), "changes": lambda: cmd_changes(a, cfg), "gate": lambda: cmd_gate(a, cfg), "send": lambda: cmd_send(a, cfg), "spawn": lambda: cmd_spawn(a, cfg),
                "kill": lambda: cmd_kill(a, cfg), "mcp": lambda: cmd_mcp(a, cfg), "access": lambda: cmd_access(a, cfg), "test": lambda: cmd_test(a, cfg), "ui": lambda: cmd_ui(a, cfg)}[a.cmd]()
    except (ConfigError, RuntimeError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
