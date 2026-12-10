"""Fleet F5: templates, spawn, idle TTL, kill switch, group, admin action (docs/fleet/FLEET_TESTPLAN.md T-F5-*)."""
import json
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from airlock import audit, cli, envs, fleet, gwsession, mcpreg, nodeaccess, patternstore, session, sources, spawn, ui, ui_prod
from airlock import config as C
from airlock.config import ConfigError
from fleet_helpers import FakeClock, FakeDocker, fake_approval, fake_session, write_hook_state

ROOT = Path(__file__).resolve().parent.parent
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
"""
TEMPLATES = """templates:
  dev:
    harness: claude
    image: agent:dev
    egress: model
    mounts: [code]
    budget_usd: 5
    idle_sleep_s: 600
    remove_after_s: 3600
    mcp: [docs]
    description: Small dev box
  wide:
    harness: claude
    image: agent:wide
    egress: mirrors
"""
MCPREG = """mcp_servers:
  docs: {url: "https://mcp.example.test/mcp", tools: {search: read}}
"""
ROLES = """fleet:
  user_header: X-Remote-User
  default_visibility: private
  users: {olga: operator, vera: viewer}
"""
HDR = "x-remote-user"
A, B, C3, D = "aaaaaa11", "bbbbbb22", "cccccc33", "dddddd44"


class P:
    stdout, stderr, returncode = "", "", 0


@pytest.fixture
def env(tmp_path, monkeypatch):
    for mod in (session, gwsession):
        monkeypatch.setattr(mod, "SESSIONS", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()
    monkeypatch.setattr(session, "HOME", tmp_path)
    monkeypatch.setattr(gwsession, "HOME", tmp_path)
    monkeypatch.setattr(patternstore, "DB", tmp_path / "db.sqlite")
    monkeypatch.setattr(patternstore, "SNAPSHOT", tmp_path / "patterns" / "snapshot.json")
    monkeypatch.setattr(ui_prod, "HOME", tmp_path)
    monkeypatch.setattr(envs, "HOME", tmp_path)
    monkeypatch.setattr(envs, "kubectl_contexts", lambda timeout=10: ["uat-ctx"])
    monkeypatch.setattr(C, "EXTRA_SECRETS", set())
    monkeypatch.setattr(mcpreg, "HOME", tmp_path)
    for u in ("alice", "bob", "olga", "vera", "carol"):             # the owner's own token for the registry server of TEMPLATES
        mcpreg.set_token(u, "docs", f"tok-{u}-0123456789")
    monkeypatch.setattr(session.Path, "home", classmethod(lambda cls: tmp_path))
    monkeypatch.setattr(session, "claude_oauth_token", lambda: None)
    monkeypatch.setenv("AIRLOCK_USER", "alice")
    monkeypatch.setenv("USER_NAME", "alice")
    monkeypatch.setenv("USER_PASSWORD", "pw")
    # the parts of a start that need the network, ssh or a real docker
    monkeypatch.setattr(nodeaccess, "require_login", lambda: None)
    monkeypatch.setattr(nodeaccess, "revoke_access", lambda node, sid, audit=None: (True, ""))
    monkeypatch.setattr(nodeaccess, "enable_access", lambda *a, **k: type("A", (), {"ready": True, "detail": "", "expires": 1})())
    monkeypatch.setattr(session, "resolve_ip", lambda h: "10.0.0.1")
    monkeypatch.setattr(session.sshaccess, "provision", lambda sid: False)

    def fake_run(cmd, **kw):
        if cmd[0] == "ssh-keygen" and "-t" in cmd:
            key = cmd[cmd.index("-f") + 1]
            open(key, "w").write("private")
            open(key + ".pub", "w").write("ssh-ed25519 AAAA")
        return P()
    monkeypatch.setattr(session.subprocess, "run", fake_run)
    cfgfile = tmp_path / "airlock.yaml"
    cfgfile.write_text(BASE)
    e = type("Env", (), {})()
    e.tmp, e.cfgfile, e.mp = tmp_path, cfgfile, monkeypatch
    def new_docker(script=None):
        e.fd = FakeDocker(script or {})
        monkeypatch.setattr(session, "docker", e.fd)
        return e.fd
    e.docker = new_docker
    e.docker({("inspect",): "", ("stats",): ""})

    def conf(block=TEMPLATES):
        cfgfile.write_text(BASE + block + MCPREG)
        e.cfg = C.load_config(str(cfgfile))
        return e.cfg
    e.conf = conf
    e.cfg = conf()
    e.client = lambda: TestClient(ui.make_app(str(cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=False)
    e.sess = lambda sid, owner="alice", mode="sandbox", **kw: fake_session(
        tmp_path, sid, mode, owner=owner, **({"environment": "uat"} if mode == "gateway" else {}), **kw)
    e.audit = lambda sid: [json.loads(x) for x in (audit.HOME / "audit" / f"{sid}.jsonl").read_text().splitlines()] \
        if (audit.HOME / "audit" / f"{sid}.jsonl").exists() else []
    code = tmp_path / "code"
    code.mkdir()
    sources.save([sources.Source(str(code))])
    e.code = code
    return e


def runs(env, kind="run"):
    return [c for c in env.fd.calls if c[0] == kind]


def agent_run(env, sid):
    return next(c for c in env.fd.calls if c[0] == "run" and f"air-agent-{sid}" in c)


# ---------------------------------------------------------------------------------------------------- T-F5-1

@pytest.mark.req("LIF-1")
@pytest.mark.parametrize("bad,needle", [
    ("    bogus: 1\n", "bogus"),
    ("    budget_usd: -3\n", "budget_usd"),
    ("    budget_usd: 0\n", "budget_usd"),
    ("    idle_sleep_s: 0\n", "idle_sleep_s"),
    ("    remove_after_s: 1.5\n", "remove_after_s"),
    ("    mounts: code\n", "mounts"),
    ("    mcp: ['bad name']\n", "mcp"),
    ("    description: 5\n", "description"),
])
def test_template_with_a_bad_key_or_value_fails_validation_naming_it(env, bad, needle):
    block = "templates:\n  t1:\n    harness: claude\n    image: a:b\n    egress: model\n" + bad
    env.cfgfile.write_text(BASE + block)
    with pytest.raises(ConfigError) as ex:
        C.load_config(str(env.cfgfile))
    assert "t1" in str(ex.value) and needle in str(ex.value)


@pytest.mark.req("LIF-1")
@pytest.mark.parametrize("missing", ["harness", "image", "egress"])
def test_template_missing_a_required_field_fails_naming_it(env, missing):
    keep = {"harness": "claude", "image": "a:b", "egress": "model"}
    body = "".join(f"    {k}: {v}\n" for k, v in keep.items() if k != missing)
    env.cfgfile.write_text(BASE + "templates:\n  t1:\n" + body)
    with pytest.raises(ConfigError, match=f"t1.*missing required key.*{missing}"):
        C.load_config(str(env.cfgfile))


@pytest.mark.req("LIF-1")
def test_egress_must_be_a_known_profile_and_setup_is_validated_but_ignored(env):
    env.cfgfile.write_text(BASE + "templates:\n  t1:\n    harness: claude\n    image: a:b\n    egress: open\n")
    with pytest.raises(ConfigError, match="egress"):
        C.load_config(str(env.cfgfile))
    env.cfgfile.write_text(BASE + "templates:\n  t1:\n    harness: claude\n    image: a:b\n    egress: model\n    setup: 5\n")
    with pytest.raises(ConfigError, match="setup"):
        C.load_config(str(env.cfgfile))
    env.cfgfile.write_text(BASE + "templates:\n  t1:\n    harness: claude\n    image: a:b\n    egress: model\n    setup: pip install -e .\n    secrets: [npm_token]\n")
    cfg = C.load_config(str(env.cfgfile))
    assert cfg.templates["t1"]["setup"] == "pip install -e ."
    plan = spawn.plan(cfg, {"template": "t1", "node": "JohnTestApi"})
    assert "setup" not in plan and plan["egress"] == "model"          # accepted, not acted on in phase 1


@pytest.mark.req("LIF-1")
def test_config_validate_covers_templates_and_old_configs_load_unchanged(env, capsys):
    cfg = env.conf()
    assert set(cfg.templates) == {"dev", "wide"}
    assert cli.cmd_validate(type("A", (), {})(), cfg) == 0
    assert "2 templates" in capsys.readouterr().out
    env.cfgfile.write_text(BASE + "templates:\n  t1:\n    harness: claude\n    image: a:b\n    egress: model\n    nope: 1\n")
    with pytest.raises(SystemExit) as ex:
        cli.main(["--config", str(env.cfgfile), "config", "validate"])
    assert ex.value.code == 2
    ex_lines = (ROOT / "airlock.example.yaml").read_text().splitlines()               # the commented example is real YAML once enabled
    start = next(i for i, ln in enumerate(ex_lines) if ln.startswith("# templates:"))
    block = "\n".join(ln[2:] for ln in ex_lines[start:start + 18] if ln.startswith("#  ") or ln.startswith("# templates:"))
    env.cfgfile.write_text(BASE + block + "\n")
    assert list(C.load_config(str(env.cfgfile)).templates) == ["dev"]
    assert set(C.load_config(str(env.cfgfile)).templates["dev"]["gate"]) == {"tests", "lint", "types", "timeout_s"}      # the F8 example is real too
    env.conf("")                                                                        # NFR-8: no templates block at all
    assert C.load_config(str(env.cfgfile)).templates == {}


# ---------------------------------------------------------------------------------------------------- T-F5-2

@pytest.mark.req("LIF-2")
def test_spawn_starts_through_start_session_with_the_templates_image_egress_mounts(env):
    cfg = env.conf()
    out = spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "JohnTestApi", "group": "batch1", "task": "fix the bug", "name": "w"}, "alice")
    assert out["error"] == "" and len(out["ids"]) == 1 and out["requested"] == 1
    sid = out["ids"][0]
    run = agent_run(env, sid)
    assert "agent:dev" in run and f"{env.code.resolve()}:/src/code:ro" in " ".join(run)
    egress = next(c for c in env.fd.calls if c[0] == "run" and f"air-egress-{sid}" in c)
    allow = next(x for x in egress if x.startswith("ALLOW="))
    assert "pypi.org" not in allow                                         # egress: model, no package mirrors
    st = session.load_state(sid)
    assert (st["template"], st["group"], st["task"], st["name"], st["budget_usd"], st["owner"], st["harness"]) == \
        ("dev", "batch1", "fix the bug", "w", 5.0, "alice", "claude")
    assert st["ttl"] == {"idle_sleep_s": 600, "remove_s": 3600} and st["mcp"] == ["docs"]
    rows = {r["id"]: r for r in fleet.snapshot(cfg)["rows"]}
    assert rows[sid]["template"] == "dev" and rows[sid]["group"] == "batch1" and rows[sid]["task"] == "fix the bug"
    kinds = [x["kind"] for x in env.audit(sid)]
    assert "session.start" in kinds and "session.spawn" in kinds
    sp = next(x for x in env.audit(sid) if x["kind"] == "session.spawn")["payload"]
    assert sp["user"] == "alice" and sp["template"] == "dev"
    # the wider profile mounts nothing (the template lists no mounts) and allows the mirrors
    out = spawn.spawn(cfg, env.cfgfile, {"template": "wide", "node": "JaneTestApi"}, "alice")
    sid2 = out["ids"][0]
    assert "agent:wide" in agent_run(env, sid2) and "/src/" not in " ".join(agent_run(env, sid2))
    egress2 = next(c for c in env.fd.calls if c[0] == "run" and f"air-egress-{sid2}" in c)
    assert "pypi.org" in next(x for x in egress2 if x.startswith("ALLOW="))


@pytest.mark.req("LIF-2")
def test_spawn_on_an_environment_starts_a_gateway_session(env, monkeypatch):
    cfg = env.conf()
    seen = {}

    def fake_gw(cfg, path, env_name, **kw):
        seen.update(env=env_name, **kw)
        return {"id": "gw000001"}
    monkeypatch.setattr(gwsession, "start_gateway_session", fake_gw)
    out = spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "uat", "task": "look"}, "alice")
    assert out["ids"] == ["gw000001"] and seen["env"] == "uat" and seen["image"] == "agent:dev"
    assert seen["fleet"]["template"] == "dev" and seen["mount_names"] == ["code"] and seen["fleet"]["owner"] == "alice"
    with pytest.raises(spawn.SpawnError, match="model API only"):                       # a PROD session cannot take the mirrors
        spawn.plan(cfg, {"template": "wide", "node": "uat"})
    with pytest.raises(spawn.SpawnError, match="unknown node"):
        spawn.plan(cfg, {"template": "dev", "node": "nope"})
    with pytest.raises(spawn.SpawnError, match="unknown template"):
        spawn.plan(cfg, {"template": "nope", "node": "JohnTestApi"})


@pytest.mark.req("LIF-2")
def test_a_template_mount_that_is_not_an_enabled_source_folder_is_refused_before_any_start(env):
    cfg = env.conf(TEMPLATES.replace("mounts: [code]", "mounts: [missing]"))
    with pytest.raises(spawn.SpawnError, match="missing.*not an enabled source folder"):
        spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "JohnTestApi"}, "alice")
    assert not list((env.tmp / "sessions").glob("*")) and not runs(env)


# ---------------------------------------------------------------------------------------------------- T-F5-3

@pytest.mark.req("LIF-2")
@pytest.mark.req("NFR-2")
@pytest.mark.parametrize("ask,needle", [
    ({"template": "dev", "egress": "mirrors"}, "wider"),
    ({"template": "dev", "budget_usd": 6}, "more than template dev allows"),
    ({"template": "dev", "budget_usd": "50"}, "more than template dev allows"),
    ({"template": "dev", "mounts": ["code", "ssh"]}, "mounts ssh not allowed"),
    ({"template": "dev", "mcp": ["docs", "prod-db"]}, "mcp prod-db not allowed"),
    ({"template": "dev", "image": "agent:other"}, "cannot change the image"),
    ({"template": "dev", "ttl": 99999}, "unknown field"),
    ({"template": "dev", "egress_hosts": ["x.example"]}, "unknown field"),
    ({"template": "dev", "secrets": ["a"]}, "unknown field"),
    ({"template": "dev", "budget_usd": -1}, "positive"),
])
def test_a_request_cannot_loosen_the_template(env, ask, needle):
    cfg = env.conf()
    with pytest.raises(spawn.SpawnError, match=needle):
        spawn.spawn(cfg, env.cfgfile, {"node": "JohnTestApi", **ask}, "alice")
    assert not list((env.tmp / "sessions").glob("*")) and not runs(env)             # nothing started
    assert env.audit("fleet")[-1]["kind"] == "fleet.spawn_refused" and env.audit("fleet")[-1]["payload"]["user"] == "alice"


@pytest.mark.req("LIF-2")
def test_a_request_may_narrow_the_template(env):
    cfg = env.conf()
    p = spawn.plan(cfg, {"template": "wide", "node": "JohnTestApi", "egress": "model"})
    assert p["egress"] == "model"
    p = spawn.plan(cfg, {"template": "dev", "node": "JohnTestApi", "budget_usd": 2, "mounts": [], "mcp": []})
    assert p["budget_usd"] == 2.0 and p["mounts"] == [] and p["mcp"] == []
    assert spawn.plan(cfg, {"template": "dev", "node": "JohnTestApi", "mounts": ["code"], "mcp": "docs"})["mcp"] == ["docs"]


@pytest.mark.req("LIF-2")
def test_the_api_refuses_a_loosening_request_with_the_reason(env):
    env.conf()
    c = env.client()
    r = c.post("/api/fleet/spawn", json={"template": "dev", "node": "JohnTestApi", "egress": "mirrors"})
    assert r.status_code == 400 and "wider than template dev allows" in r.json()["error"]
    r = c.post("/api/fleet/spawn", data={"template": "dev", "node": "JohnTestApi", "budget_usd": "99"})
    assert r.status_code == 400 and "$99 is more than template dev allows ($5)" in r.json()["error"]
    r = c.post("/api/fleet/spawn", content="[1]", headers={"content-type": "application/json"})
    assert r.status_code == 400
    r = c.post("/api/fleet/spawn", data={"template": "dev", "node": "JohnTestApi", "egress": "mirrors"}, headers={"accept": "text/html"})
    assert r.status_code == 303 and r.headers["location"].startswith("/spawn?error=") and "wider" in r.headers["location"]


# ---------------------------------------------------------------------------------------------------- T-F5-4

@pytest.mark.req("LIF-2")
@pytest.mark.parametrize("count", [0, 9, -1, "x", True, 100, "1.5"])
def test_count_outside_one_to_eight_is_refused(env, count):
    cfg = env.conf()
    with pytest.raises(spawn.SpawnError, match="count"):
        spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "JohnTestApi", "count": count}, "alice")
    assert not list((env.tmp / "sessions").glob("*"))


@pytest.mark.req("LIF-2")
@pytest.mark.req("FLT-11")
def test_three_starts_three_sessions_with_suffixed_names_in_one_group(env):
    cfg = env.conf()
    out = spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "JohnTestApi", "count": 3, "name": "fix", "group": "bugs", "task": "t"}, "alice")
    assert out["error"] == "" and len(out["ids"]) == 3 and len(set(out["ids"])) == 3
    sts = [session.load_state(i) for i in out["ids"]]
    assert [s["name"] for s in sts] == ["fix-1", "fix-2", "fix-3"] and {s["group"] for s in sts} == {"bugs"}
    assert len(runs(env)) == 6                                                          # an agent and an egress container each
    # the names are taken now: the same spawn again is refused before anything starts
    with pytest.raises(ConfigError, match="already used"):
        spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "JohnTestApi", "count": 2, "name": "fix"}, "alice")
    assert len(session.list_sessions()) == 3
    assert env.audit("fleet")[-2]["payload"]["requested"] == 3


@pytest.mark.req("LIF-2")
def test_name_group_and_task_are_checked_and_cleaned(env):
    cfg = env.conf()
    for bad, needle in (({"name": "1abc"}, "session name"), ({"name": "x" * 70}, "session name"), ({"group": "a;b"}, "group"),
                        ({"task": "x" * 2001}, "too long")):
        with pytest.raises(ConfigError, match=needle):
            spawn.plan(cfg, {"template": "dev", "node": "JohnTestApi", **bad})
    p = spawn.plan(cfg, {"template": "dev", "node": "JohnTestApi", "task": "a\x00b\nc\x07"})
    assert p["task"] == "a b\nc"                                                   # control characters go, a line break stays


# ---------------------------------------------------------------------------------------------------- T-F5-5

@pytest.mark.req("LIF-7")
def test_f4_limits_apply_to_spawn_and_a_refusal_midway_stops_the_rest(env):
    cfg = env.conf("fleet:\n  max_sessions_per_user: 2\n" + TEMPLATES)
    env.sess(A, status="running")                                        # one slot is already used
    out = spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "JohnTestApi", "count": 3}, "alice")
    assert len(out["ids"]) == 1 and out["requested"] == 3
    assert "limit reached" in out["error"] and "max_sessions_per_user" in out["error"] and A in out["error"]
    assert len(session.list_sessions()) == 2                             # the third was never created
    assert env.audit("fleet")[-1]["payload"]["started"] == out["ids"] and "limit reached" in env.audit("fleet")[-1]["payload"]["error"]
    # the acting user is the owner of what started: a spawn by bob is bob's
    out = spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "JaneTestApi"}, "bob")
    assert session.load_state(out["ids"][0])["owner"] == "bob"
    assert [x for x in env.audit(out["ids"][0]) if x["kind"] == "session.start"][0]["payload"]["user"] == "bob"


@pytest.mark.req("LIF-7")
def test_node_slots_apply_to_spawn_and_the_api_reports_how_far_it_got(env):
    env.conf("fleet:\n  node_slots: {JohnTestApi: 2}\n" + TEMPLATES)
    c = env.client()
    r = c.post("/api/fleet/spawn", json={"template": "dev", "node": "JohnTestApi", "count": 4})
    out = r.json()
    assert r.status_code == 409 and len(out["ids"]) == 2 and out["requested"] == 4 and "node_slots.JohnTestApi" in out["error"]


@pytest.mark.req("GOV-1")
def test_a_viewer_cannot_spawn(env):
    env.conf(ROLES + TEMPLATES)
    c = env.client()
    r = c.post("/api/fleet/spawn", json={"template": "dev", "node": "JohnTestApi"}, headers={HDR: "vera"})
    assert r.status_code == 403 and not session.list_sessions()
    page = c.get("/spawn", headers={HDR: "vera"}).text
    assert "<form" not in page.split("<main")[1].split("</main>")[0].replace('<form id=act method=post hidden></form>', "") and "may not start" in page
    assert 'href="/spawn"' not in page                                  # no Spawn tab for a viewer
    assert 'href="/spawn"' in c.get("/", headers={HDR: "olga"}).text


@pytest.mark.req("LIF-2")
@pytest.mark.req("NFR-5")
def test_spawn_page_lists_template_cards_escaped_and_html_post_starts_in_the_background(env, monkeypatch):
    evil = '<img src=x onerror=1>'
    env.conf(TEMPLATES.replace("Small dev box", evil))
    c = env.client()
    page = c.get("/spawn").text
    assert page.count("<label class=card") == 2 and "&lt;img src=x onerror=1&gt;" in page and "<img src=x" not in page
    assert 'name=count type=number min=1 max=8' in page and 'name=task' in page and 'name=group' in page and 'name=name' in page
    assert '<optgroup label="Nodes (sandbox)">' in page and '<option value="uat">' in page and "confirm(" not in page
    started = []
    monkeypatch.setattr(session, "start_session", lambda cfg, names, **kw: started.append((names, kw)) or {"id": "sb000001"})
    r = c.post("/api/fleet/spawn", data={"template": "dev", "node": "JohnTestApi", "count": "2", "group": "g"}, headers={"accept": "text/html"})
    assert r.status_code == 303 and r.headers["location"] == "/?tab=ec2"
    assert len(started) == 2 and started[0][1]["fleet"]["group"] == "g" and started[0][1]["image"] == "agent:dev"


# ---------------------------------------------------------------------------------------------------- T-F5-6

def ttl_session(env, sid, *, hook, ttl=None, **kw):
    st = env.sess(sid, status="running", started_at=time.time(), ttl=ttl or {"idle_sleep_s": 600, "remove_s": 3600},
                  containers=[f"air-egress-{sid}", f"air-agent-{sid}"],
                  workspace=str(env.tmp / "ws" / sid), nodes=["JohnTestApi"], **kw)
    (env.tmp / "ws" / sid).mkdir(parents=True)
    (env.tmp / "ws" / sid / "work.txt").write_text("keep me")
    d = env.tmp / "sessions" / sid
    (d / "id_ed25519").write_text("k")
    write_hook_state(d, hook, ts=time.time())
    return st


@pytest.mark.req("LIF-4")
def test_idle_ttl_sleeps_then_removes_busy_and_blocked_are_untouched(env):
    cfg = env.conf()
    fd = env.docker({("inspect",): f"/air-agent-{A} true\n/air-agent-{B} true\n/air-agent-{C3} true\n/air-agent-{D} true\n",
                ("stats",): f"air-agent-{A}|0.0%|1MiB / 1GiB\nair-agent-{B}|0.0%|1MiB / 1GiB\nair-agent-{C3}|0.0%|1MiB / 1GiB\nair-agent-{D}|0.0%|1MiB / 1GiB\n"})
    with FakeClock() as clk:
        ttl_session(env, A, hook="idle")                                    # idle: will sleep
        ttl_session(env, B, hook="working")                                 # busy: never
        ttl_session(env, C3, hook="blocked")                                # waiting for a human: never
        ttl_session(env, D, hook="idle", ttl=None)
        st = session.load_state(D)
        st.pop("ttl")
        session.save_state(st)                                              # no ttl: an ordinary session is never swept
        assert session.sweep_idle(cfg) == {"slept": [], "removed": []}      # first look: the idle clock starts now
        for sid in (A, B, C3, D):
            write_hook_state(env.tmp / "sessions" / sid, {A: "idle", B: "working", C3: "blocked", D: "idle"}[sid], ts=clk.now)
        clk.advance(599)
        for sid in (A, B, C3, D):
            write_hook_state(env.tmp / "sessions" / sid, {A: "idle", B: "working", C3: "blocked", D: "idle"}[sid], ts=clk.now)
        assert session.sweep_idle(cfg)["slept"] == []                       # 599 s: not yet
        clk.advance(2)
        for sid in (A, B, C3, D):
            write_hook_state(env.tmp / "sessions" / sid, {A: "idle", B: "working", C3: "blocked", D: "idle"}[sid], ts=clk.now)
        assert session.sweep_idle(cfg) == {"slept": [A], "removed": []}
        a = session.load_state(A)
        assert a["status"] == "stopped" and a["slept_at"] == clk.now
        assert (env.tmp / "ws" / A / "work.txt").read_text() == "keep me"                 # the workspace is kept
        assert not list((env.tmp / "sessions" / A).glob("id_ed25519*"))                    # the key is gone
        assert ("rm", "-f", f"air-agent-{A}") in fd.calls
        assert all(session.load_state(s)["status"] == "running" for s in (B, C3, D))
        assert fleet.collect_one(a).reason.startswith("asleep")
        # asleep: removed remove_s later, not before
        clk.advance(3599)
        assert session.sweep_idle(cfg)["removed"] == []
        clk.advance(2)
        assert session.sweep_idle(cfg) == {"slept": [], "removed": [A]}
        assert not (env.tmp / "sessions" / A).exists() and not (env.tmp / "ws" / A).exists()
    kinds = [x["kind"] for x in env.audit(A)]
    assert "session.idle_sleep" in kinds and "session.idle_remove" in kinds
    sl = next(x for x in env.audit(A) if x["kind"] == "session.idle_sleep")["payload"]
    assert sl["user"] == "ttl" and sl["workspace_kept"] is True and sl["idle_s"] >= 600
    assert audit.Audit(A).verify()


@pytest.mark.req("LIF-4")
def test_idle_ttl_does_nothing_when_docker_cannot_be_asked(env, monkeypatch):
    cfg = env.conf()
    with FakeClock() as clk:
        ttl_session(env, A, hook="idle")
        monkeypatch.setattr(session, "session_stats", lambda sizes=True: (_ for _ in ()).throw(RuntimeError("docker down")))
        session.sweep_idle(cfg)
        clk.advance(10_000)
        write_hook_state(env.tmp / "sessions" / A, "idle", ts=clk.now)
        assert session.sweep_idle(cfg) == {"slept": [], "removed": []}
    assert session.load_state(A)["status"] == "running"


@pytest.mark.req("LIF-4")
def test_sweep_cli_runs_the_idle_ttl(env, capsys):
    env.conf()
    env.docker({("inspect",): f"/air-agent-{A} true\n", ("stats",): f"air-agent-{A}|0.0%|1MiB / 1GiB\n"})
    with FakeClock() as clk:
        ttl_session(env, A, hook="idle", ttl={"idle_sleep_s": 60})
        session.sweep_idle(env.cfg)
        clk.advance(120)
        write_hook_state(env.tmp / "sessions" / A, "idle", ts=clk.now)
        env.mp.setattr(nodeaccess, "stale_sessions", lambda n, live: [])
        assert cli.cmd_sweep(type("A", (), {})(), env.cfg) == 0
    assert f"put to sleep ['{A}']" in capsys.readouterr().out


# ---------------------------------------------------------------------------------------------------- T-F5-7

def killable(env, sid="aaaaaa11", owner="alice", **kw):
    st = env.sess(sid, owner=owner, status="running", containers=[f"air-egress-{sid}", f"air-agent-{sid}"], networks=[f"air-{sid}", f"air-out-{sid}"],
                  nodes=["JohnTestApi"], workspace=str(env.tmp / "ws" / sid), **kw)
    d = env.tmp / "sessions" / sid
    (d / "id_ed25519").write_text("k")
    (d / "id_ed25519.pub").write_text("p")
    return st


@pytest.mark.req("LIF-5")
def test_kill_revokes_the_key_closes_egress_stops_and_audits(env, monkeypatch):
    cfg = env.conf()
    st = killable(env)
    order = []
    monkeypatch.setattr(session, "revoke_mcp_tokens", lambda sid, st: order.append("mcp") or ["tok"])           # the F7 hook runs first
    monkeypatch.setattr(nodeaccess, "revoke_access", lambda node, sid, audit=None: order.append(f"revoke:{node.name}") or (True, ""))
    out = session.kill_session(cfg, A, "olga")
    assert out["status"] == "stopped"
    calls = env.fd.calls
    assert calls.index(("rm", "-f", f"air-egress-{A}")) < calls.index(("rm", "-f", f"air-agent-{A}"))          # egress closes first
    assert ("network", "rm", f"air-{A}") in calls and ("network", "rm", f"air-out-{A}") in calls
    assert order[0] == "mcp" and "revoke:JohnTestApi" in order
    assert not list((env.tmp / "sessions" / A).glob("id_ed25519*"))                                           # no key left
    k = [x for x in env.audit(A) if x["kind"] == "session.kill"][0]["payload"]
    assert k["user"] == "olga" and k["status"] == "stopped" and k["mcp_revoked"] == ["tok"] and k["egress_closed"] and k["key_revoked"]
    assert audit.Audit(A).verify()
    with pytest.raises(ConfigError, match="already stopped"):
        session.kill_session(cfg, A, "olga")


@pytest.mark.req("LIF-5")
def test_kill_reports_a_key_that_could_not_be_revoked(env, monkeypatch):
    cfg = env.conf()
    killable(env)
    monkeypatch.setattr(nodeaccess, "revoke_access", lambda node, sid, audit=None: (False, "unreachable"))
    st = session.kill_session(cfg, A, "alice")
    assert st["status"] == "needs_cleanup" and st["needs_cleanup"][0]["node"] == "JohnTestApi"
    k = [x for x in env.audit(A) if x["kind"] == "session.kill"][0]["payload"]
    assert k["key_revoked"] is False and k["pending"][0]["error"] == "unreachable"
    c = env.client()
    r = c.post(f"/api/fleet/sessions/{A}/kill", data={"confirm": "1"})
    assert r.status_code == 500 and "could not be revoked" in r.json()["error"]


# ---------------------------------------------------------------------------------------------------- T-F5-8

@pytest.mark.req("LIF-5")
def test_kill_endpoint_is_two_click_and_needs_confirm(env):
    env.conf()
    killable(env)
    c = env.client()
    r = c.post(f"/api/fleet/sessions/{A}/kill")
    assert r.status_code == 409 and r.json()["confirm_required"] is True
    assert session.load_state(A)["status"] == "running" and not env.fd.count("rm")          # nothing happened
    r = c.post(f"/api/fleet/sessions/{A}/kill", data={"confirm": "1"})
    assert r.status_code == 200 and r.json() == {"ok": True, "id": A, "status": "stopped", "message": f"session {A} killed"}
    assert session.load_state(A)["status"] == "stopped"
    assert [x for x in env.audit(A) if x["kind"] == "session.kill"][0]["payload"]["user"] == "alice"


@pytest.mark.req("LIF-5")
def test_row_and_peek_page_carry_a_two_click_kill_button(env):
    env.conf()
    killable(env)
    env.docker({("inspect",): f"/air-agent-{A} true\n", ("stats",): ""})
    c = env.client()
    page = c.get("/?tab=ec2").text
    assert f'formaction="/api/fleet/sessions/{A}/kill"' in page and 'data-arm="Kill?"' in page and "confirm(" not in page
    peek = c.get(f"/sessions/{A}/peek").text
    assert f'action="/api/fleet/sessions/{A}/kill"' in peek and 'name=confirm value=1' in peek and 'data-arm="Kill session?"' in peek
    r = c.post(f"/api/fleet/sessions/{A}/kill", data={"confirm": "1"}, headers={"accept": "text/html"})
    assert r.status_code == 303 and r.headers["location"].startswith("/?tab=ec2")
    r = c.post(f"/api/fleet/sessions/{A}/kill", data={"confirm": "1"}, headers={"accept": "text/html"})            # again: already stopped
    assert r.status_code == 303 and "error=" in r.headers["location"]


@pytest.mark.req("LIF-5")
@pytest.mark.req("GOV-1")
@pytest.mark.req("NFR-10")
def test_kill_follows_the_kill_action_and_hides_a_hidden_session(env):
    env.conf(ROLES + TEMPLATES)
    killable(env, A, owner="alice")
    killable(env, B, owner="bob")
    env.docker({("inspect",): f"/air-agent-{A} true\n/air-agent-{B} true\n", ("stats",): ""})
    c = env.client()
    mine = {HDR: "alice"}
    # alice may kill her own, but another user's private session is a 404 exactly like a missing one
    hidden = c.post(f"/api/fleet/sessions/{B}/kill", data={"confirm": "1"}, headers=mine)
    gone = c.post("/api/fleet/sessions/eeeeee55/kill", data={"confirm": "1"}, headers=mine)
    assert hidden.status_code == gone.status_code == 404
    assert hidden.text.replace(B, "SID") == gone.text.replace("eeeeee55", "SID")
    assert session.load_state(B)["status"] == "running"
    # a viewer who can see a team session is refused with the role (403), and has no kill button
    cfg = env.conf("fleet:\n  user_header: X-Remote-User\n  default_visibility: team\n  users: {olga: operator, vera: viewer}\n" + TEMPLATES)
    c = env.client()
    r = c.post(f"/api/fleet/sessions/{A}/kill", data={"confirm": "1"}, headers={HDR: "vera"})
    assert r.status_code == 403 and "viewer" in r.json()["error"]
    assert "/kill" not in c.get("/?tab=ec2", headers={HDR: "vera"}).text
    assert "/kill" not in c.get(f"/sessions/{A}/peek", headers={HDR: "vera"}).text
    assert session.load_state(A)["status"] == "running"
    # an operator may kill anyone's, and the audit says who
    r = c.post(f"/api/fleet/sessions/{B}/kill", data={"confirm": "1"}, headers={HDR: "olga"})
    assert r.status_code == 200
    assert [x for x in env.audit(B) if x["kind"] == "session.kill"][0]["payload"]["user"] == "olga"


@pytest.mark.req("LIF-5")
def test_cli_kill_and_spawn(env, capsys):
    env.conf()
    killable(env)
    with pytest.raises(SystemExit) as ex:
        cli.main(["--config", str(env.cfgfile), "kill", A])
    assert ex.value.code == 0 and "killed (stopped)" in capsys.readouterr().out
    assert [x for x in env.audit(A) if x["kind"] == "session.kill"][0]["payload"]["user"] == "alice"
    with pytest.raises(SystemExit) as ex:
        cli.main(["--config", str(env.cfgfile), "kill", "eeeeee55"])
    assert ex.value.code == 2


# ---------------------------------------------------------------------------------------------------- T-F5-9

@pytest.mark.req("API-2")
def test_cli_spawn_json_prints_the_new_ids(env, capsys):
    env.conf()
    with pytest.raises(SystemExit) as ex:
        cli.main(["--config", str(env.cfgfile), "spawn", "--template", "dev", "--node", "JohnTestApi", "--count", "2", "--task", "x",
                  "--group", "g1", "--name", "w", "--json"])
    assert ex.value.code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["requested"] == 2 and len(out["ids"]) == 2 and out["error"] == ""
    assert {session.load_state(i)["name"] for i in out["ids"]} == {"w-1", "w-2"}
    assert {session.load_state(i)["group"] for i in out["ids"]} == {"g1"}
    # a refusal is an error exit with the reason
    with pytest.raises(SystemExit) as ex:
        cli.main(["--config", str(env.cfgfile), "spawn", "--template", "dev", "--node", "JohnTestApi", "--count", "9"])
    assert ex.value.code == 2
    assert "out of range" in capsys.readouterr().err


@pytest.mark.req("API-2")
def test_api_spawn_returns_json_ids(env):
    env.conf()
    c = env.client()
    r = c.post("/api/fleet/spawn", json={"template": "dev", "node": "JohnTestApi", "count": 2, "group": "api"})
    assert r.status_code == 200 and len(r.json()["ids"]) == 2 and r.json()["error"] == ""
    assert {x["group"] for x in c.get("/api/fleet").json()["rows"]} == {"api"}


# ---------------------------------------------------------------------------------------------------- T-F5-10

@pytest.mark.req("FLT-11")
def test_group_is_edited_in_place_and_blank_clears_it(env):
    env.conf()
    env.sess(A, status="running")
    env.docker({("inspect",): f"/air-agent-{A} true\n", ("stats",): ""})
    c = env.client()
    page = c.get("/?tab=ec2").text
    assert f'action="/api/fleet/sessions/{A}/group"' in page and "+ group" in page and "name=group" in page          # P1 pattern: click to edit
    r = c.post(f"/api/fleet/sessions/{A}/group", data={"group": " batch 7 "})
    assert r.status_code == 200 and r.json() == {"ok": True, "id": A, "group": "batch 7"}
    assert session.load_state(A)["group"] == "batch 7"
    assert [x["group"] for x in c.get("/api/fleet").json()["rows"]] == ["batch 7"] and "batch 7" in c.get("/?tab=ec2").text
    assert env.audit(A)[-1]["kind"] == "session.group" and env.audit(A)[-1]["payload"] == {"user": "alice", "group": "batch 7"}
    r = c.post(f"/api/fleet/sessions/{A}/group", data={"group": "bad;group"})
    assert r.status_code == 400 and session.load_state(A)["group"] == "batch 7"
    r = c.post(f"/api/fleet/sessions/{A}/group", data={"group": "  "})
    assert r.status_code == 200 and "group" not in session.load_state(A)
    r = c.post(f"/api/fleet/sessions/{A}/group", data={"group": "g2"}, headers={"accept": "text/html", "referer": "http://127.0.0.1:8800/prod"})
    assert r.status_code == 303 and r.headers["location"] == "/prod"


@pytest.mark.req("FLT-11")
@pytest.mark.req("GOV-1")
def test_group_edit_follows_the_rename_action(env):
    env.conf(ROLES + TEMPLATES)
    env.sess(A, owner="alice", status="running", visibility="everyone")
    c = env.client()
    assert c.post(f"/api/fleet/sessions/{A}/group", data={"group": "x"}, headers={HDR: "vera"}).status_code == 403
    assert c.post(f"/api/fleet/sessions/{A}/group", data={"group": "x"}, headers={HDR: "sam"}).status_code == 403
    assert f"/api/fleet/sessions/{A}/group" not in c.get("/?tab=ec2", headers={HDR: "vera"}).text
    assert c.post(f"/api/fleet/sessions/{A}/group", data={"group": "x"}, headers={HDR: "olga"}).status_code == 200
    env.sess(B, owner="bob", status="running")
    a, b = (c.post(f"/api/fleet/sessions/{x}/group", data={"group": "x"}, headers={HDR: "alice"}) for x in (B, "eeeeee55"))
    assert a.status_code == b.status_code == 404 and a.text.replace(B, "S") == b.text.replace("eeeeee55", "S")


# ---------------------------------------------------------------------------------------------------- admin action (F4 follow-up)

@pytest.mark.req("GOV-1")
def test_admin_action_is_for_operators_only_and_open_in_single_user_mode(env):
    cfg = env.conf(ROLES + TEMPLATES)
    assert "admin" in fleet.ACTIONS
    row = {"id": "x1", "owner": "owen", "visibility": "everyone"}
    for user, want in (("olga", True), ("owen", False), ("vera", False), ("sam", False), (fleet.ANONYMOUS, False)):
        assert fleet.can(user, "admin", row, cfg) is want, user
        assert fleet.can(user, "admin", None, cfg) is want, user
    single = env.conf(TEMPLATES)
    assert fleet.can("anyone", "admin", None, single) and fleet.can("alice", "admin", row, single)


ADMIN_POSTS = [
    ("/nodes", {"name": "NewNode", "host": "10.0.9.9"}), ("/nodes/JohnTestApi/rename", {"new": "Renamed"}), ("/nodes/JohnTestApi/mode", {"mode": "direct"}),
    ("/nodes/bulk-delete", {"sel": ["JohnTestApi"]}), ("/nodes/aws/start", {"sel": ["JohnTestApi"]}),
    ("/settings/sources", {"action": "add", "path": "/tmp"}), ("/auth/claude-token", {"token": "x"}), ("/auth/claude-token/remove", {}),
    ("/auth/node-login", {"user": "u", "password": "p"}), ("/auth/node-login/remove", {}), ("/aws/add", {"iid": ["i-1|r"]}),
    ("/prod/envs", {"name": "stage"}), ("/prod/rescan", {}), ("/prod/envs/uat/rename", {"new": "uat2"}), ("/prod/envs/uat/mode", {"mode": "direct"}),
    ("/prod/envs/bulk-delete", {"sel": ["uat"]}), ("/prod/envs/uat/tools", {"tool": "kubernetes", "mode": "off"}),
    ("/prod/envs/uat/secret", {"var": "PG_DSN", "value": "v"}),
    ("/prod/patterns/p1/edit", {"template": "select 1"}), ("/prod/patterns/p1/rename", {"new": "p2"}), ("/prod/patterns/bulk", {"action": "remove", "sel": ["p1"]}),
    ("/settings/access/import", {"yaml": "query_patterns: []"}),
]


@pytest.mark.req("GOV-1")
@pytest.mark.parametrize("url,data", ADMIN_POSTS, ids=[u for u, _ in ADMIN_POSTS])
def test_node_environment_source_and_settings_edits_need_admin(env, url, data):
    env.conf(ROLES + TEMPLATES)
    before = env.cfgfile.read_text()
    c = env.client()
    for who in ("vera", "alice", "sam"):                                   # viewer, an ordinary user, a stranger
        r = c.post(url, data=data, headers={HDR: who})
        assert r.status_code == 403, (who, r.status_code, r.text[:200])
        assert "admin" in r.text or "operators" in r.text
    assert env.cfgfile.read_text() == before and not (env.tmp / "settings.json").exists()
    r = c.post(url, data=data, headers={HDR: "olga"})
    assert r.status_code != 403                                           # an operator gets through to the real handler


@pytest.mark.req("GOV-1")
def test_pattern_export_stays_open_and_pages_hide_the_admin_controls(env):
    env.conf(ROLES + TEMPLATES)
    env.sess(A, owner="alice", status="running", visibility="everyone")
    c = env.client()
    assert c.post("/prod/patterns/bulk", data={"action": "export", "sel": []}, headers={HDR: "vera"}).status_code == 200
    olga, vera, alice = ({HDR: u} for u in ("olga", "vera", "alice"))
    op = c.get("/?tab=ec2", headers=olga).text
    assert "Add node" in op and 'formaction="/nodes/bulk-delete"' in op and 'data-act=rename' in op and "/nodes/JohnTestApi/mode" in op
    # a viewer: names are plain text, there is no add form, no node menu, no tick box
    v = c.get("/?tab=ec2", headers=vera).text
    for gone in ("Add node", "id=addnode", "/nodes/bulk-delete", "/nodes/JohnTestApi/mode", "name=sel", "Import my AWS"):
        assert gone not in v, gone
    # an ordinary user may start sessions but not edit nodes
    a = c.get("/?tab=ec2", headers=alice).text
    assert "Start session" in a and "/nodes/JohnTestApi/mode" not in a and "/nodes/bulk-delete" not in a and 'data-act=rename' not in a.split("AI sessions")[0]
    for h, pr in ((olga, True), (vera, False), (alice, False)):
        p = c.get("/prod", headers=h).text
        assert ("/prod/envs/uat/secret" in p) is pr and ("Add environment" in p) is pr and ("Tool settings" in p) is pr
        assert ('formaction="/prod/sessions"' in p) is (h is not vera)
    for h, shown in ((olga, True), (vera, False), (alice, False)):
        s = c.get("/settings", headers=h).text
        assert ("action=/settings/sources" in s) is shown and ("Add folder" in s) is shown and ("Paste token" in s) is shown
        assert "Shared host" in s and "Source folders" in s                                      # read-only view stays
        n = c.get("/nodes/JohnTestApi/sources", headers=h).text
        assert ("Add folder" in n) is shown
        acc = c.get("/settings/access", headers=h).text
        assert ("Import YAML" in acc) is shown and ("id=abulk" in acc) is shown
    assert "Set" in c.get("/settings", headers=olga).text and 'action=/settings/quotas' in c.get("/settings", headers=olga).text


@pytest.mark.req("GOV-1")
def test_single_user_mode_keeps_every_control(env):
    env.conf(TEMPLATES)
    c = env.client()
    n = c.get("/?tab=ec2").text
    assert "Add node" in n and "/nodes/JohnTestApi/mode" in n and 'formaction="/nodes/bulk-delete"' in n
    assert 'href="/spawn"' in n
    assert c.post("/nodes/JohnTestApi/mode", data={"mode": "direct"}).status_code == 303


# ---------------------------------------------------------------------------------------------------- F10 follow-ups

@pytest.mark.req("GOV-1")
def test_prod_and_inbox_decision_buttons_are_hidden_from_users_who_cannot_decide(env):
    env.conf("fleet:\n  user_header: X-Remote-User\n  default_visibility: team\n  users: {olga: operator, vera: viewer}\n" + TEMPLATES)
    env.sess(A, owner="alice", mode="gateway", status="running")
    rec = fake_approval(env.tmp / "sessions" / A / "inbox", tool="kubectl_delete", risk="mutating")
    env.docker({("inspect",): f"/air-agent-{A} true\n", ("stats",): ""})
    c = env.client()
    for who, may in (("vera", False), ("olga", True), ("alice", True)):
        frag = c.get("/prod/waiting-fragment", headers={HDR: who}).text
        assert "kubectl_delete" in frag, who                                                  # visible to all who may see it
        assert ("name=action value=approve" in frag) is may, who
        assert ("value=reject" in frag) is may, who
        inbox = c.get("/inbox", headers={HDR: who}).text
        assert "kubectl_delete" in inbox and ('value="approved"' in inbox) is may, who
        assert ("you can see this, not decide it" in inbox) is (not may)
    r = c.post(f"/api/fleet/inbox/approval:{A}:{rec['id']}/decide", data={"decision": "approved"}, headers={HDR: "vera"})
    assert r.status_code == 403                                                               # and the server still refuses


@pytest.mark.req("INT-3")
def test_peek_response_exposes_the_state_and_the_page_disables_send_when_blocked(env):
    env.conf()
    env.sess(A, status="running")
    env.sess(B, status="running")
    write_hook_state(env.tmp / "sessions" / A, "working")
    write_hook_state(env.tmp / "sessions" / B, "blocked", detail="waiting for a permission")
    env.docker({("inspect",): f"/air-agent-{A} true\n/air-agent-{B} true\n", ("stats",): "", ("exec",): "pane\n"})
    c = env.client()
    j = c.get(f"/api/fleet/sessions/{A}/peek").json()
    assert j["state"] == "working" and j["text"] == "pane"
    j = c.get(f"/api/fleet/sessions/{B}/peek").json()
    assert j["state"] == "blocked" and "permission" in j["reason"]
    page = c.get(f"/sessions/{B}/peek").text
    assert "setBlocked(j.state==='blocked'" in page and "disabled" in page and 'id=sendb' in page
    assert c.post(f"/api/fleet/sessions/{B}/send", data={"text": "x"}).status_code == 409           # the server refuses as before


@pytest.mark.req("GOV-1")
def test_peek_page_has_no_send_form_for_a_viewer(env):
    env.conf("fleet:\n  user_header: X-Remote-User\n  default_visibility: team\n  users: {vera: viewer}\n" + TEMPLATES)
    env.sess(A, status="running")
    env.docker({("inspect",): f"/air-agent-{A} true\n", ("stats",): "", ("exec",): "pane\n"})
    c = env.client()
    page = c.get(f"/sessions/{A}/peek", headers={HDR: "vera"}).text
    assert 'id=sendf' not in page and "id=nosend" in page and c.get(f"/api/fleet/sessions/{A}/peek", headers={HDR: "vera"}).json()["text"] == "pane"
    assert 'id=sendf' in c.get(f"/sessions/{A}/peek", headers={HDR: "alice"}).text


# ---------------------------------------------------------------------------------------------------- cross-cutting

@pytest.mark.req("NFR-1")
@pytest.mark.parametrize("method,url", [("post", "/api/fleet/spawn"), ("post", f"/api/fleet/sessions/{A}/kill"), ("post", f"/api/fleet/sessions/{A}/group"),
                                        ("get", "/spawn")])
def test_new_endpoints_refuse_without_the_token_and_a_foreign_origin(env, raw_ui, method, url):
    env.conf()
    killable(env)
    c = TestClient(ui.make_app(str(env.cfgfile), ui_token="tok"), base_url="http://127.0.0.1:8800", follow_redirects=False)
    assert getattr(c, method)(url, headers={"origin": "http://127.0.0.1:8800"}).status_code == 401           # no token cookie
    c.cookies.set("airlock_ui", "tok")
    if method == "post":
        assert c.post(url, data={"confirm": "1"}, headers={"origin": "http://evil.example"}).status_code == 403
        assert c.post(url, data={"confirm": "1"}).status_code == 403                                      # no Origin at all
    assert c.get("/spawn", headers={"host": "evil.example"}).status_code == 421
    assert session.load_state(A)["status"] == "running"


@pytest.mark.req("NFR-4")
def test_audit_chain_verifies_after_spawn_group_kill(env):
    cfg = env.conf()
    out = spawn.spawn(cfg, env.cfgfile, {"template": "dev", "node": "JohnTestApi"}, "alice")
    sid = out["ids"][0]
    c = env.client()
    assert c.post(f"/api/fleet/sessions/{sid}/group", data={"group": "g"}).status_code == 200
    assert c.post(f"/api/fleet/sessions/{sid}/kill", data={"confirm": "1"}).status_code == 200
    kinds = [x["kind"] for x in env.audit(sid)]
    assert kinds[0] == "session.start" and "session.spawn" in kinds and "session.group" in kinds and "session.kill" in kinds
    assert all(x["payload"].get("user") == "alice" for x in env.audit(sid) if x["kind"] in ("session.spawn", "session.group", "session.kill"))
    assert audit.Audit(sid).verify() and audit.Audit("fleet").verify()
