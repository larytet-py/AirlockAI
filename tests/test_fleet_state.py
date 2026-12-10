"""Fleet F1: state derivation, flags, rediscovery, GET /api/fleet, `airlock fleet`, and the session tables (docs/fleet/FLEET_TESTPLAN.md T-F1-*)."""
import json
import re
import time

import pytest
from starlette.testclient import TestClient

from airlock import audit, cli, fleet, gateway, gwsession, session, ui
from airlock import config as C
from airlock.config import register_secret
from fleet_helpers import SECRET, FakeClock, FakeDocker, fake_approval, fake_session, write_hook_state

CFG = "version: 1\nnodes:\n  - {name: JohnTestApi, host: 10.0.1.11}\n"


@pytest.fixture
def env(tmp_path, monkeypatch):
    for mod in (session, gwsession):
        monkeypatch.setattr(mod, "SESSIONS", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()
    cfgfile = tmp_path / "airlock.yaml"
    cfgfile.write_text(CFG)
    monkeypatch.setenv("AIRLOCK_USER", "ctl-user")
    monkeypatch.setattr(C, "EXTRA_SECRETS", set())
    e = type("Env", (), {})()
    e.tmp, e.cfgfile, e.cfg = tmp_path, cfgfile, C.load_config(str(cfgfile))
    e.dir = lambda sid: tmp_path / "sessions" / sid

    def docker(up=(), cpu="0.0%"):
        """Fake docker: the given session ids have a running agent container, with this CPU."""
        script = {("inspect",): "".join(f"/air-agent-{s} true\n" for s in up),
                  ("stats",): "".join(f"air-agent-{s}|{cpu}|20MiB / 1GiB\n" for s in up)}
        fd = FakeDocker(script)
        monkeypatch.setattr(session, "docker", fd)
        return fd
    e.docker = docker
    docker()
    return e


def row(env, sid, **kw):
    return next(r for r in fleet.collect(env.cfg, **kw) if r.id == sid)


def log_event(sid):
    audit.Audit(sid).log("agent", "tool.intent", tool="x")


@pytest.mark.req("FLT-2")
@pytest.mark.parametrize("status", ["stopped", "error", "needs_cleanup"])
def test_stopped_or_error_status_is_stopped_whatever_else_exists(env, status):
    fake_session(env.tmp, "aaaaaa11", "gateway", status)
    write_hook_state(env.dir("aaaaaa11"), "working")
    fake_approval(env.dir("aaaaaa11") / "inbox")
    env.docker(up=["aaaaaa11"], cpu="90%")
    log_event("aaaaaa11")
    r = row(env, "aaaaaa11")
    assert r.state == "stopped" and r.state_source == "status" and "blocked" not in r.flags


@pytest.mark.req("FLT-3")
def test_fresh_hook_file_decides_the_state_and_names_its_source(env):
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    fake_session(env.tmp, "bbbbbb22", "sandbox")
    env.docker(up=["aaaaaa11", "bbbbbb22"], cpu="0.0%")
    write_hook_state(env.dir("aaaaaa11"), "working", detail="editing app.py")
    write_hook_state(env.dir("bbbbbb22"), "idle")
    a, b = row(env, "aaaaaa11"), row(env, "bbbbbb22")
    assert (a.state, a.state_source, a.reason) == ("working", "hook", "editing app.py")
    assert (b.state, b.state_source) == ("idle", "hook")


@pytest.mark.req("FLT-3")
def test_stale_or_corrupt_hook_file_is_ignored_and_the_heuristic_is_used(env):
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    fake_session(env.tmp, "bbbbbb22", "sandbox")
    fake_session(env.tmp, "cccccc33", "sandbox")
    env.docker(up=["aaaaaa11", "bbbbbb22", "cccccc33"], cpu="0.0%")
    write_hook_state(env.dir("aaaaaa11"), "working", ts=time.time() - 601)          # older than 10 minutes
    (env.dir("bbbbbb22") / "agent-state.json").write_text("{not json")
    (env.dir("cccccc33") / "agent-state.json").write_text(json.dumps({"state": "blocked"}))   # no ts
    for sid in ("aaaaaa11", "bbbbbb22", "cccccc33"):
        r = row(env, sid)
        assert (r.state, r.state_source) == ("idle", "heuristic"), sid


@pytest.mark.req("FLT-3")
@pytest.mark.req("FLT-4")
def test_pending_approval_blocks_with_the_tool_in_the_reason_and_deciding_unblocks(env):
    fake_session(env.tmp, "aaaaaa11", "gateway")
    env.docker(up=["aaaaaa11"])
    inbox = env.dir("aaaaaa11") / "inbox"
    rec = fake_approval(inbox, tool="kubectl_delete", risk="mutating")
    r = row(env, "aaaaaa11")
    assert (r.state, r.state_source) == ("blocked", "gateway") and "kubectl_delete" in r.reason
    gateway.decide_approval(inbox, rec["id"], "approved")
    assert row(env, "aaaaaa11").state != "blocked"


@pytest.mark.req("FLT-4")
def test_the_heuristic_never_returns_blocked(env):
    for cpu in (None, 0.0, 4.9, 5.0, 100.0, 800.0):
        for age in (None, 0, 5, 29, 30, 600, 10**6):
            state, reason = fleet.heuristic(cpu, age)
            assert state in ("working", "idle") and reason
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    env.docker(up=["aaaaaa11"], cpu="400%")
    log_event("aaaaaa11")
    assert row(env, "aaaaaa11").state_source == "heuristic" and row(env, "aaaaaa11").state != "blocked"


@pytest.mark.req("FLT-5")
def test_working_then_idle_is_done_until_the_user_marks_it_seen(env):
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    with FakeClock() as clock:
        env.docker(up=["aaaaaa11"], cpu="60%")
        assert row(env, "aaaaaa11", user="alice").state == "working"
        env.docker(up=["aaaaaa11"], cpu="0.0%")
        clock.advance(120)
        r = row(env, "aaaaaa11", user="alice")
        assert (r.state, r.unseen) == ("done", True)
        assert fleet.summary(fleet.collect(env.cfg, user="alice"))["unseen"] == 1
        clock.advance(5)
        fleet.mark_seen("aaaaaa11", "alice")
        clock.advance(5)
        a, b = row(env, "aaaaaa11", user="alice"), row(env, "aaaaaa11", user="bob")
        assert (a.state, a.unseen) == ("idle", False)
        assert (b.state, b.unseen) == ("done", True)             # views are per user
        env.docker(up=["aaaaaa11"], cpu="60%")
        assert row(env, "aaaaaa11", user="bob").state == "working"   # new work clears done


@pytest.mark.req("FLT-5")
def test_a_session_never_seen_working_is_not_done(env):
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    env.docker(up=["aaaaaa11"], cpu="0.0%")
    assert row(env, "aaaaaa11").state == "idle"
    assert row(env, "aaaaaa11").state == "idle"


@pytest.mark.req("FLT-6")
def test_working_session_silent_for_stuck_after_s_gets_the_flag_and_an_event_clears_it(env):
    fake_session(env.tmp, "aaaaaa11", "sandbox", started_at=0)
    with FakeClock() as clock:
        env.docker(up=["aaaaaa11"], cpu="70%")                    # busy CPU, but no audit event at all for a long time
        log_event("aaaaaa11")
        clock.advance(901)
        r = row(env, "aaaaaa11")
        assert r.state == "working" and "stuck" in r.flags and "stuck" in r.reason
        assert fleet.summary(fleet.collect(env.cfg))["stuck"] == 1
        log_event("aaaaaa11")
        assert "stuck" not in row(env, "aaaaaa11").flags
        # fleet.stuck_after_s is configurable, and a hook report counts as activity
        cfg = C.Config.model_validate({"fleet": {"stuck_after_s": 60}})
        clock.advance(200)
        write_hook_state(env.dir("aaaaaa11"), "working", ts=time.time() - 120)
        assert "stuck" in next(iter(fleet.collect(cfg))).flags
        write_hook_state(env.dir("aaaaaa11"), "working", ts=time.time() - 10)
        assert "stuck" not in next(iter(fleet.collect(cfg))).flags
        # an idle session is never stuck
        write_hook_state(env.dir("aaaaaa11"), "idle", ts=time.time())
        clock.advance(5000)
        write_hook_state(env.dir("aaaaaa11"), "idle", ts=time.time())
        assert row(env, "aaaaaa11").flags == []


def test_fleet_config_is_optional_and_validated(env):
    assert C.Config.model_validate({}).fleet == {}
    for bad in ({"stuck_after_s": 0}, {"stuck_after_s": "x"}, {"nope": 1}):
        with pytest.raises(Exception):
            C.Config.model_validate({"fleet": bad})
    assert fleet.stuck_after_s(env.cfg) == 900


@pytest.mark.req("NFR-6")
def test_collect_makes_one_inspect_and_one_stats_call_for_fifty_sessions(env):
    ids = [f"{i:08x}" for i in range(50)]
    for i, sid in enumerate(ids):
        fake_session(env.tmp, sid, "gateway" if i % 2 else "sandbox")
    fd = env.docker(up=ids, cpu="3.0%")
    rows = fleet.collect(env.cfg)
    assert len(rows) == 50 and fd.count("inspect") == 1 and fd.count("stats") == 1 and len(fd.calls) == 2
    assert fleet.collect(env.cfg) and fd.count("inspect") == 2      # a second collect is a second pair, not 50 more


@pytest.mark.req("NFR-8")
def test_an_old_session_file_loads_and_shows_the_controller_user_as_owner(env, monkeypatch):
    fake_session(env.tmp, "aaaaaa11", "sandbox")                 # none of owner, group, template, mcp, ...
    env.docker(up=["aaaaaa11"])
    r = row(env, "aaaaaa11")
    assert r.owner == "ctl-user" and (r.group, r.template, r.parent, r.mcp, r.budget, r.spend, r.ctx) == ("", "", None, [], None, None, None)
    monkeypatch.delenv("AIRLOCK_USER")
    import getpass
    assert row(env, "aaaaaa11").owner == getpass.getuser()
    f = session.fleet_fields(group="g", template="t", parent="p", mcp=["m"], budget_usd=2.5, ttl={"idle_sleep_s": 60, "remove_s": 600})
    assert f["owner"] == getpass.getuser() and f["seen"] == {} and f["group"] == "g" and f["budget_usd"] == 2.5 and f["mcp"] == ["m"]
    assert session.fleet_fields(owner="bob")["owner"] == "bob"


@pytest.mark.req("LIF-11")
@pytest.mark.req("NFR-7")
def test_a_session_with_a_gone_container_is_reported_and_one_failing_session_does_not_fail_collect(env, monkeypatch):
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    fake_session(env.tmp, "bbbbbb22", "gateway")
    fake_session(env.tmp, "cccccc33", "sandbox")
    (env.dir("dddddd44")).mkdir()
    (env.dir("dddddd44") / "session.json").write_text("{half")           # unreadable record: the others still show
    env.docker(up=["bbbbbb22", "cccccc33"])
    orig = fleet._row

    def boom(st, **kw):
        if st["id"] == "cccccc33":
            raise RuntimeError(f"disk exploded {SECRET}")
        return orig(st, **kw)
    register_secret(SECRET)
    monkeypatch.setattr(fleet, "_row", boom)
    rows = {r.id: r for r in fleet.collect(env.cfg)}
    assert set(rows) == {"aaaaaa11", "bbbbbb22", "cccccc33"}
    assert rows["aaaaaa11"].state == "stopped" and "gone" in rows["aaaaaa11"].reason and rows["aaaaaa11"].status == "running"
    assert rows["bbbbbb22"].state == "idle"
    assert "error" in rows["cccccc33"].flags and SECRET not in json.dumps(rows["cccccc33"].to_json())


@pytest.mark.req("NFR-7")
def test_docker_missing_degrades_to_state_files_and_does_not_claim_the_container_is_gone(env, monkeypatch):
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    write_hook_state(env.dir("aaaaaa11"), "working")
    monkeypatch.setattr(session, "docker", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("docker")))
    r = row(env, "aaaaaa11")
    assert (r.state, r.state_source) == ("working", "hook")


def make_ui(env):
    return TestClient(ui.make_app(str(env.cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=True)


@pytest.mark.req("FLT-1")
@pytest.mark.req("API-1")
@pytest.mark.req("API-2")
def test_api_fleet_returns_rows_for_both_modes_and_the_cli_prints_the_same(env, capsys, monkeypatch):
    fake_session(env.tmp, "aaaaaa11", "sandbox", owner="alice", name="dev", task="refactor", mcp=["docs"], budget_usd=5.0, spend_usd=1.25)
    fake_session(env.tmp, "bbbbbb22", "gateway", owner="bob", environment="uat")
    fake_session(env.tmp, "cccccc33", "sandbox", "stopped")
    env.docker(up=["aaaaaa11", "bbbbbb22"], cpu="1.0%")
    fake_approval(env.dir("bbbbbb22") / "inbox", tool="kubectl_apply")
    c = make_ui(env)
    c.get("/api/fleet")                                        # the first answer starts the background samples (detached)
    fleet.bg_wait()
    fleet.invalidate()
    d = c.get("/api/fleet").json()
    rows = {r["id"]: r for r in d["rows"]}
    assert set(rows) == {"aaaaaa11", "bbbbbb22", "cccccc33"}
    a, b = rows["aaaaaa11"], rows["bbbbbb22"]
    assert (a["mode"], a["owner"], a["state"], a["task"], a["mcp"], a["budget"], a["spend"], a["nodes"]) == \
        ("sandbox", "alice", "idle", "refactor", ["docs"], 5.0, 1.25, ["JohnTestApi"])
    assert (b["mode"], b["state"], b["state_source"], b["nodes"]) == ("gateway", "blocked", "gateway", ["uat"])
    assert rows["cccccc33"]["state"] == "stopped"
    assert d["summary"]["by_state"] == {"blocked": 1, "working": 0, "done": 0, "idle": 1, "stopped": 1} and d["summary"]["total"] == 3
    with pytest.raises(SystemExit) as ex:
        cli.main(["--config", str(env.cfgfile), "fleet", "--json"])
    assert ex.value.code == 0
    assert json.loads(capsys.readouterr().out) == d
    with pytest.raises(SystemExit):
        cli.main(["--config", str(env.cfgfile), "fleet"])
    text = capsys.readouterr().out
    assert "aaaaaa11" in text and "blocked" in text and "alice" in text and "waiting for approval: kubectl_apply" in text


@pytest.mark.req("NFR-1")
def test_api_fleet_needs_the_ui_token(env, raw_ui):
    c = TestClient(ui.make_app(str(env.cfgfile), ui_token="t0k"), base_url="http://127.0.0.1:8800")
    assert c.get("/api/fleet").status_code == 401
    assert TestClient(ui.make_app(str(env.cfgfile), ui_token="t0k"), base_url="http://127.0.0.1:8800", cookies={"airlock_ui": "wrong"}).get("/api/fleet").status_code == 401
    ok = TestClient(ui.make_app(str(env.cfgfile), ui_token="t0k"), base_url="http://127.0.0.1:8800", cookies={"airlock_ui": "t0k"})
    assert ok.get("/api/fleet").status_code == 200


@pytest.mark.req("FLT-1")
@pytest.mark.req("NFR-5")
def test_session_tables_show_state_chip_owner_and_flags_and_escape_every_field(env):
    bad = "<script>x</script>"
    register_secret(SECRET)
    fake_session(env.tmp, "aaaaaa11", "sandbox", owner=bad, group=bad, name=bad, task=bad, started_at=0)
    fake_session(env.tmp, "bbbbbb22", "gateway", owner="gw-owner", environment=bad, task=bad)
    fake_session(env.tmp, "cccccc33", "sandbox", "stopped", owner="old-owner")
    fake_session(env.tmp, "dddddd44", "sandbox", owner="gone-owner")
    env.docker(up=["aaaaaa11", "bbbbbb22"], cpu="50%")
    write_hook_state(env.dir("aaaaaa11"), "working", ts=time.time() - 30, detail=bad + SECRET)
    fake_approval(env.dir("bbbbbb22") / "inbox", tool=bad)
    log_event("aaaaaa11")
    c = make_ui(env)
    ec2 = c.get("/?tab=ec2").text
    prod = c.get("/prod").text
    for page in (ec2, prod):
        assert bad not in page and SECRET not in page
        assert "<th>Owner" in page
    r1 = ec2.split('data-key="aaaaaa11"')[1].split("</tr>")[0]
    assert "&lt;script&gt;x&lt;/script&gt;" in r1 and '<span class=t>working</span>' in r1 and 'data-state="working"' in r1
    assert re.search(r'class="chip c-ok" title="[^"]*&lt;script&gt;', r1)                      # the reason is the tooltip, escaped
    r3 = ec2.split('data-key="cccccc33"')[1].split("</tr>")[0]
    assert "old-owner" in r3 and "<span class=t>stopped</span>" in r3 and '✕ remove' in r3
    r4 = ec2.split('data-key="dddddd44"')[1].split("</tr>")[0]
    assert "gone-owner" in r4 and "NOT RUNNING" in r4 and "agent container is gone" in r4          # replaces the old script-made chip
    rp = prod.split('data-key="bbbbbb22"')[1].split("</tr>")[0]
    assert "gw-owner" in rp and '<span class=t>blocked</span>' in rp and "&lt;script&gt;x&lt;/script&gt;" in rp
    # a stuck session carries a flag tag next to the chip
    with FakeClock(time.time() + 2000):
        r1 = make_ui(env).get("/?tab=ec2").text.split('data-key="aaaaaa11"')[1].split("</tr>")[0]
    assert '<span class=t>stuck</span>' in r1


@pytest.mark.req("FLT-11")
@pytest.mark.req("FLT-9")
def test_group_appears_in_the_api_and_the_summary_counts_per_state(env):
    for sid, mode in (("aaaaaa11", "sandbox"), ("bbbbbb22", "sandbox"), ("cccccc33", "gateway"), ("dddddd44", "sandbox")):
        fake_session(env.tmp, sid, mode, "stopped" if sid == "dddddd44" else "running")
    env.docker(up=["aaaaaa11", "bbbbbb22", "cccccc33"], cpu="0.0%")
    write_hook_state(env.dir("aaaaaa11"), "working")
    write_hook_state(env.dir("bbbbbb22"), "working")
    fleet.set_group("aaaaaa11", "release train")
    fleet.set_group("bbbbbb22", "release train")
    d = make_ui(env).get("/api/fleet").json()
    assert {r["id"]: r["group"] for r in d["rows"]} == {"aaaaaa11": "release train", "bbbbbb22": "release train", "cccccc33": "", "dddddd44": ""}
    assert d["summary"]["by_state"] == {"blocked": 0, "working": 2, "done": 0, "idle": 1, "stopped": 1} and d["summary"]["groups"] == ["release train"]
    fleet.set_group("aaaaaa11", "")
    assert session.load_state("aaaaaa11").get("group") is None
    with pytest.raises(C.ConfigError):
        fleet.set_group("aaaaaa11", "<b>x</b>")


@pytest.mark.req("NFR-6")
def test_pages_reuse_a_docker_stats_sample_and_refresh_it_in_the_background(env):
    """`docker stats --no-stream` samples for about a second: a cached call (pages, nav badge, poll) must not wait for it."""
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    fd = env.docker(up=["aaaaaa11"], cpu="7.0%")
    s1 = session.session_stats(sizes=False, max_age=5)
    s2 = session.session_stats(sizes=False, max_age=5)
    assert s1 == s2 and fd.count("inspect") == 1 and fd.count("stats") == 1       # second call: no docker at all
    assert session.session_stats(sizes=False) and fd.count("stats") == 2           # the default stays uncached (call-count tests)
    # an old sample for the same containers is returned at once, then refreshed in the background
    with session._view_lock:
        k, (t, up, st) = next(iter(session._view_cache.items()))
        session._view_cache[k] = (t - 60, up, st)
    before = fd.count("stats")
    assert session.session_stats(sizes=False, max_age=5) == s1
    for _ in range(100):
        if fd.count("stats") > before:
            break
        time.sleep(0.02)
    assert fd.count("stats") == before + 1


def test_a_changed_set_of_sessions_is_fetched_at_once_not_served_stale(env):
    fake_session(env.tmp, "aaaaaa11", "sandbox")
    fd = env.docker(up=["aaaaaa11", "bbbbbb22"])
    assert session.session_stats(sizes=False, max_age=5)["aaaaaa11"]["running"]
    fake_session(env.tmp, "bbbbbb22", "sandbox")
    assert session.session_stats(sizes=False, max_age=5)["bbbbbb22"]["running"]      # new session: fresh call, not the old sample
    assert fd.count("inspect") == 2


@pytest.mark.req("FLT-5")
def test_a_session_that_was_only_starting_is_idle_not_done(env):
    """Starting is not work: a new session must not land in the Inbox as 'finished and not seen yet'."""
    with FakeClock() as clock:
        fake_session(env.tmp, "aaaaaa11", "sandbox", status="starting", started_at=time.time())
        env.docker(up=["aaaaaa11"], cpu="0.0%")
        assert row(env, "aaaaaa11").state == "working"           # shown as working while it starts
        st = session.load_state("aaaaaa11")
        st["status"] = "running"
        session.save_state(st)
        clock.advance(30)
        r = row(env, "aaaaaa11")
        assert (r.state, r.unseen) == ("idle", False)
        assert fleet.summary(fleet.collect(env.cfg))["unseen"] == 0
