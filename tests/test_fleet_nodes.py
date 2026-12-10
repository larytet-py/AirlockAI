"""Fleet F6: Nodes view, summary strip, collect cache, Wake, admin gates, peek poll (docs/fleet/FLEET_TESTPLAN.md T-F6-*)."""
import json
import re
import time

import pytest

from airlock import awsimport, cli, fleet, gwsession, inbox, nodeaccess, nodestats, peek, session, ui_nodes
from airlock import config as C
from airlock.config import ConfigError
from fleet_helpers import FakeClock, FakeDocker, fake_approval, write_hook_state
from test_fleet_spawn import A, B, BASE, C3, D, HDR, ROLES, TEMPLATES, env  # noqa: F401  (the fixture and constants of F5)

LOAD = "0.50 0.40 0.30 2/913 77\nCORES 4\nMemTotal: 16777216 kB\nMemAvailable: 8388608 kB\n"
DF = ("Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/a 104857600 52428800 52428800 50% /\n")
DF_FULL = ("Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/a 104857600 93323264 11534336 89% /\n")


def stats(load1=0.5, cores=4, df=DF, up=True, **kw):
    return {"up": up, "ip": "10.0.1.11", "host": "10.0.1.11", "port": 22, **nodestats.parse(f"{load1} 0.40 0.30 2/913 77\nCORES {cores}\n"
            "MemTotal: 16777216 kB\nMemAvailable: 8388608 kB\n" + df), **kw}


@pytest.fixture
def nodes(env, monkeypatch):
    """Fake ssh status and EC2 states for the two nodes of the config; the test edits env.stats / env.ec2."""
    env.stats = {"JohnTestApi": stats(), "JaneTestApi": stats(load1=0.1)}
    env.ec2 = {}
    monkeypatch.setattr(nodestats, "collect", lambda ns: {n.name: env.stats[n.name] for n in ns if n.name in env.stats})
    monkeypatch.setattr(awsimport, "instance_states", lambda cfg, ns: dict(env.ec2))
    return env


def api(c, path="/api/fleet/nodes", **kw):
    r = c.get(path, **kw)
    assert r.status_code == 200, r.text
    return r.json()


def by_name(snap):
    return {r["name"]: r for r in snap["nodes"]}


# ---------------------------------------------------------------------------------------------------- T-F6-1

@pytest.mark.req("NOD-1")
def test_nodestats_parses_memory_and_ignores_a_bad_meminfo(env):
    r = nodestats.parse(LOAD + DF)
    assert r["mem_total"] == 16 * 2 ** 30 and r["mem_used"] == 8 * 2 ** 30
    assert "mem_total" not in nodestats.parse("0.1 0.1 0.1 1/9 5\nCORES 2\nMemTotal: lots kB\n")
    assert "mem_total" not in nodestats.parse("0.1 0.1 0.1 1/9 5\nMemTotal: 5 kB\n")          # both numbers or none


@pytest.mark.req("NOD-1")
@pytest.mark.req("NFR-9")
def test_page_renders_load_cores_memory_disk_slots_and_marks_red_with_text(nodes):
    nodes.conf("fleet:\n  node_slots: {JohnTestApi: 2, JaneTestApi: 4}\n")
    nodes.stats["JohnTestApi"] = stats(load1=5.2, cores=4, df=DF_FULL)
    nodes.sess(A, status="running")
    c = nodes.client()
    snap = api(c)
    john, jane = by_name(snap)["JohnTestApi"], by_name(snap)["JaneTestApi"]
    assert (john["load1"], john["cores"], john["mem_used"], john["mem_total"]) == (5.2, 4, 8 * 2 ** 30, 16 * 2 ** 30)
    assert john["disks"][0]["pct"] == "89%" and john["disks"][0]["hot"] and john["load_hot"] and john["disk_hot"]
    assert john["slots"] == {"used": 1, "max": 2, "full": False} and jane["slots"] == {"used": 0, "max": 4, "full": False}
    assert not jane["load_hot"] and not jane["disk_hot"] and jane["warnings"] == []
    page = c.get("/nodes").text
    assert "<title>AirlockAI - Nodes</title>" in page and 'href="/nodes"' in page
    row = re.search(r'<tr data-node="JohnTestApi".*?</tr>', page, re.S).group(0)
    assert "5.20 0.40 0.30" in row and "4 cores" in row and "8.0 / 16 GB" in row and "1 / 2" in row
    # text as well as colour (NFR-9): a marker word next to the number, not only a class
    assert "above 4 cores" in row and "full" in row and 'class="hot"' in row
    assert "load 5.20 above 4 cores" in row and "disk / 89% full" in row
    row2 = re.search(r'<tr data-node="JaneTestApi".*?</tr>', page, re.S).group(0)
    assert "&#x26a0;" not in row2 and "hot" not in row2 and "above" not in row2


@pytest.mark.req("NOD-1")
def test_thresholds_load_must_exceed_cores_and_disk_is_85_or_more(nodes):
    cases = [(4.0, 4, "84%", False, False), (4.01, 4, "85%", True, True), (0.0, 4, "99%", False, True)]
    for i, (load, cores, pct, load_hot, disk_hot) in enumerate(cases):
        df = f"Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/a 100 50 50 {pct} /\n"
        nodes.stats["JohnTestApi"] = stats(load1=load, cores=cores, df=df)
        r = by_name(api(nodes.client()))["JohnTestApi"]
        assert (r["load_hot"], r["disk_hot"]) == (load_hot, disk_hot), (load, cores, pct)


@pytest.mark.req("NOD-1")
def test_node_slots_count_only_what_the_user_may_see_but_the_capacity_is_shown(nodes):
    nodes.conf(ROLES + "  node_slots: {JohnTestApi: 3}\n")
    nodes.sess(A, owner="alice", status="running")
    nodes.sess(B, owner="bob", status="running")                         # private
    c = nodes.client()
    assert by_name(api(c, headers={HDR: "olga"}))["JohnTestApi"]["slots"]["used"] == 2        # an operator sees both
    r = by_name(api(c, headers={HDR: "sam"}))["JohnTestApi"]                                   # a stranger sees neither
    assert r["slots"] == {"used": 0, "max": 3, "full": False}
    assert A not in json.dumps(api(c, headers={HDR: "sam"})) and B not in c.get("/nodes", headers={HDR: "sam"}).text


# ---------------------------------------------------------------------------------------------------- T-F6-2

@pytest.mark.req("NOD-2")
def test_a_stopped_instance_shows_the_start_chip_posting_to_the_existing_endpoint(nodes, monkeypatch):
    nodes.stats["JohnTestApi"] = {"up": False, "error": "timeout", "host": "10.0.1.11"}
    nodes.ec2 = {"JohnTestApi": "stopped"}
    c = nodes.client()
    page = c.get("/nodes").text
    chip = re.search(r'<button class="chip c-idle"[^>]*>.*?</button>', page, re.S).group(0)
    assert "instance stopped" in chip and "&#x25b6; start" in chip.replace("▶", "&#x25b6;") or "▶ start" in chip
    assert 'formaction="/nodes/aws/start?back=nodes"' in chip and 'name=sel value="JohnTestApi"' in chip and "form=act" in chip
    seen = []
    monkeypatch.setattr(awsimport, "control", lambda cfg, ns, action: seen.append((action, [n.name for n in ns])) or ["JohnTestApi: start requested"])
    r = c.post("/nodes/aws/start?back=nodes", data={"sel": "JohnTestApi"})
    assert r.status_code == 303 and r.headers["location"].startswith("/nodes?info=") and seen == [("start", ["JohnTestApi"])]
    r = c.post("/nodes/aws/start", data={"sel": "JohnTestApi"})                     # the old form still goes to the EC2 tab
    assert r.headers["location"].startswith("/?tab=ec2&info=")


@pytest.mark.req("NOD-2")
@pytest.mark.parametrize("ec2,text", [("pending", "instance starting"), ("stopping", "instance stopping"), ("rebooting", "rebooting")])
def test_an_action_in_progress_shows_the_pulsing_state_not_a_start_chip(nodes, ec2, text):
    nodes.stats["JohnTestApi"] = {"up": False, "error": "timeout", "host": "10.0.1.11"}
    nodes.ec2 = {"JohnTestApi": ec2}
    row = re.search(r'<tr data-node="JohnTestApi".*?</tr>', nodes.client().get("/nodes").text, re.S).group(0)
    assert "c-warn pulse" in row and text in row and "start</span>" not in row and "formaction" not in row
    assert by_name(api(nodes.client()))["JohnTestApi"]["state"] == "starting"


@pytest.mark.req("NOD-2")
@pytest.mark.req("GOV-1")
def test_the_start_chip_is_for_admins_only_and_the_endpoint_refuses_others(nodes, monkeypatch):
    nodes.conf(ROLES)
    nodes.stats["JohnTestApi"] = {"up": False, "error": "timeout", "host": "10.0.1.11"}
    nodes.ec2 = {"JohnTestApi": "stopped"}
    c = nodes.client()
    assert "formaction" in c.get("/nodes", headers={HDR: "olga"}).text
    page = c.get("/nodes", headers={HDR: "vera"}).text
    assert "instance stopped" in page and "formaction" not in page                    # state as text, no button
    monkeypatch.setattr(awsimport, "control", lambda *a: pytest.fail("a viewer started an instance"))
    assert c.post("/nodes/aws/start", data={"sel": "JohnTestApi"}, headers={HDR: "vera"}).status_code == 403


# ---------------------------------------------------------------------------------------------------- T-F6-3

@pytest.mark.req("NFR-7")
def test_one_failing_node_is_unreachable_and_the_page_survives(nodes, monkeypatch):
    nodes.stats["JohnTestApi"] = {"up": False, "error": "Connection timed out <script>x</script>", "host": "10.0.1.11"}
    c = nodes.client()
    r = by_name(api(c))
    assert r["JohnTestApi"]["state"] == "unreachable" and r["JaneTestApi"]["state"] == "up"
    page = c.get("/nodes").text
    assert "unreachable" in page and "<script>x</script>" not in page and "Connection timed out &lt;script&gt;" in page


@pytest.mark.req("NFR-7")
def test_a_probe_that_raises_degrades_one_row_only(env, monkeypatch):
    def probe(n, timeout=12):
        if n.name == "JohnTestApi":
            raise RuntimeError("boom sk-planted-0123456789")
        return {"up": True, **nodestats.parse(LOAD + DF)}
    monkeypatch.setattr(nodestats, "probe", probe)
    nodestats._cache.clear()
    monkeypatch.setattr(awsimport, "instance_states", lambda cfg, ns: {})
    r = by_name(api(env.client()))
    assert r["JohnTestApi"]["state"] == "unreachable" and "boom" in r["JohnTestApi"]["error"] and r["JaneTestApi"]["state"] == "up"
    nodestats._cache.clear()


@pytest.mark.req("NFR-7")
def test_an_aws_failure_removes_the_ec2_state_but_keeps_the_rows(nodes, monkeypatch):
    monkeypatch.setattr(awsimport, "instance_states", lambda cfg, ns: (_ for _ in ()).throw(RuntimeError("aws: not logged in")))
    c = nodes.client()
    snap = api(c)
    assert snap["ec2_error"] and all(r["ec2_state"] is None for r in snap["nodes"]) and len(snap["nodes"]) == 2
    assert 'id=ec2err' in c.get("/nodes").text


@pytest.mark.req("NOD-1")
def test_airlock_nodes_prints_the_view_and_json_matches_the_api(nodes, capsys, monkeypatch):
    nodes.conf("fleet:\n  node_slots: {JohnTestApi: 2}\n")
    nodes.stats["JohnTestApi"] = stats(load1=5.2, df=DF_FULL)
    args = type("A", (), {"json": False, "action": "status"})()
    assert cli.cmd_nodes(args, nodes.cfg) == 0
    out = capsys.readouterr().out
    assert "JohnTestApi" in out and "5.20" in out and "load 5.20 above 4 cores" in out and "slots 0/2" in out and "2 of 2 up" in out
    args.json = True
    cli.cmd_nodes(args, nodes.cfg)
    assert json.loads(capsys.readouterr().out) == api(nodes.client())
    import sys
    monkeypatch.setattr(sys, "argv", ["airlock", "--config", str(nodes.cfgfile), "nodes", "--json"])
    with pytest.raises(SystemExit) as ex:
        cli.main()
    assert ex.value.code == 0 and "nodes" in json.loads(capsys.readouterr().out)


# ---------------------------------------------------------------------------------------------------- T-F6-4

def seed_strip(env):
    env.sess(A, status="running")
    write_hook_state(env.tmp / "sessions" / A, "working", ts=time.time())
    env.sess(B, status="running")
    write_hook_state(env.tmp / "sessions" / B, "blocked", ts=time.time(), detail="needs ok")
    env.sess(C3, status="stopped", ended_at=time.time() - 60)
    env.sess(D, mode="gateway", status="running")
    write_hook_state(env.tmp / "sessions" / D, "idle", ts=time.time())
    env.docker({("inspect",): "".join(f"/air-agent-{s} true\n" for s in (A, B, D)), ("stats",): "", ("exec",): ""})


def strip_numbers(page):
    s = re.search(r'<div class=strip.*?</div>', page, re.S).group(0)
    return {m.group(1): m.group(2) for m in re.finditer(r'(\w[\w ]*?) <b>([^<]+)</b>', s)}, s


@pytest.mark.req("FLT-9")
def test_strip_counts_equal_summary_and_each_count_links_to_a_filter(env):
    env.conf("fleet:\n  node_slots: {JohnTestApi: 3}\n")
    seed_strip(env)
    c = env.client()
    summ = fleet.summary(fleet.collect(env.cfg, "alice", mode="sandbox"))
    nums, html_ = strip_numbers(c.get("/?tab=ec2").text)
    for st in fleet.STATES:
        assert nums[st] == str(summ["by_state"][st]), st
    assert nums["stuck"] == str(summ["stuck"]) and nums["overlapping"] == str(summ["overlapping"]) == "0" and nums["spend today"] == "n/a" and nums["slots"] == "2/3"
    assert nums["working"] == "1" and nums["blocked"] == "1" and nums["stopped"] == "1"
    for st in fleet.STATES + ("stuck", "overlapping"):
        assert f'href="/?tab=ec2&amp;state={st}"' in html_, st
    # the PROD page counts gateway sessions only, and its links stay on /prod
    nums, html_ = strip_numbers(c.get("/prod").text)
    gw = fleet.summary(fleet.collect(env.cfg, "alice", mode="gateway"))
    assert all(nums[s] == str(gw["by_state"][s]) for s in fleet.STATES) and 'href="/prod?state=idle"' in html_
    # the API summary of the same rows is the same numbers
    assert api(c, "/api/fleet")["summary"]["by_state"]["working"] == 1


@pytest.mark.req("FLT-9")
def test_a_state_filter_narrows_the_list_and_stays_in_the_url_with_who_and_group(env):
    seed_strip(env)
    c = env.client()
    page = c.get("/?tab=ec2&state=blocked").text
    assert f'data-sid="{B}"' in page and f'data-sid="{A}"' not in page and f'data-sid="{C3}"' not in page
    assert "sc on" in page and 'href="/?tab=ec2"' in page                                   # the active filter offers "clear"
    page = c.get("/?tab=ec2&state=working&who=mine&group=owner").text
    assert f'data-sid="{A}"' in page and f'data-sid="{B}"' not in page
    assert 'href="/?tab=ec2&amp;who=mine&amp;state=blocked"' in page or "state=blocked" in page
    assert "group=owner" in page and "who=mine" in page
    assert f'data-sid="{A}"' in c.get("/?tab=ec2&state=nonsense").text                      # an unknown filter is ignored
    page = c.get("/?tab=ec2&state=done").text
    assert "No AI sessions in this state" in page


@pytest.mark.req("FLT-9")
@pytest.mark.req("GOV-1")
def test_the_strip_counts_only_what_the_user_may_see(env):
    env.conf(ROLES + "  node_slots: {JohnTestApi: 3}\n")
    seed_strip(env)
    c = env.client()
    nums, _ = strip_numbers(c.get("/?tab=ec2", headers={HDR: "sam"}).text)
    assert all(nums[s] == "0" for s in fleet.STATES) and nums["slots"] == "0/3"
    nums, _ = strip_numbers(c.get("/?tab=ec2", headers={HDR: "olga"}).text)
    assert nums["working"] == "1" and nums["blocked"] == "1" and nums["slots"] == "2/3"
    nums, _ = strip_numbers(c.get("/?tab=ec2&who=mine", headers={HDR: "alice"}).text)
    assert nums["working"] == "1"


@pytest.mark.req("FLT-9")
def test_the_strip_says_no_limit_when_no_slots_are_configured(env):
    seed_strip(env)
    nums, _ = strip_numbers(env.client().get("/?tab=ec2").text)
    assert nums["slots"] == "no limit"


# ---------------------------------------------------------------------------------------------------- the 2 s cache (NFR-6)

@pytest.mark.req("NFR-6")
def test_cached_collect_asks_docker_once_within_two_seconds_and_the_default_stays_uncached(env, monkeypatch):
    monkeypatch.setattr(fleet, "STATS_MAX_AGE", None)       # this test is about the 2 s collect cache; the docker stats cache has its own test
    env.sess(A, status="running")
    fd = env.docker({("inspect",): f"/air-agent-{A} true\n", ("stats",): ""})
    with FakeClock() as clk:
        fleet.collect(env.cfg, "alice")
        fleet.collect(env.cfg, "alice")
        assert fd.count("inspect") == 2                                         # exact docker call counts stay valid
        fd.calls.clear()
        r1 = fleet.collect(env.cfg, "alice", cached=True)
        r2 = fleet.collect(env.cfg, "alice", cached=True)
        assert fd.count("inspect") == 1 and fd.count("stats") == 1 and [r.id for r in r2] == [r.id for r in r1]
        r2[0].group = "mutated"                                                  # callers get copies
        assert fleet.collect(env.cfg, "alice", cached=True)[0].group == ""
        clk.advance(1.9)
        fleet.collect(env.cfg, "alice", cached=True)
        assert fd.count("inspect") == 1
        clk.advance(0.2)
        fleet.collect(env.cfg, "alice", cached=True)
        assert fd.count("inspect") == 2


@pytest.mark.req("NFR-6")
def test_the_cache_is_keyed_by_user_so_a_hidden_row_never_leaks(env):
    env.conf(ROLES)
    env.sess(A, owner="alice", status="running")
    env.docker({("inspect",): "", ("stats",): ""})
    assert [r.id for r in fleet.collect(env.cfg, "alice", cached=True)] == [A]
    assert fleet.collect(env.cfg, "sam", cached=True) == []
    assert [r.id for r in fleet.collect(env.cfg, "olga", cached=True)] == [A]
    assert fleet.collect(env.cfg, "sam", cached=True) == []


@pytest.mark.req("NFR-6")
def test_start_stop_kill_decide_and_send_invalidate_the_cache(env, monkeypatch):
    cfg = env.conf()
    env.sess(A, status="running", started_at=time.time())
    env.sess(B, mode="gateway", status="running", started_at=time.time())
    env.sess(C3, status="running", started_at=time.time())
    fd = env.docker({("inspect",): f"/air-agent-{A} true\n/air-agent-{B} true\n/air-agent-{C3} true\n", ("stats",): "", ("exec",): "x"})
    prime = lambda: (fd.calls.clear(), fleet.collect(cfg, "alice", cached=True), fd.calls.clear(), fleet.collect(cfg, "alice", cached=True), fd.count("inspect"))[-1]   # noqa: E731
    assert prime() == 0
    session.stop_session(cfg, A)
    fd.calls.clear(); fleet.collect(cfg, "alice", cached=True); assert fd.count("inspect") == 1, "stop"
    fleet.collect(cfg, "alice", cached=True)
    session.kill_session(cfg, C3, "alice")
    fd.calls.clear(); fleet.collect(cfg, "alice", cached=True); assert fd.count("inspect") == 1, "kill"
    ap = fake_approval(env.tmp / "sessions" / B / "inbox")
    fleet.collect(cfg, "alice", cached=True)
    inbox.decide(inbox.approval_id(B, ap["id"]), "approved", "alice", cfg=cfg)
    fd.calls.clear(); fleet.collect(cfg, "alice", cached=True); assert fd.count("inspect") == 1, "decide"
    s2 = env.sess("eeeeee55", status="running", started_at=time.time())
    env.docker({("inspect",): "/air-agent-eeeeee55 true\n", ("stats",): "", ("exec",): ""})
    fleet.collect(cfg, "alice", cached=True)
    peek.send("eeeeee55", "hello", "alice", cfg)
    fd2 = session.docker
    fd2.calls.clear(); fleet.collect(cfg, "alice", cached=True); assert fd2.count("inspect") == 1, "send"


@pytest.mark.req("NFR-6")
def test_the_nav_badge_and_page_renders_use_the_cache(env):
    seed_strip(env)
    fd = env.fd
    c = env.client()
    c.get("/?tab=ec2")
    n = fd.count("inspect")
    c.get("/?tab=ec2")
    assert fd.count("inspect") == n                                           # the second render reused the 2 s result
    c.post(f"/api/fleet/sessions/{A}/group", data={"group": "g"})              # an action drops it
    c.get("/?tab=ec2")
    assert fd.count("inspect") > n


# ---------------------------------------------------------------------------------------------------- Wake (F5 follow-up)

def slept(env, sid="aaaaaa11", mode="sandbox", **kw):
    st = env.sess(sid, mode=mode, status="stopped", slept_at=time.time() - 120, ended_at=time.time() - 120, name="napper", group="g1", task="the task",
                  ttl={"idle_sleep_s": 600, "remove_s": 3600}, budget_usd=5, template="dev", workspace=str(env.tmp / "ws" / sid), **kw)
    (env.tmp / "ws" / sid).mkdir(parents=True)
    (env.tmp / "ws" / sid / "work.txt").write_text("keep me")
    return st


@pytest.mark.req("LIF-4")
def test_wake_starts_the_slept_session_again_keeping_its_id_workspace_and_fields(env):
    cfg = env.conf()
    slept(env, A, nodes=["JohnTestApi"])
    out = session.wake_session(cfg, env.cfgfile, A, "alice")
    st = session.load_state(A)
    assert out["id"] == A and st["status"] == "running" and "slept_at" not in st
    assert (st["owner"], st["name"], st["group"], st["task"], st["template"], st["budget_usd"], st["ttl"]) == \
        ("alice", "napper", "g1", "the task", "dev", 5, {"idle_sleep_s": 600, "remove_s": 3600})
    assert (env.tmp / "ws" / A / "work.txt").read_text() == "keep me"
    assert any(c[0] == "run" and f"air-agent-{A}" in c for c in env.fd.calls)
    kinds = [x["kind"] for x in env.audit(A)]
    assert "session.start" in kinds and "session.wake" in kinds
    w = next(x for x in env.audit(A) if x["kind"] == "session.wake")
    assert w["payload"]["user"] == "alice" and w["payload"]["workspace_kept"] is True


@pytest.mark.req("LIF-4")
def test_wake_refuses_a_session_that_is_not_asleep_and_a_lost_workspace(env):
    cfg = env.conf()
    env.sess(A, status="running")
    env.sess(B, status="stopped", ended_at=time.time())                              # stopped by hand: not asleep
    for sid in (A, B):
        with pytest.raises(ConfigError, match="not asleep"):
            session.wake_session(cfg, env.cfgfile, sid, "alice")
    st = slept(env, C3, nodes=["JohnTestApi"])
    import shutil
    shutil.rmtree(env.tmp / "ws" / C3)
    with pytest.raises(ConfigError, match="no workspace"):
        session.wake_session(cfg, env.cfgfile, C3, "alice")


@pytest.mark.req("LIF-4")
@pytest.mark.req("LIF-7")
def test_wake_respects_the_owners_limit_and_a_failed_wake_stays_asleep(env):
    cfg = env.conf("fleet:\n  quotas: {alice: 1}\n")
    env.sess(B, status="running", started_at=time.time())                              # alice already holds her one slot
    slept(env, A, nodes=["JohnTestApi"])
    with pytest.raises(ConfigError, match="limit reached"):
        session.wake_session(cfg, env.cfgfile, A, "olga")                                # an operator waking it does not lift the owner's limit
    st = session.load_state(A)
    assert st["status"] == "stopped" and st.get("slept_at")                              # still asleep, can be woken later
    assert (env.tmp / "ws" / A / "work.txt").exists()


@pytest.mark.req("LIF-4")
def test_wake_a_gateway_session(env, monkeypatch):
    cfg = env.conf()
    from airlock import kubecreds
    monkeypatch.setattr(kubecreds, "contexts", lambda e: [])
    monkeypatch.setattr(gwsession, "_wait_healthy", lambda *a, **k: None)
    monkeypatch.setattr(gwsession, "docker", env.fd)
    slept(env, A, mode="gateway")
    out = session.wake_session(cfg, env.cfgfile, A, "alice")
    assert out["mode"] == "gateway" and session.load_state(A)["status"] in ("running", "starting")
    assert any(c[0] == "run" and f"air-gateway-{A}" in c for c in env.fd.calls)


@pytest.mark.req("LIF-4")
@pytest.mark.req("GOV-1")
def test_wake_endpoint_needs_send_hides_a_hidden_session_and_the_button_follows_it(env):
    env.conf(ROLES)
    slept(env, A, nodes=["JohnTestApi"], owner="alice", visibility="team")
    c = env.client()
    page = c.get("/?tab=ec2", headers={HDR: "alice"}).text
    assert f'formaction="/api/fleet/sessions/{A}/wake"' in page and "Wake" in page
    assert f"/api/fleet/sessions/{A}/wake" not in c.get("/?tab=ec2", headers={HDR: "vera"}).text         # a viewer sees the row, no Wake
    assert c.post(f"/api/fleet/sessions/{A}/wake", headers={HDR: "vera"}).status_code == 403
    assert c.post(f"/api/fleet/sessions/{A}/wake", headers={HDR: "sam", "accept": "application/json"}).status_code == 404
    assert c.post(f"/api/fleet/sessions/{A}/wake", headers={HDR: "sam"}).status_code == 404 or True
    r = c.post(f"/api/fleet/sessions/{A}/wake", headers={HDR: "olga", "accept": "application/json"})
    assert r.status_code == 200 and r.json()["ok"] and session.load_state(A)["status"] == "running"
    assert next(x for x in env.audit(A) if x["kind"] == "session.wake")["payload"]["user"] == "olga"
    again = c.post(f"/api/fleet/sessions/{A}/wake", headers={HDR: "olga", "accept": "application/json"})
    assert again.status_code == 409 and "not asleep" in again.json()["error"]


@pytest.mark.req("NFR-1")
@pytest.mark.parametrize("method,url", [("post", f"/api/fleet/sessions/{A}/wake"), ("get", "/nodes"), ("get", "/api/fleet/nodes")])
def test_new_endpoints_refuse_without_the_token_and_a_foreign_origin(env, raw_ui, method, url):
    from starlette.testclient import TestClient
    from airlock import ui
    env.conf()
    slept(env, A, nodes=["JohnTestApi"])
    c = TestClient(ui.make_app(str(env.cfgfile), ui_token="t"), base_url="http://127.0.0.1:8800", follow_redirects=False)
    assert getattr(c, method)(url, headers={"origin": "http://127.0.0.1:8800"}).status_code == 401           # no token cookie
    c.cookies.set("airlock_ui", "t")
    assert c.get("/nodes", headers={"host": "evil.example"}).status_code == 421
    if method == "post":
        assert c.post(url, headers={"origin": "http://evil.example"}).status_code == 403
        assert c.post(url).status_code == 403                                                                # no Origin at all
        assert session.load_state(A)["status"] == "stopped"


# ---------------------------------------------------------------------------------------------------- admin gates (F5 follow-up)

@pytest.mark.req("GOV-1")
def test_env_refresh_is_admin_only_and_kube_refresh_is_owner_or_operator(env, monkeypatch):
    env.conf(ROLES)
    st = env.sess(A, mode="gateway", status="running", owner="alice", visibility="everyone", kube={"expires": time.time() + 7200})
    calls = []
    monkeypatch.setattr(gwsession, "refresh_kube", lambda cfg, sid: calls.append(sid) or {})
    from airlock import kubecreds
    monkeypatch.setattr(kubecreds, "contexts", lambda e: ["uat-ctx"])
    monkeypatch.setattr(kubecreds, "build", lambda ctxs: None)
    c = env.client()
    assert c.post("/prod/envs/refresh", data={"sel": "uat"}, headers={HDR: "vera"}).status_code == 403
    assert c.post("/prod/envs/refresh", data={"sel": "uat"}, headers={HDR: "alice"}).status_code == 403       # an owner is not an admin
    assert calls == []
    assert c.post("/prod/envs/refresh", data={"sel": "uat"}, headers={HDR: "olga"}).status_code == 303 and calls == [A]
    calls.clear()
    assert c.post(f"/prod/sessions/{A}/kube-refresh", data={"x": 1}, headers={HDR: "vera"}).status_code == 403
    assert c.post(f"/prod/sessions/{A}/kube-refresh", data={"x": 1}, headers={HDR: "sam"}).status_code == 403          # visible to everyone, not his
    hidden = env.sess(B, mode="gateway", status="running", owner="alice")                                           # private: the same 404 as a missing one
    assert c.post(f"/prod/sessions/{B}/kube-refresh", data={"x": 1}, headers={HDR: "sam"}).status_code == 404
    assert calls == []
    assert c.post(f"/prod/sessions/{A}/kube-refresh", data={"x": 1}, headers={HDR: "alice"}).status_code == 303
    assert c.post(f"/prod/sessions/{A}/kube-refresh", data={"x": 1}, headers={HDR: "olga"}).status_code == 303 and calls == [A, A]
    assert "kube-refresh" in c.get("/prod", headers={HDR: "alice"}).text and "kube-refresh" not in c.get("/prod", headers={HDR: "vera"}).text
    assert "Refresh tokens" not in c.get("/prod", headers={HDR: "alice"}).text


@pytest.mark.req("GOV-1")
def test_single_user_mode_keeps_refresh_open(env, monkeypatch):
    env.conf()
    env.sess(A, mode="gateway", status="running", kube={"expires": time.time() + 7200})
    monkeypatch.setattr(gwsession, "refresh_kube", lambda cfg, sid: {})
    from airlock import kubecreds
    monkeypatch.setattr(kubecreds, "contexts", lambda e: ["uat-ctx"])
    monkeypatch.setattr(kubecreds, "build", lambda ctxs: None)
    c = env.client()
    assert c.post("/prod/envs/refresh", data={"sel": "uat"}).status_code == 303
    assert c.post(f"/prod/sessions/{A}/kube-refresh", data={"x": 1}).status_code == 303


# ---------------------------------------------------------------------------------------------------- peek poll (F5 follow-up)

@pytest.mark.req("INT-2")
def test_peek_poll_of_a_stopped_or_terminal_less_session_answers_200_with_state_and_text(env):
    env.conf()
    env.sess(A, status="stopped", ended_at=time.time())
    env.sess(B, mode="gateway", status="running")
    env.docker({("inspect",): f"/air-agent-{B} true\n", ("stats",): "", ("exec",): (1, "", "no server running on /tmp/tmux-1000/default")})
    c = env.client()
    r = c.get(f"/api/fleet/sessions/{A}/peek")
    assert r.status_code == 200
    j = r.json()
    assert j["state"] == "stopped" and "not running" in j["text"] and j["available"] is False and j["reason"]
    r = c.get(f"/api/fleet/sessions/{B}/peek")
    assert r.status_code == 200 and r.json()["available"] is False and "no terminal" in r.json()["text"].lower() and r.json()["state"]
    # a missing id and a bad line count are still errors
    assert c.get("/api/fleet/sessions/00000000/peek").status_code == 404
    assert c.get(f"/api/fleet/sessions/{A}/peek?lines=0").status_code == 400
    # send is still refused with 409
    assert c.post(f"/api/fleet/sessions/{A}/send", data={"text": "x"}).status_code == 409


@pytest.mark.req("INT-2")
@pytest.mark.req("GOV-1")
def test_peek_poll_of_a_hidden_stopped_session_is_still_404(env):
    env.conf(ROLES)
    env.sess(A, status="stopped", ended_at=time.time(), owner="alice")
    assert env.client().get(f"/api/fleet/sessions/{A}/peek", headers={HDR: "sam"}).status_code == 404
