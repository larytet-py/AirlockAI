"""Fleet F8: changes, collisions, gate (docs/fleet/FLEET_TESTPLAN.md T-F8-*)."""
import json
import re
import subprocess
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from airlock import audit, changes as CH, cli, fleet, gwsession, inbox, session, ui
from airlock import config as C
from airlock import peek as P
from airlock.config import ConfigError, register_secret
from fleet_helpers import SECRET, FakeClock, GitDocker, fake_session

A, B, X, G = "aaaaaa11", "bbbbbb22", "cccccc33", "dddddd44"
ROOT = Path(__file__).resolve().parent.parent
BASE = """version: 1
nodes:
  - {name: JohnTestApi, host: 10.0.1.11}
templates:
  dev:
    harness: claude
    image: agent:dev
    egress: model
    gate:
      tests: "pytest -q"
      lint: "ruff check ."
      timeout_s: 60
  plain:
    harness: claude
    image: agent:dev
    egress: model
"""
ROLES = "fleet:\n  user_header: X-Remote-User\n  default_visibility: private\n  users: {olga: operator, vera: viewer}\n"
HDR = "X-Remote-User"
NS = "2\t1\tsrc/a.py\0-\t-\timg/logo.png\0"


def repo(numstat=NS, untracked="", origin="https://example.test/team/app.git", **kw):
    return {"numstat": numstat, "untracked": untracked, "origin": origin, **kw}


@pytest.fixture
def env(tmp_path, monkeypatch):
    for mod in (session, gwsession):
        monkeypatch.setattr(mod, "SESSIONS", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()
    monkeypatch.setattr(C, "EXTRA_SECRETS", set())
    monkeypatch.setenv("AIRLOCK_USER", "alice")
    CH.clear_cache()
    fleet.invalidate()
    cfgfile = tmp_path / "airlock.yaml"
    cfgfile.write_text(BASE)
    e = type("Env", (), {})()
    e.tmp, e.cfgfile = tmp_path, cfgfile
    e.cfg = lambda: C.load_config(str(cfgfile))

    def docker(repos=None, gate=None):
        fd = GitDocker(repos, gate)
        monkeypatch.setattr(session, "docker", fd)
        return fd
    e.docker = docker
    e.conf = lambda extra="": (cfgfile.write_text(BASE + extra), CH.clear_cache(), fleet.invalidate())
    e.client = lambda: TestClient(ui.make_app(str(cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=False,
                                  headers={"origin": "http://127.0.0.1:8800"})
    e.sess = lambda sid, **kw: fake_session(tmp_path, sid, "sandbox", owner=kw.pop("owner", "alice"), template=kw.pop("template", "dev"),
                                            sources=kw.pop("sources", []), **kw)
    e.audit = lambda sid: [json.loads(x) for x in (audit.HOME / "audit" / f"{sid}.jsonl").read_text().splitlines()] \
        if (audit.HOME / "audit" / f"{sid}.jsonl").exists() else []
    docker()
    return e


# ------------------------------------------------------------------ T-F8-1: numstat parsing

@pytest.mark.req("CHG-1")
def test_numstat_parser_normal_rename_binary_empty_and_non_git():
    z = "3\t1\tsrc/a.py\x00-\t-\timg/logo.png\x005\t0\t\x00old name.txt\x00new name.txt\x00"
    assert CH.parse_numstat(z) == [
        {"path": "src/a.py", "old": None, "added": 3, "removed": 1, "binary": False},
        {"path": "img/logo.png", "old": None, "added": None, "removed": None, "binary": True},
        {"path": "new name.txt", "old": "old name.txt", "added": 5, "removed": 0, "binary": False}]
    text = "3\t1\ta.py\n-\t-\tlogo.png\n0\t0\told.txt => new.txt\n2\t2\tdir/{a => b}/f.py\n1\t0\t{ => sub}/g.py\n"
    got = CH.parse_numstat(text)
    assert [(f["old"], f["path"]) for f in got] == [(None, "a.py"), (None, "logo.png"), ("old.txt", "new.txt"), ("dir/a/f.py", "dir/b/f.py"),
                                                    ("g.py", "sub/g.py")]
    assert got[1]["binary"] and got[1]["added"] is None
    assert CH.parse_numstat("") == [] and CH.parse_numstat("\0") == []
    assert CH.parse_numstat("garbage line\nnot\tnumbers\there\n") == []          # never an error


@pytest.mark.req("CHG-1")
def test_non_git_workspace_has_no_changes_and_no_error(env):
    env.sess(A)
    env.docker({A: {}})                                  # find finds no repository
    r = CH.changes(A)
    assert r["repos"] == [] and r["totals"] == {"files": 0, "added": 0, "removed": 0, "repos": 0}
    env.docker({A: {"/workspace": {"notgit": True}}})    # a known path that is not a repository is skipped, not an error
    CH.clear_cache()
    assert CH.changes(A)["repos"] == []


# ------------------------------------------------------------------ T-F8-2: untracked, escaping, argv, cache, redaction

@pytest.mark.req("CHG-1")
@pytest.mark.req("NFR-5")
def test_untracked_files_are_listed_and_hostile_names_are_cleaned(env):
    env.sess(A)
    evil = '<img src=x onerror=1>.py'
    env.docker({A: {"/workspace": repo(untracked=f"new.txt\0{evil}\0line\nbreak \x1b[31mred\x1b[0m\0")}})
    r = CH.changes(A)
    files = {f["path"]: f for f in r["repos"][0]["files"]}
    assert files["new.txt"]["status"] == "?" and files["new.txt"]["added"] is None
    assert evil in files                                  # kept as text; the UI inserts it with textContent and escapes it in the CLI
    assert "line?break red" in files                      # a newline or an escape sequence cannot fake a second row or recolour a terminal
    assert not any("\n" in p or "\x1b" in p for p in files)
    c = env.client()
    page = c.get(f"/sessions/{A}/peek").text
    assert "<img" not in page and evil not in page        # the page carries no file names at all; they come from the JSON through textContent
    j = c.get(f"/api/fleet/sessions/{A}/changes").json()
    assert evil in json.dumps(j) and j["totals"]["files"] == 5


@pytest.mark.req("CHG-1")
@pytest.mark.req("NFR-3")
def test_file_names_and_origin_are_redacted_and_credentials_are_dropped(env):
    register_secret(SECRET)
    env.sess(A)
    env.docker({A: {"/workspace": repo(numstat=f"1\t1\tkeys/{SECRET}.pem\0", origin=f"https://bob:{SECRET}@Example.test/Team/App.git")}})
    r = CH.changes(A)
    blob = json.dumps(r)
    assert SECRET not in blob and "bob" not in r["repos"][0]["origin"] and r["repos"][0]["origin"] == "https://example.test/team/app"


@pytest.mark.req("CHG-1")
@pytest.mark.req("NFR-2")
def test_git_runs_in_the_container_only_with_hooks_off_and_system_config_ignored(env, monkeypatch):
    env.sess(A)
    fd = env.docker({A: {"/workspace": repo()}})
    boom = lambda *a, **k: (_ for _ in ()).throw(AssertionError("a host process was started"))    # noqa: E731
    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    CH.changes(A)
    assert fd.calls and all(c[0] == "exec" and f"air-agent-{A}" in c for c in fd.calls)
    git = [c for c in fd.calls if "git" in c]
    assert git
    for c in git:
        assert "GIT_CONFIG_NOSYSTEM=1" in c and "core.hooksPath=/dev/null" in c and "core.fsmonitor=false" in c
        assert c.index(f"air-agent-{A}") < c.index("git")            # docker options first, then the container, then git
    diff = next(c for c in git if "diff" in c)
    assert all(x in diff for x in ("--numstat", "-z", "-M", "--no-ext-diff", "--no-textconv", "HEAD"))
    assert "-C" in diff and diff[diff.index("-C") + 1] == "/workspace"


@pytest.mark.req("CHG-1")
def test_a_repository_without_a_first_commit_falls_back_to_the_index(env):
    env.sess(A)
    env.docker({A: {"/workspace": repo(nohead=True)}})
    assert [f["path"] for f in CH.changes(A)["repos"][0]["files"]] == ["img/logo.png", "src/a.py"]


@pytest.mark.req("CHG-1")
def test_changes_are_cached_for_five_seconds_and_paths_outside_the_roots_are_ignored(env):
    env.sess(A)
    fd = env.docker({A: {"/workspace": repo(), "/etc": repo(), "/src/../x": repo()}})
    with FakeClock() as clock:
        CH.changes(A)
        n = len(fd.calls)
        CH.changes(A)
        assert len(fd.calls) == n                                       # cached
        clock.advance(5.5)
        CH.changes(A)
        assert len(fd.calls) > n                                        # expired
    assert [r["path"] for r in CH.changes(A, cached=False)["repos"]] == ["/workspace"]     # /etc and /src/.. never reach git


@pytest.mark.req("CHG-1")
def test_a_stopped_session_has_no_changes_and_a_broken_container_is_reported(env):
    env.sess(A, status="stopped")
    with pytest.raises(P.Unavailable):
        CH.changes(A)
    j = env.client().get(f"/api/fleet/sessions/{A}/changes")
    assert j.status_code == 200 and j.json()["available"] is False and "not running" in j.json()["reason"]
    env.sess(B)
    fd = env.docker({})
    fd.fail[(B, "find")] = (1, "", "Error response from daemon: No such container: air-agent-bbbbbb22")
    assert env.client().get(f"/api/fleet/sessions/{B}/changes").json()["available"] is False


@pytest.mark.req("CHG-1")
def test_file_list_is_capped(env):
    env.sess(A)
    big = "".join(f"1\t0\tf{i:04d}.py\0" for i in range(CH.MAX_FILES + 40))
    env.docker({A: {"/workspace": repo(numstat=big)}})
    r = CH.changes(A)["repos"][0]
    assert len(r["files"]) == CH.MAX_FILES and r["more"] == 40


# ------------------------------------------------------------------ T-F8-3: collisions

def results(**per):
    """{sid: changes()-shaped result} from {sid: [(repo path, [keys], [files])]}"""
    return {sid: {"repos": [{"path": p, "keys": k, "files": [{"path": f, "old": None} for f in fs]} for p, k, fs in repos]} for sid, repos in per.items()}


@pytest.mark.req("CHG-2")
@pytest.mark.parametrize("name,res,expect", [
    ("same origin, one shared file", {A: [("/workspace", ["origin:o1"], ["a.py", "b.py"])], B: [("/src/app", ["origin:o1"], ["b.py", "c.py"])]},
     {A: [("b.py", B)], B: [("b.py", A)]}),
    ("same source folder", {A: [("/src/app", ["src:s1"], ["x"])], B: [("/src/app", ["src:s1"], ["x"])]}, {A: [("x", B)], B: [("x", A)]}),
    ("different repositories", {A: [("/src/a", ["origin:o1"], ["x"])], B: [("/src/b", ["origin:o2"], ["x"])]}, {}),
    ("same repository, disjoint files", {A: [("/src/a", ["origin:o1"], ["x"])], B: [("/src/a", ["origin:o1"], ["y"])]}, {}),
    ("no key at all", {A: [("/workspace", [], ["x"])], B: [("/workspace", [], ["x"])]}, {}),
    ("a rename touches the old name", {A: [("/w", ["origin:o"], ["new"])], B: [("/w", ["origin:o"], ["old"])]}, {}),
    ("three sessions", {A: [("/w", ["origin:o"], ["x"])], B: [("/w", ["origin:o"], ["x"])], X: [("/w", ["origin:o"], ["x"])]},
     {A: [("x", B), ("x", X)], B: [("x", A), ("x", X)], X: [("x", A), ("x", B)]}),
    ("a stopped peer is not in the results", {A: [("/w", ["origin:o"], ["x"])]}, {}),
])
def test_collision_detection_table(name, res, expect):
    got = {sid: [(c["file"], c["peer"]) for c in lst] for sid, lst in CH.find_collisions(results(**res)).items()}
    assert got == expect, name


@pytest.mark.req("CHG-2")
def test_a_rename_collides_with_the_old_name_of_a_peer():
    r = results(**{A: [("/w", ["origin:o"], ["new"])], B: [("/w", ["origin:o"], ["old"])]})
    r[A]["repos"][0]["files"][0]["old"] = "old"
    assert [c["file"] for c in CH.find_collisions(r)[B]] == ["old"]


def warm(c, url, **kw):
    """A page or poll answers from the last background sample (empty the first time); wait for the refresh, then ask again."""
    c.get(url, **kw)
    fleet.bg_wait()
    fleet.invalidate()
    return c.get(url, **kw)


def two_sessions(env, **b):
    env.sess(A, name="first")
    env.sess(B, name="second", **b)
    return env.docker({A: {"/workspace": repo(numstat="1\t1\tsrc/a.py\0")}, B: {"/src/app": repo(numstat="4\t0\tsrc/a.py\0")}})


@pytest.mark.req("CHG-2")
@pytest.mark.req("FLT-9")
def test_both_rows_are_flagged_naming_file_and_peer_and_the_strip_counts_them(env):
    two_sessions(env)
    env.sess(X)                                           # a third live session with no changes
    rows = {r.id: r for r in fleet.collect(env.cfg(), "alice", overlaps=True)}
    assert "overlap" in rows[A].flags and "overlap" in rows[B].flags and "overlap" not in rows[X].flags
    assert rows[A].overlaps == [{"file": "src/a.py", "repo": "/workspace", "peer": B, "label": B}]
    assert rows[B].overlaps[0]["peer"] == A
    snap = fleet.summary(list(rows.values()))
    assert snap["overlapping"] == 2 == fleet.strip(env.cfg(), "alice", list(rows.values()))["overlapping"]
    assert fleet.collect(env.cfg(), "alice")[0].overlaps == []            # off unless asked: no docker call for the plain collect
    api = warm(env.client(), "/api/fleet").json()
    assert api["summary"]["overlapping"] == 2 and "overlap" in next(r for r in api["rows"] if r["id"] == A)["flags"]
    page = warm(env.client(), "/?tab=ec2").text
    assert re.search(r"overlapping <b>2</b>", page) and "src/a.py is also changed by " + B in page


@pytest.mark.req("CHG-2")
@pytest.mark.req("FLT-9")
def test_overlap_filter_keeps_only_flagged_rows(env):
    two_sessions(env)
    env.sess(X, name="loner")
    page = warm(env.client(), "/?tab=ec2&state=overlapping").text
    assert "second" in page and "first" in page and "loner" not in page


@pytest.mark.req("CHG-2")
def test_a_stopped_or_gateway_peer_is_not_a_collision_and_one_live_session_costs_no_docker_call(env):
    fd = two_sessions(env)
    s = session.load_state(B)
    s["status"] = "stopped"
    session.save_state(s)
    rows = fleet.collect(env.cfg(), "alice", overlaps=True)
    assert all("overlap" not in r.flags for r in rows)
    assert not fd.execs                                   # fewer than two live sessions: nothing to compare, nothing run
    s["status"] = "running"                               # running again, but its container is gone
    session.save_state(s)
    CH.clear_cache()
    fd2 = env.docker({A: {"/workspace": repo(numstat="1\t1\tsrc/a.py\0")}, B: {"/src/app": repo(numstat="4\t0\tsrc/a.py\0")}})
    fd2.down.add(B)
    rows = fleet.collect(env.cfg(), "alice", overlaps=True)
    assert next(r for r in rows if r.id == B).state == "stopped" and all("overlap" not in r.flags for r in rows)


@pytest.mark.req("CHG-2")
@pytest.mark.req("GOV-1")
def test_a_user_never_learns_a_hidden_sessions_id_or_owner_through_a_collision(env):
    env.conf(ROLES)
    env.sess(A, owner="alice", name="mine")
    env.sess(B, owner="bob", name="bobs-secret")             # private (the default): alice may not see it
    env.docker({A: {"/workspace": repo(numstat="1\t1\tsrc/a.py\0")}, B: {"/workspace": repo(numstat="1\t1\tsrc/a.py\0")}})
    c = env.client()
    j = c.get(f"/api/fleet/sessions/{A}/changes", headers={HDR: "alice"}).json()
    assert j["collisions"] == [{"file": "src/a.py", "repo": "/workspace", "peer": "", "label": "another session", "can_pause": False}]
    assert B not in json.dumps(j) and "bob" not in json.dumps(j)
    fl = warm(c, "/api/fleet", headers={HDR: "alice"}).text
    page = warm(c, "/?tab=ec2", headers={HDR: "alice"}).text
    for blob in (fl, page):
        assert B not in blob and "bobs-secret" not in blob and "bob" not in blob.replace("bobs", "")
    assert "src/a.py is also changed by another session" in page
    assert c.post(f"/api/fleet/sessions/{B}/pause", headers={HDR: "alice"}).status_code == 404     # the id is unknown to alice
    # the owner and an operator see the peer by id
    assert c.get(f"/api/fleet/sessions/{B}/changes", headers={HDR: "bob"}).json()["collisions"][0]["label"] == "another session"
    op = c.get(f"/api/fleet/sessions/{B}/changes", headers={HDR: "olga"}).json()["collisions"][0]
    assert op["peer"] == A and op["label"] == A and op["can_pause"] is True


# ------------------------------------------------------------------ T-F8-4: pause

@pytest.mark.req("CHG-2")
def test_pause_sets_the_peer_flag_notifies_its_owner_and_stops_nothing(env):
    fd = two_sessions(env)
    c = env.client()
    r = c.post(f"/api/fleet/sessions/{B}/pause", data={"by": A})
    assert r.status_code == 200 and r.json()["paused"] is True
    st = session.load_state(B)
    assert st["paused"] is True and st["paused_by"] == "alice" and st["status"] == "running" and st["paused_for"] == A
    assert "src/a.py" in st["paused_reason"]
    assert session.load_state(A).get("paused") is None
    assert not fd.stopped and not any(c_[0] in ("stop", "rm", "kill") for c_ in fd.calls)         # nothing stopped or removed
    assert not any("send-keys" in c_ for c_ in fd.calls)                                           # nothing typed into the session
    row = next(r for r in fleet.collect(env.cfg(), "alice") if r.id == B)
    assert row.paused and "paused" in row.flags and row.state != "stopped"
    assert "paused" in c.get("/?tab=ec2").text
    rec = [x for x in env.audit(B) if x["kind"] == "session.pause"]
    assert rec and rec[0]["payload"]["user"] == "alice" and rec[0]["payload"]["by"] == A
    items = [i for i in inbox.items(env.cfg(), "alice") if i.kind == "paused"]
    assert [(i.id, i.session, i.owner) for i in items] == [(f"paused:{B}", B, "alice")]
    assert inbox.snapshot(env.cfg(), "alice")["by_kind"]["paused"] == 1 and inbox.count(env.cfg(), "alice") == 1
    page = c.get("/inbox").text
    assert "Paused" in page and "Resume" in page and f"/sessions/{B}/peek#changes" in page
    assert c.post(f"/api/fleet/sessions/{B}/pause").json()["already"] is True                      # twice is harmless
    out = c.post(f"/api/fleet/inbox/paused:{B}/decide", data={"decision": "resume"})
    assert out.status_code == 200 and "paused" not in session.load_state(B)
    assert not [i for i in inbox.items(env.cfg(), "alice") if i.kind == "paused"]
    assert c.post(f"/api/fleet/inbox/paused:{B}/decide", data={"decision": "resume"}).status_code == 404    # already resumed
    assert any(x["kind"] == "inbox.decide" and x["payload"]["decision"] == "resume" for x in env.audit(B))


@pytest.mark.req("CHG-2")
@pytest.mark.req("GOV-1")
def test_pause_needs_the_send_action_and_only_the_owner_sees_the_inbox_item(env):
    env.conf(ROLES + "")
    env.sess(A, owner="alice", visibility="everyone")
    env.sess(B, owner="bob", visibility="everyone", name="b")
    env.docker({A: {"/workspace": repo(numstat="1\t1\tf\0")}, B: {"/workspace": repo(numstat="1\t1\tf\0")}})
    c = env.client()
    for who, code in (("vera", 403), ("carol", 403), ("alice", 403)):          # viewer, stranger and another owner may look, not pause
        r = c.post(f"/api/fleet/sessions/{B}/pause", headers={HDR: who})
        assert r.status_code == code and "may not send" in r.json()["error"], who
    assert session.load_state(B).get("paused") is None
    j = c.get(f"/api/fleet/sessions/{A}/changes", headers={HDR: "alice"}).json()
    assert j["collisions"][0]["peer"] == B and j["collisions"][0]["can_pause"] is False        # no button for a peer she cannot act on
    assert c.post(f"/api/fleet/sessions/{B}/pause", headers={HDR: "olga"}).status_code == 200  # an operator may
    assert [i.id for i in inbox.items(env.cfg(), "bob") if i.kind == "paused"] == [f"paused:{B}"]
    assert not [i for i in inbox.items(env.cfg(), "alice") if i.kind == "paused"]
    assert c.post(f"/api/fleet/inbox/paused:{B}/decide", data={"decision": "resume"}, headers={HDR: "alice"}).status_code in (403, 404)
    assert c.post(f"/api/fleet/sessions/{B}/pause", headers={HDR: "olga"}).status_code == 200
    assert c.post(f"/api/fleet/inbox/paused:{B}/decide", data={"decision": "resume"}, headers={HDR: "bob"}).status_code == 200


# ------------------------------------------------------------------ T-F8-5: gate

def gate_env(env, gate=None, hang=(), **kw):
    env.sess(A, **kw)
    fd = env.docker({A: {"/workspace": repo(), "/src/app": repo(numstat="1\t1\tx.py\0")}}, {A: gate or {}})
    fd.hang |= set(hang)
    return fd


@pytest.mark.req("CHG-3")
def test_gate_runs_each_command_via_sh_c_in_the_container_and_records_pass_fail_and_not_run(env):
    register_secret(SECRET)
    fd = gate_env(env, {"pytest -q": (0, "3 passed\n", ""), "ruff check .": (1, f"f.py:1: E1 token {SECRET}\n\x1b[31mbad\x1b[0m\n", "")})
    out = CH.gate_run(env.cfg(), A, "alice")
    assert out["results"]["tests"]["status"] == "pass" and out["results"]["tests"]["exit"] == 0
    assert out["results"]["lint"]["status"] == "fail" and out["results"]["lint"]["exit"] == 1
    assert out["results"]["types"]["status"] == "not run"                       # the template has no `types` command
    assert SECRET not in json.dumps(out) and "\x1b" not in out["results"]["lint"]["tail"] and "bad" in out["results"]["lint"]["tail"]
    assert "\n" in out["results"]["lint"]["tail"]
    # argv: one `sh -c <command>`; the command is a single element, run in the changed repository
    assert [c[-3:] for c in fd.gate_calls] == [("sh", "-c", "pytest -q"), ("sh", "-c", "ruff check .")]
    assert all(c[:4] == ("timeout", "-k", "10", "60") for c in fd.gate_calls)
    runs = [c for c in fd.calls if "timeout" in c]
    assert all(c[0] == "exec" and f"air-agent-{A}" in c for c in runs)
    assert all(e[2] in ("/workspace", "/src/app") and e[2] for e in fd.execs if e[1][:1] == ("timeout",))
    # recorded in the session state and in the audit with the user, without any output
    st = session.load_state(A)
    assert st["gate"]["by"] == "alice" and st["gate"]["results"]["tests"]["status"] == "pass"
    assert SECRET not in json.dumps(st)
    rec = [x for x in env.audit(A) if x["kind"] == "session.gate"][0]
    assert rec["payload"]["user"] == "alice" and rec["payload"]["results"] == {"tests": "pass", "lint": "fail", "types": "not run"}
    assert "passed" not in json.dumps(rec)
    c = env.client()
    j = c.get(f"/api/fleet/sessions/{A}/changes").json()
    assert j["gate"]["defined"] == ["tests", "lint"] and j["gate"]["results"]["lint"]["status"] == "fail"


@pytest.mark.req("CHG-3")
def test_gate_timeout_is_recorded_and_a_hostile_command_text_stays_one_argument(env):
    cmd = 'echo "$(rm -rf /)"; true # `x`'
    env.conf(BASE.split("templates:")[0] and "")
    cfg = BASE.replace('tests: "pytest -q"', "tests: 'echo \"$(rm -rf /)\"; true # `x`'")
    env.cfgfile.write_text(cfg)
    fd = gate_env(env, hang={cmd})
    out = CH.gate_run(env.cfg(), A, "alice")
    assert out["results"]["tests"]["status"] == "timeout" and out["results"]["tests"]["exit"] == 124
    assert fd.gate_calls[0] == ("timeout", "-k", "10", "60", "sh", "-c", cmd)
    # a docker-side timeout (the client gave up) is a timeout too
    assert CH.gate_run(env.cfg(), A, "alice")["results"]["tests"]["status"] == "timeout"


@pytest.mark.req("CHG-3")
def test_gate_refusals_no_gate_not_running_viewer_hidden_and_a_second_run(env):
    env.conf(ROLES)
    env.sess(A, template="plain", visibility="everyone")
    env.sess(B, visibility="everyone")
    env.sess(X, status="stopped", visibility="everyone")
    env.sess(G, owner="bob")
    env.docker({B: {"/workspace": repo()}}, {B: {}})
    cfg = env.cfg()
    with pytest.raises(ConfigError, match="no gate is defined"):
        CH.gate_run(cfg, A, "alice")
    with pytest.raises(ConfigError, match="not running"):
        CH.gate_run(cfg, X, "alice")
    with pytest.raises(fleet.AccessError) as ex:
        CH.gate_run(cfg, B, "vera")
    assert ex.value.status == 403
    with pytest.raises(fleet.AccessError) as ex:
        CH.gate_run(cfg, G, "alice")                           # a private session of bob
    assert ex.value.status == 404
    c = env.client()
    assert c.post(f"/api/fleet/sessions/{A}/gate/run", headers={HDR: "alice"}).status_code == 400
    assert c.post(f"/api/fleet/sessions/{B}/gate/run", headers={HDR: "vera"}).status_code == 403
    assert c.post(f"/api/fleet/sessions/{G}/gate/run", headers={HDR: "alice"}).status_code == 404
    assert c.post(f"/api/fleet/sessions/{X}/gate/run", headers={HDR: "alice"}).status_code == 409
    CH._gate_running.add(B)
    try:
        assert c.post(f"/api/fleet/sessions/{B}/gate/run", headers={HDR: "alice"}).status_code == 409
    finally:
        CH._gate_running.discard(B)
    assert c.post(f"/api/fleet/sessions/{B}/gate/run", headers={HDR: "alice"}).status_code == 200
    assert [x for x in env.audit(B) if x["kind"] == "session.gate"][0]["payload"]["user"] == "alice"
    assert session.load_state(A).get("gate") is None


@pytest.mark.req("CHG-3")
def test_gate_config_validation_names_the_key(env):
    ok = BASE + "  extra:\n    harness: claude\n    image: i\n    egress: model\n    gate: {types: mypy .}\n"
    env.cfgfile.write_text(ok)
    assert env.cfg().templates["extra"]["gate"] == {"types": "mypy ."}
    for bad, msg in (("{}", "gate must be a mapping"), ("{tests: 5}", "gate.tests"), ("{tests: ''}", "gate.tests"), ("{build: make}", "gate: unknown key"),
                     ("{timeout_s: 9}", "at least one"), ("{tests: x, timeout_s: 0}", "gate.timeout_s"), ("{tests: x, timeout_s: true}", "gate.timeout_s"),
                     ("[pytest]", "gate must be a mapping"), ("{tests: " + "x" * 1001 + "}", "gate.tests")):
        env.cfgfile.write_text(BASE + f"  extra:\n    harness: claude\n    image: i\n    egress: model\n    gate: {bad}\n")
        with pytest.raises(ConfigError, match=re.escape(msg)):
            env.cfg()


# ------------------------------------------------------------------ T-F8-6: nothing on the host

@pytest.mark.req("CHG-3")
@pytest.mark.req("NFR-2")
def test_nothing_of_changes_or_gate_runs_on_the_host(env, monkeypatch):
    src = (ROOT / "airlock" / "changes.py").read_text()
    assert not re.search(r"^\s*(import|from)\s+(subprocess|os)\b", src, re.M) and "shell=True" not in src and "os.system" not in src
    assert "/workspace" in src and "Path(" not in src and "open(" not in src          # a path from git is never opened on the host
    fd = gate_env(env, {"pytest -q": (0, "", "")})
    boom = lambda *a, **k: (_ for _ in ()).throw(AssertionError("a host process was started"))    # noqa: E731
    for name in ("run", "Popen", "call", "check_output", "check_call"):
        monkeypatch.setattr(subprocess, name, boom)
    monkeypatch.setattr("os.system", boom)
    CH.changes(A, cached=False)
    CH.gate_run(env.cfg(), A, "alice")
    CH.collisions_for("alice", env.cfg())
    assert fd.calls and all(c[0] == "exec" for c in fd.calls)


# ------------------------------------------------------------------ the API and the page

@pytest.mark.req("NFR-1")
def test_new_endpoints_refuse_missing_token_bad_origin_and_a_foreign_host(env, raw_ui):
    env.sess(A)
    app = ui.make_app(str(env.cfgfile), ui_token="tok")
    for method, path in (("get", f"/api/fleet/sessions/{A}/changes"), ("post", f"/api/fleet/sessions/{A}/pause"),
                         ("post", f"/api/fleet/sessions/{A}/gate/run")):
        anon = TestClient(app, base_url="http://127.0.0.1:8800", headers={"origin": "http://127.0.0.1:8800"})
        assert getattr(anon, method)(path).status_code == 401, path
        ok = TestClient(app, base_url="http://127.0.0.1:8800", cookies={"airlock_ui": "tok"})
        if method == "post":
            assert ok.post(path, headers={"origin": "http://evil.example"}).status_code == 403, path
            assert ok.post(path).status_code == 403, path                         # no Origin at all
        assert getattr(TestClient(app, base_url="http://evil.example:8800", cookies={"airlock_ui": "tok"},
                                  headers={"origin": "http://127.0.0.1:8800"}), method)(path).status_code == 421


@pytest.mark.req("NFR-10")
def test_hidden_session_answers_like_a_missing_one_on_the_new_endpoints(env):
    env.conf(ROLES)
    env.sess(B, owner="bob")
    env.docker({B: {"/workspace": repo()}})
    c = env.client()
    h = {HDR: "alice"}
    for method, url in (("get", "/api/fleet/sessions/{}/changes"), ("post", "/api/fleet/sessions/{}/pause"), ("post", "/api/fleet/sessions/{}/gate/run")):
        out = [(r.status_code, r.text.replace(sid, "SID")) for sid in (B, "eeeeee55") for r in [getattr(c, method)(url.format(sid), headers=h)]]
        assert out[0] == out[1] and out[0][0] == 404, (url, out)


@pytest.mark.req("CHG-1")
@pytest.mark.req("CHG-2")
@pytest.mark.req("CHG-3")
@pytest.mark.req("NFR-5")
def test_peek_page_has_the_changes_tab_with_controls_only_for_those_who_may_send(env):
    env.conf(ROLES)
    env.sess(A, owner="alice", visibility="team")
    env.docker({A: {"/workspace": repo()}})
    c = env.client()
    page = c.get(f"/sessions/{A}/peek", headers={HDR: "alice"}).text
    for needle in ('id="tab-chg"', "id=tab-chg", 'id=collide', "id=gate", "Run gate", "textContent", "Pause "):
        assert needle in page or needle.replace('"', "") in page, needle
    assert "innerHTML" not in page.split("// ---changes---")[-1] and "Mark" not in page
    j = c.get(f"/api/fleet/sessions/{A}/changes", headers={HDR: "vera"}).json()      # a viewer reads, and the API says no buttons
    assert j["can_send"] is False and j["totals"]["files"] == 2
    assert c.get(f"/api/fleet/sessions/{A}/changes", headers={HDR: "alice"}).json()["can_send"] is True
    assert c.get(f"/api/fleet/sessions/{A}/changes", headers={HDR: "carol"}).status_code == 404       # visibility team: a stranger sees nothing


# ------------------------------------------------------------------ the CLI

@pytest.mark.req("CHG-1")
@pytest.mark.req("CHG-3")
def test_cli_changes_and_gate(env, capsys):
    gate_env(env, {"pytest -q": (0, "ok\n", ""), "ruff check .": (2, "E501 long line\n", "")}, name="alpha")
    def run(*argv):
        with pytest.raises(SystemExit) as ex:
            cli.main(["--config", str(env.cfgfile), *argv])
        out = capsys.readouterr()
        return ex.value.code, out.out, out.err
    code, out, _ = run("changes", "alpha")
    assert code == 0 and "src/a.py" in out and "+2 -1" in out and "binary" in out and "img/logo.png" in out
    code, out, _ = run("changes", A, "--json")
    assert code == 0 and json.loads(out)["totals"]["files"] == 3 and [r["path"] for r in json.loads(out)["repos"]] == ["/src/app", "/workspace"]
    code, out, _ = run("gate", "alpha")
    assert code == 1 and "tests  pass" in out and "lint   fail" in out and "types  not run" in out and "E501 long line" in out
    code, out, _ = run("gate", A, "--json")
    assert json.loads(out)["results"]["lint"]["exit"] == 2
    assert [x for x in env.audit(A) if x["kind"] == "session.gate"][0]["payload"]["user"] == "alice"
    code, _, err = run("changes", "nosuch")
    assert code == 2 and "unknown session" in err


# ------------------------------------------------------------------ pages never wait for docker (stale-while-revalidate)

@pytest.mark.req("CHG-2")
@pytest.mark.req("NFR-6")
def test_a_cached_render_makes_no_exec_call_without_a_sample_and_the_background_refresh_fills_the_overlaps(env):
    import time
    fd = two_sessions(env)
    t0 = time.time()
    rows = fleet.collect(env.cfg(), "alice", detached=True, cached=True, overlaps=True)
    assert time.time() - t0 < 1.0
    assert [r for r in rows if r.overlaps or "overlap" in r.flags] == []          # unknown on the very first call
    fleet.bg_wait()
    fleet.invalidate()
    rows = fleet.collect(env.cfg(), "alice", detached=True, cached=True, overlaps=True)
    assert {r.id for r in rows if "overlap" in r.flags} == {A, B}                 # the refresh has filled them
    n = len(fd.calls)
    fleet.invalidate()
    fleet.collect(env.cfg(), "alice", detached=True, cached=True, overlaps=True)
    fleet.bg_wait()
    assert not [c for c in fd.calls[n:] if "git" in c or "find" in c]            # sample still fresh: no new exec


@pytest.mark.req("NFR-6")
def test_render_path_never_runs_exec_synchronously_and_is_single_flight(env):
    import threading
    fd = two_sessions(env)
    gate = threading.Event()
    orig = type(fd).__call__

    def slow(self, *a, **k):
        if a[:1] == ("exec",):
            gate.wait(5)
        return orig(self, *a, **k)
    type(fd).__call__ = slow
    try:
        import time
        t0 = time.time()
        for _ in range(3):                                                    # three renders while docker is "hanging"
            fleet.invalidate()
            fleet.collect(env.cfg(), "alice", detached=True, cached=True, overlaps=True)
        assert time.time() - t0 < 1.0 and not fd.execs
        gate.set()
        fleet.bg_wait()
    finally:
        type(fd).__call__ = orig
        gate.set()
    finds = [e for e in fd.execs if e[1][:1] == ("find",)]
    assert len(finds) == 2                                                    # one refresh per session, not one per render


@pytest.mark.req("FLT-7")
def test_detached_on_a_cached_render_comes_from_the_background_sample(env):
    env.sess(A)
    fd = env.docker({})
    fd.script[("exec", f"air-agent-{A}", "tmux", "list-clients")] = ""
    first = fleet.collect(env.cfg(), "alice", detached=True, cached=True)
    assert "detached" not in first[0].flags                                    # unknown until the background sample is in
    fleet.bg_wait()
    fleet.invalidate()
    assert "detached" in fleet.collect(env.cfg(), "alice", detached=True, cached=True)[0].flags
    assert "detached" in fleet.collect(env.cfg(), "alice", detached=True)[0].flags      # the synchronous path still works
