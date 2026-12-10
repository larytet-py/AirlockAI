"""Fleet F4: ownership, roles, visibility, quotas (docs/fleet/FLEET_TESTPLAN.md T-F4-*)."""
import json
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.datastructures import Headers
from starlette.testclient import TestClient

from airlock import audit, envs, fleet, gwsession, inbox, nodeaccess, patternstore, session, ui, ui_prod
from airlock import config as C
from airlock import peek as P
from airlock.config import ConfigError
from fleet_helpers import FakeDocker, fake_approval, fake_session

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
ROLES = """fleet:
  user_header: X-Remote-User
  default_visibility: private
  users: {olga: operator, vera: viewer}
"""
HDR = "x-remote-user"
A, B, C3, D = "aaaaaa11", "bbbbbb22", "cccccc33", "dddddd44"


@pytest.fixture
def env(tmp_path, monkeypatch):
    for mod in (session, gwsession):
        monkeypatch.setattr(mod, "SESSIONS", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()
    monkeypatch.setattr(patternstore, "DB", tmp_path / "db.sqlite")
    monkeypatch.setattr(patternstore, "SNAPSHOT", tmp_path / "patterns" / "snapshot.json")
    monkeypatch.setattr(ui_prod, "HOME", tmp_path)
    monkeypatch.setattr(envs, "HOME", tmp_path)
    monkeypatch.setattr(envs, "kubectl_contexts", lambda timeout=10: ["uat-ctx"])
    monkeypatch.setattr(C, "EXTRA_SECRETS", set())
    monkeypatch.setattr(nodeaccess, "require_login", lambda: None)
    monkeypatch.setattr(nodeaccess, "revoke_access", lambda node, sid, audit=None: (True, ""))
    monkeypatch.setenv("AIRLOCK_USER", "alice")
    cfgfile = tmp_path / "airlock.yaml"
    cfgfile.write_text(BASE)
    e = type("Env", (), {})()
    e.tmp, e.cfgfile = tmp_path, cfgfile
    e.docker = lambda script=None: monkeypatch.setattr(session, "docker", fd := FakeDocker(script or {})) or fd
    e.docker({("inspect",): "", ("stats",): ""})

    def conf(block=""):
        cfgfile.write_text(BASE + block)
        e.cfg = C.load_config(str(cfgfile))
        return e.cfg
    e.conf = conf
    e.cfg = conf()
    e.client = lambda: TestClient(ui.make_app(str(cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=False)
    e.sess = lambda sid, owner="alice", mode="sandbox", **kw: fake_session(tmp_path, sid, mode, owner=owner, **({"environment": "uat"} if mode == "gateway" else {}), **kw)
    e.audit = lambda sid: [json.loads(x) for x in (audit.HOME / "audit" / f"{sid}.jsonl").read_text().splitlines()] \
        if (audit.HOME / "audit" / f"{sid}.jsonl").exists() else []
    return e


def row(owner, visibility="", sid="x1"):
    return {"id": sid, "owner": owner, "visibility": visibility}


# ---------------------------------------------------------------------------------------------------- T-F4-1

ALL = set(fleet.ACTIONS)
SEE_PEEK = {"see", "peek"}
PER_SESSION = ALL - {"admin"}          # `admin` (edit nodes, environments, source folders) is for operators only, not for a session's owner
# role -> visibility -> the allowed actions, written out by hand from the rules in SPEC.md ("Roles and visibility")
MATRIX = {
    "owner":    {"private": PER_SESSION, "team": PER_SESSION, "everyone": PER_SESSION},
    "operator": {"private": ALL, "team": ALL, "everyone": ALL},
    "viewer":   {"private": set(), "team": SEE_PEEK, "everyone": SEE_PEEK},
    "stranger": {"private": set(), "team": set(), "everyone": SEE_PEEK},
}
USER_OF = {"owner": "owen", "operator": "olga", "viewer": "vera", "stranger": "sam"}


@pytest.mark.req("GOV-1")
@pytest.mark.parametrize("role", list(MATRIX))
@pytest.mark.parametrize("vis", ["private", "team", "everyone"])
def test_permission_matrix_role_x_action_x_visibility(env, role, vis):
    cfg = env.conf("fleet:\n  users: {olga: operator, vera: viewer}\n")
    session_row = row("owen", vis)
    user = USER_OF[role]
    assert fleet.role_of(cfg, user, "owen") == role
    for action in fleet.ACTIONS:
        assert fleet.can(user, action, session_row, cfg) == (action in MATRIX[role][vis]), (role, vis, action)
    # the same table through the HTTP-facing check: 404 when it cannot be seen, 403 when seen but not allowed, else the state
    st = {"id": A, "owner": "owen", "visibility": vis}
    for action in fleet.ACTIONS:
        if action in MATRIX[role][vis]:
            assert fleet.require(cfg, user, action, st) is st
        else:
            with pytest.raises(fleet.AccessError) as ex:
                fleet.require(cfg, user, action, st)
            assert ex.value.status == (403 if "see" in MATRIX[role][vis] else 404), (role, vis, action)
            assert ("unknown session" in str(ex.value)) == (ex.value.status == 404)


@pytest.mark.req("GOV-1")
def test_matrix_uses_default_visibility_when_the_session_has_none_and_rows_carry_it(env):
    cfg = env.conf("fleet:\n  default_visibility: team\n  users: {vera: viewer}\n")
    assert fleet.can("vera", "see", row("owen"), cfg) and not fleet.can("sam", "see", row("owen"), cfg)
    assert fleet.can("sam", "see", row("owen", "everyone"), cfg)             # the session's own value wins over the default
    assert not fleet.can("vera", "see", row("owen", "private"), cfg)
    env.sess(A, owner="owen")
    assert [r.visibility for r in fleet.collect(cfg, "owen")] == ["team"]
    with pytest.raises(ValueError):
        fleet.can("owen", "teleport", row("owen"), cfg)


# ---------------------------------------------------------------------------------------------------- T-F4-2

def req(**headers):
    return SimpleNamespace(headers=Headers(headers))


@pytest.mark.req("GOV-2")
def test_acting_user_comes_from_the_configured_header_only(env):
    cfg = env.conf("fleet:\n  user_header: X-Remote-User\n")
    assert fleet.acting_user(req(**{"X-Remote-User": "olga"}), cfg) == "olga"
    assert fleet.acting_user(req(**{"x-remote-user": " olga "}), cfg) == "olga"          # header names are case-insensitive
    assert fleet.acting_user(req(), cfg) == "alice"                                       # missing: the controller's OS / $AIRLOCK_USER user
    assert fleet.acting_user(None, cfg) == "alice"
    assert fleet.acting_user(req(**{"X-Remote-User": "o l;ga\nx"}), cfg) == fleet.ANONYMOUS   # malformed: a stranger, never the controller user
    plain = env.conf("fleet:\n  default_visibility: team\n")
    assert fleet.acting_user(req(**{"X-Remote-User": "olga"}), plain) == "alice"          # not configured: every header is ignored
    assert fleet.acting_user(req(**{"X-Remote-User": "olga"}), env.conf()) == "alice"
    assert fleet.acting_user(req(**{"X-Remote-User": "olga"}), None) == "alice"


@pytest.mark.req("GOV-2")
def test_the_ui_takes_the_user_from_the_header_only_when_configured(env):
    env.sess(A, owner="alice", status="running")
    env.docker({("exec",): ""})
    c = env.client()
    # not configured: a client-supplied header changes nothing, the send is audited as the controller user
    assert c.post(f"/api/fleet/sessions/{A}/send", data={"text": "hi"}, headers={HDR: "mallory"}).status_code == 200
    assert env.audit(A)[-1]["payload"]["user"] == "alice"
    env.conf(ROLES)
    c = env.client()
    assert c.post(f"/api/fleet/sessions/{A}/send", data={"text": "hi"}, headers={HDR: "olga"}).status_code == 200
    assert env.audit(A)[-1]["payload"]["user"] == "olga"
    assert c.post(f"/api/fleet/sessions/{A}/send", data={"text": "hi"}).status_code == 200          # no header: the OS user (the owner)
    assert env.audit(A)[-1]["payload"]["user"] == "alice"
    assert c.post(f"/api/fleet/sessions/{A}/send", data={"text": "hi"}, headers={HDR: "bad name"}).status_code == 404


# ---------------------------------------------------------------------------------------------------- T-F4-3

def olga(c, method, url, **kw):
    return getattr(c, method)(url, headers={HDR: "olga", **kw.pop("headers", {})}, **kw)


@pytest.mark.req("GOV-2")
@pytest.mark.req("NFR-4")
@pytest.mark.parametrize("what", ["send", "broadcast", "stop", "bulk-stop", "name", "bulk-remove", "inbox-approval", "inbox-seen", "quota", "prod-stop"])
def test_every_state_changing_endpoint_writes_the_user_into_the_audit(env, what, monkeypatch):
    """An operator acts on alice's sessions: the audit rows say olga, not alice and not the controller."""
    env.conf(ROLES)
    env.docker({("exec",): ""})
    monkeypatch.setattr(session.sshaccess, "write_config", lambda *a, **k: None)
    c = env.client()
    sid, where = A, None
    if what in ("send", "broadcast", "stop", "bulk-stop", "name"):
        env.sess(A, status="running")
    if what == "bulk-remove":
        env.sess(A, status="stopped")
    if what in ("inbox-approval", "prod-stop"):
        env.sess(A, mode="gateway", status="running")
    if what == "inbox-seen":
        env.sess(A, status="running")
        env.docker({("inspect",): f"/air-agent-{A} true\n", ("stats",): ""})
        (env.tmp / "sessions" / A / "fleet-state.json").write_text(json.dumps({"raw": "idle", "since": 1.0, "done_at": time.time()}))
    sel = {"send": lambda: olga(c, "post", f"/api/fleet/sessions/{A}/send", data={"text": "go"}),
           "broadcast": lambda: olga(c, "post", "/api/fleet/broadcast", data={"text": "go", "ids": [A]}),
           "stop": lambda: olga(c, "post", f"/sessions/{A}/stop"),
           "bulk-stop": lambda: olga(c, "post", "/sessions/bulk-stop", data={"ssel": [A]}),
           "name": lambda: olga(c, "post", f"/sessions/{A}/name", data={"name": "alpha"}),
           "bulk-remove": lambda: olga(c, "post", "/sessions/bulk-remove", data={"ssel": [A]}),
           "prod-stop": lambda: olga(c, "post", "/prod/sessions/bulk-stop", data={"ssel": [A]}),
           "inbox-approval": lambda: None, "inbox-seen": lambda: olga(c, "post", f"/api/fleet/inbox/done:{A}/decide", data={"decision": "seen"}),
           "quota": lambda: olga(c, "post", "/api/fleet/quotas", data={"kind": "user", "name": "bob", "limit": "3"})}[what]
    if what == "inbox-approval":
        rec = fake_approval(env.tmp / "sessions" / A / "inbox")
        r = olga(c, "post", f"/api/fleet/inbox/approval:{A}:{rec['id']}/decide", data={"decision": "approved"})
    else:
        r = sel()
    assert r.status_code in (200, 303), (what, r.status_code, r.text[:200])
    if what == "quota":
        rows = env.audit("settings")
        assert rows[-1]["kind"] == "fleet.quota" and rows[-1]["payload"]["user"] == "olga"
        return
    rows = env.audit(A)
    changed = [x for x in rows if x["kind"] not in ("session.start",)]
    assert changed, what
    assert all(x["payload"].get("user") == "olga" for x in changed), [(x["kind"], x["payload"]) for x in changed]
    assert audit.Audit(A).verify()


@pytest.mark.req("GOV-2")
def test_delete_audits_the_user_in_the_cli_too(env, monkeypatch):
    env.sess(A, status="stopped")
    monkeypatch.setattr(session.sshaccess, "write_config", lambda *a, **k: None)
    session.delete_session(A)
    assert env.audit(A)[-1]["kind"] == "session.deleted" and env.audit(A)[-1]["payload"]["user"] == "alice"


# ---------------------------------------------------------------------------------------------------- T-F4-4, 5

def sandbox_start(cfg, owner="alice", nodes=("JohnTestApi",)):
    return session.start_session(cfg, list(nodes), fleet={"owner": owner})


@pytest.mark.req("LIF-7")
def test_user_at_max_sessions_per_user_is_refused_naming_the_limit_and_the_holders(env):
    cfg = env.conf("fleet:\n  max_sessions_per_user: 2\n")
    env.sess(A, status="running")
    env.sess(B, status="starting", started_at=time.time())                # a start in progress counts
    env.sess(C3, status="stopped")                                        # stopped does not
    with pytest.raises(ConfigError) as ex:
        sandbox_start(cfg)
    msg = str(ex.value)
    assert "max_sessions_per_user" in msg and "2" in msg and A in msg and B in msg and C3 not in msg and "(alice)" in msg
    assert len(list((env.tmp / "sessions").glob("*"))) == 3               # nothing was created
    fleet.check_start(cfg, "bob", ["JohnTestApi"])                        # someone else is not at their limit
    # a per-user quota overrides the default, up or down
    cfg = env.conf("fleet:\n  max_sessions_per_user: 2\n  quotas: {alice: 1}\n")
    with pytest.raises(ConfigError, match=r"fleet\.quotas\.alice"):
        sandbox_start(cfg)
    cfg = env.conf("fleet:\n  max_sessions_per_user: 2\n  quotas: {alice: 5}\n")
    fleet.check_start(cfg, "alice", ["JohnTestApi"])


@pytest.mark.req("LIF-7")
def test_a_stale_starting_session_does_not_hold_a_slot(env):
    cfg = env.conf("fleet:\n  max_sessions_per_user: 1\n")
    env.sess(A, status="starting", started_at=time.time() - 2 * fleet.START_STALE_S)
    fleet.check_start(cfg, "alice", ["JohnTestApi"])


@pytest.mark.req("LIF-7")
def test_gateway_start_is_limited_too_and_the_web_start_reports_it(env):
    cfg = env.conf("fleet:\n  max_sessions_per_user: 1\n  node_slots: {uat: 1}\n")
    env.sess(A, mode="gateway", status="running", owner="bob")
    with pytest.raises(ConfigError) as ex:
        gwsession.start_gateway_session(cfg, env.cfgfile, "uat", fleet={"owner": "alice"})
    assert "node_slots.uat" in str(ex.value) and A in str(ex.value) and "bob" in str(ex.value)
    env.sess(B, status="running")                                         # alice now holds one sandbox session
    env.conf("fleet:\n  max_sessions_per_user: 1\n")
    c = env.client()
    r = c.post("/sessions", data={"nodes": ["JohnTestApi"]})
    assert r.status_code == 303 and "limit%20reached" in r.headers["location"] and "max_sessions_per_user" in r.headers["location"]
    r = c.post("/prod/sessions", data={"env": ["uat"]})
    assert r.status_code == 303 and "limit%20reached" in r.headers["location"]


@pytest.mark.req("LIF-7")
def test_node_at_node_slots_is_refused_and_names_the_holders(env):
    cfg = env.conf("fleet:\n  default_visibility: everyone\n  node_slots: {JohnTestApi: 2}\n")
    env.sess(A, owner="bob", status="running")
    env.sess(B, owner="carol", status="starting", started_at=time.time())
    env.sess(C3, owner="dave", status="running", nodes=["JaneTestApi"])  # another node: not a holder
    with pytest.raises(ConfigError) as ex:
        sandbox_start(cfg, "alice")
    msg = str(ex.value)
    assert "JohnTestApi" in msg and "2 slots" in msg and f"{A} (bob)" in msg and f"{B} (carol)" in msg and C3 not in msg
    sandbox_ok = fleet.check_start(cfg, "alice", ["JaneTestApi"])         # the other node is free
    assert sandbox_ok is None
    # a multi-node session needs a free slot on each node
    with pytest.raises(ConfigError, match="JohnTestApi"):
        fleet.check_start(cfg, "alice", ["JaneTestApi", "JohnTestApi"])


@pytest.mark.req("LIF-7")
@pytest.mark.req("NFR-10")
def test_a_refusal_never_names_a_session_the_user_may_not_see(env):
    cfg = env.conf("fleet:\n  default_visibility: private\n  node_slots: {JohnTestApi: 1}\n")
    env.sess(A, owner="bob", status="running")
    with pytest.raises(ConfigError) as ex:
        sandbox_start(cfg, "alice")
    assert A not in str(ex.value) and "bob" not in str(ex.value) and "1 session of other users" in str(ex.value)


@pytest.mark.req("LIF-7")
def test_parallel_starts_cannot_both_take_the_last_slot(env, monkeypatch):
    """Check and record are one step under START_LOCK: of two starts racing for one slot exactly one gets it."""
    cfg = env.conf("fleet:\n  max_sessions_per_user: 1\n")
    monkeypatch.setattr(session.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("stop here")))
    monkeypatch.setattr(session, "stop_session", lambda cfg, sid, *a, **k: None)
    results = []

    def go():
        try:
            sandbox_start(cfg)
        except Exception as ex:                                           # noqa: BLE001
            results.append(str(ex))
    ts = [threading.Thread(target=go) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    # both recorded a "starting" session only if the lock failed; the second must have been refused with the limit message
    assert sum("limit reached" in r for r in results) == 1 and sum("stop here" in r for r in results) == 1, results


# ---------------------------------------------------------------------------------------------------- T-F4-6

def setup_two_users(env):
    env.conf("fleet:\n  user_header: X-Remote-User\n  default_visibility: private\n")
    env.sess(A, owner="alice", status="running")
    env.sess(B, owner="bob", status="running", name="bobs")
    env.sess(C3, owner="bob", mode="gateway", status="running")
    rec = fake_approval(env.tmp / "sessions" / C3 / "inbox", tool="kubectl_delete")
    env.docker({("inspect",): f"/air-agent-{A} true\n/air-agent-{B} true\n/air-agent-{C3} true\n",
                ("stats",): f"air-agent-{A}|1.0%|20MiB / 1GiB\nair-agent-{B}|1.0%|20MiB / 1GiB\nair-agent-{C3}|1.0%|20MiB / 1GiB\n",
                ("exec",): "pane text\n"})
    return rec


@pytest.mark.req("NFR-10")
@pytest.mark.req("GOV-1")
def test_a_private_session_is_absent_from_every_other_users_views(env):
    rec = setup_two_users(env)
    c = env.client()
    api = c.get("/api/fleet", headers={HDR: "alice"}).json()
    assert [r["id"] for r in api["rows"]] == [A] and api["summary"]["total"] == 1
    assert sorted(r["id"] for r in c.get("/api/fleet", headers={HDR: "bob"}).json()["rows"]) == [B, C3]
    for url, mine, theirs in (("/?tab=ec2", A, B), ("/prod", None, C3)):
        page = c.get(url, headers={HDR: "alice"}).text
        assert (mine is None or mine in page) and theirs not in page and "bobs" not in page and "kubectl_delete" not in page
    assert B in c.get("/?tab=ec2", headers={HDR: "bob"}).text
    # inbox: the page, the API, the badge and the approvals card
    assert c.get("/api/fleet/inbox", headers={HDR: "alice"}).json()["count"] == 0
    assert c.get("/api/fleet/inbox", headers={HDR: "bob"}).json()["count"] == 1
    page = c.get("/inbox", headers={HDR: "alice"}).text
    assert "kubectl_delete" not in page and C3 not in page and 'id=inbox-badge' not in page
    assert "kubectl_delete" in c.get("/inbox", headers={HDR: "bob"}).text
    assert "kubectl_delete" not in c.get("/prod/waiting-fragment", headers={HDR: "alice"}).text
    assert "waiting" not in c.get("/prod", headers={HDR: "alice"}).text.split("<main")[0]
    assert set(c.get("/api/sessions/stats", headers={HDR: "alice"}).json()) == {A}
    # an operator sees everything
    c2 = env.client()
    env.conf("fleet:\n  user_header: X-Remote-User\n  users: {olga: operator}\n")
    assert sorted(r["id"] for r in c2.get("/api/fleet", headers={HDR: "olga"}).json()["rows"]) == [A, B, C3]


@pytest.mark.req("NFR-10")
def test_hidden_session_answers_exactly_like_a_missing_one_everywhere(env):
    """404, same body, whatever the endpoint: a 403 or a different message would say that the session exists."""
    rec = setup_two_users(env)
    c = env.client()
    h = {HDR: "alice"}
    gone = "eeeeee55"
    calls = [("get", "/sessions/{}/peek", None), ("get", "/api/fleet/sessions/{}/peek", None), ("post", "/api/fleet/sessions/{}/send", {"text": "x"}),
             ("get", "/sessions/{}/term", None), ("post", "/sessions/{}/stop", None), ("post", "/sessions/{}/name", {"name": "zz"}),
             ("post", "/sessions/bulk-stop", "ssel"), ("post", "/sessions/bulk-remove", "ssel"), ("post", "/sessions/bulk-delete", "ssel"),
             ("post", "/prod/sessions/bulk-stop", "ssel"), ("post", "/prod/sessions/bulk-remove", "ssel"), ("post", "/prod/sessions/{}/kube-refresh", None),
             ("get", "/audit/{}", None)]
    for method, url, data in calls:
        out = []
        for sid in (B if "prod" not in url else C3, gone):
            kw = {"data": {"ssel": [sid]}} if data == "ssel" else {"data": data} if data else {}
            r = getattr(c, method)(url.format(sid), headers=h, **kw)
            out.append((r.status_code, r.text.replace(sid, "SID")))
        assert out[0] == out[1], (url, out)
        assert out[0][0] == 404, (url, out)
    # approvals and proposals: deciding another user's pending call
    for sid_ in (C3, gone):
        r = c.post(f"/api/fleet/inbox/approval:{sid_}:{rec['id']}/decide", data={"decision": "approved"}, headers=h)
        assert r.status_code == 404 and "unknown inbox item" in r.json()["error"]
    r = c.post("/prod/waiting/bulk", data={"action": "approve", "call": [f"{C3}:{rec['id']}"]}, headers=h)
    assert r.status_code == 404
    # the websocket is refused before accept
    with pytest.raises(Exception):
        with c.websocket_connect(f"/sessions/{B}/ws", headers={HDR: "alice", "origin": "http://127.0.0.1:8800"}):
            pass
    # the files of the hidden session are untouched and the call is still pending for its owner
    assert json.loads(next((env.tmp / "sessions" / C3 / "inbox" / "approvals").glob("*.json")).read_text())["state"] == "pending"
    assert env.audit(B) == [] and env.audit(C3) == []


@pytest.mark.req("NFR-10")
def test_broadcast_does_not_tell_a_hidden_session_from_a_missing_one(env):
    setup_two_users(env)
    out = P.broadcast([A, B, "eeeeee55"], "hi", "alice", C.load_config(str(env.cfgfile)))
    assert out["sent"] == [A]
    reasons = {s["id"]: s["reason"].replace(s["id"], "SID") for s in out["skipped"]}
    assert reasons[B] == reasons["eeeeee55"]


@pytest.mark.req("GOV-1")
def test_viewer_sees_team_rows_may_peek_but_not_send_stop_decide_rename(env):
    env.conf("fleet:\n  user_header: X-Remote-User\n  users: {vera: viewer, olga: operator}\n  default_visibility: team\n")
    env.sess(A, owner="alice", status="running")
    rec = None
    env.sess(B, owner="alice", mode="gateway", status="running")
    rec = fake_approval(env.tmp / "sessions" / B / "inbox")
    env.docker({("exec",): "pane\n", ("inspect",): "", ("stats",): ""})
    c = env.client()
    v = {HDR: "vera"}
    assert {r["id"] for r in c.get("/api/fleet", headers=v).json()["rows"]} == {A, B}
    assert c.get(f"/api/fleet/sessions/{A}/peek", headers=v).json()["text"] == "pane"
    assert c.get(f"/sessions/{A}/peek", headers=v).status_code == 200
    for r in (c.post(f"/api/fleet/sessions/{A}/send", data={"text": "x"}, headers=v), c.post(f"/sessions/{A}/stop", headers=v),
              c.post(f"/sessions/{A}/name", data={"name": "x"}, headers=v), c.post("/sessions/bulk-remove", data={"ssel": [A]}, headers=v),
              c.get(f"/sessions/{A}/term", headers=v), c.post("/sessions", data={"nodes": ["JohnTestApi"]}, headers=v),
              c.post(f"/api/fleet/inbox/approval:{B}:{rec['id']}/decide", data={"decision": "approved"}, headers=v)):
        assert r.status_code == 403, (r.url, r.status_code)
    assert "may not" in c.post(f"/api/fleet/sessions/{A}/send", data={"text": "x"}, headers=v).json()["error"]
    assert env.audit(A) == [] and json.loads(next((env.tmp / "sessions" / B / "inbox" / "approvals").glob("*.json")).read_text())["state"] == "pending"
    # a stranger sees team sessions? no
    assert c.get("/api/fleet", headers={HDR: "sam"}).json()["rows"] == []
    assert c.get(f"/api/fleet/sessions/{A}/peek", headers={HDR: "sam"}).status_code == 404
    # an operator may do everything on someone else's session; the owner on their own
    assert olga(c, "post", f"/api/fleet/sessions/{A}/send", data={"text": "x"}).status_code == 200
    assert c.post(f"/api/fleet/sessions/{A}/send", data={"text": "x"}, headers={HDR: "alice"}).status_code == 200
    assert olga(c, "post", f"/api/fleet/inbox/approval:{B}:{rec['id']}/decide", data={"decision": "approved"}).status_code == 200


# ---------------------------------------------------------------------------------------------------- T-F4-7

@pytest.mark.req("NFR-8")
def test_default_config_is_single_user_and_everything_is_allowed(env, monkeypatch):
    env.conf()
    assert not fleet.restricted(env.cfg) and not fleet.restricted(None)
    for owner in ("alice", "someone-else", ""):
        for action in fleet.ACTIONS:
            assert fleet.can("alice", action, row(owner, "private"), env.cfg)
            assert fleet.can("anyone", action, row(owner, "private"), None)
    assert fleet.can_start("alice", env.cfg) and fleet.is_operator("alice", env.cfg)
    env.sess(A, owner="alice", status="running")
    env.sess(B, owner="old-owner", status="running")
    old = fake_session(env.tmp, C3, "sandbox", status="stopped")          # a record written before fleet fields: no owner at all
    env.docker({("inspect",): f"/air-agent-{A} true\n/air-agent-{B} true\n", ("stats",): "", ("exec",): "pane\n"})
    c = env.client()
    assert sorted(r["id"] for r in c.get("/api/fleet").json()["rows"]) == [A, B, C3]
    assert c.get(f"/api/fleet/sessions/{B}/peek").json()["text"] == "pane"
    assert c.post(f"/api/fleet/sessions/{B}/send", data={"text": "x"}).status_code == 200
    monkeypatch.setattr(session.sshaccess, "write_config", lambda *a, **k: None)
    assert c.post(f"/sessions/{B}/name", data={"name": "named"}).status_code == 303
    assert c.post(f"/sessions/{B}/stop").status_code == 303
    assert c.post("/sessions/bulk-remove", data={"ssel": [C3]}).status_code == 303
    assert not (env.tmp / "sessions" / C3).exists()
    assert c.get("/").status_code == 200 and c.get("/prod").status_code == 200 and c.get("/inbox").status_code == 200
    assert c.get("/?tab=ec2", headers={HDR: "whoever"}).status_code == 200       # the header is not trusted, nothing changes
    # starting is limited only when asked for
    fleet.check_start(env.cfg, "alice", ["JohnTestApi"])


@pytest.mark.req("NFR-8")
def test_old_config_files_load_and_the_fleet_block_is_validated(env):
    assert C.load_config(str(env.cfgfile)).fleet == {}
    ok = env.conf("fleet:\n  stuck_after_s: 600\n").fleet
    assert ok == {"stuck_after_s": 600}
    env.conf(ROLES + "  max_sessions_per_user: 3\n  quotas: {bob: 2}\n  node_slots: {JohnTestApi: 4}\n  stuck_after_s: 100\n")
    bad = [("fleet:\n  surprise: 1\n", "unknown key"), ("fleet:\n  users: {x: boss}\n", "role must be"), ("fleet:\n  users: [a]\n", "mapping"),
           ("fleet:\n  default_visibility: friends\n", "default_visibility"), ("fleet:\n  max_sessions_per_user: 0\n", "at least 1"),
           ("fleet:\n  max_sessions_per_user: true\n", "whole number"), ("fleet:\n  quotas: {bob: -1}\n", "at least 1"),
           ("fleet:\n  quotas: {'b o b': 1}\n", "bad user name"), ("fleet:\n  node_slots: {n: 1.5}\n", "whole number"),
           ("fleet:\n  user_header: 'X Y'\n", "header name"), ("fleet:\n  user_header: 5\n", "header name"), ("fleet:\n  stuck_after_s: 0\n", "positive")]
    for block, msg in bad:
        with pytest.raises(ConfigError, match=msg):
            env.conf(block)


# ---------------------------------------------------------------------------------------------------- T-F4-8

@pytest.mark.req("FLT-8")
def test_mine_all_filter_and_group_by_owner_live_in_the_url(env):
    env.conf("fleet:\n  default_visibility: everyone\n")
    env.sess(A, owner="alice", status="running")
    env.sess(B, owner="bob", status="running")
    env.sess(C3, owner="alice", status="running")
    env.sess(D, owner="bob", mode="gateway", status="running")
    env.docker({("inspect",): "".join(f"/air-agent-{s} true\n" for s in (A, B, C3, D)), ("stats",): ""})
    c = env.client()
    ids = lambda r: [x["id"] for x in r.json()["rows"]]       # noqa: E731
    assert sorted(ids(c.get("/api/fleet"))) == [A, B, C3, D] and sorted(ids(c.get("/api/fleet?who=all"))) == [A, B, C3, D]
    mine = c.get("/api/fleet?who=mine").json()
    assert sorted(ids(c.get("/api/fleet?who=mine"))) == [A, C3] and mine["summary"]["total"] == 2
    grouped = c.get("/api/fleet?group=owner").json()
    assert grouped["by_owner"] == {"alice": [A, C3], "bob": [B, D]} and "by_owner" not in c.get("/api/fleet").json()
    page = c.get("/?tab=ec2&who=mine").text
    assert A in page and C3 in page and B not in page
    assert 'href="/?tab=ec2&amp;group=owner"' not in page and "who=mine&amp;group=owner" in page      # the filter survives a click on "by owner"
    page = c.get("/?tab=ec2&group=owner").text
    assert page.index("owner: alice") < page.index(A) < page.index(C3) < page.index("owner: bob") < page.index(B)
    assert "group=owner" in page and "who=mine" in page           # links to switch the other way keep the grouping
    assert "owner: bob" not in c.get("/?tab=ec2&group=owner&who=mine").text
    assert "<b>mine</b>" in c.get("/?tab=ec2&who=mine").text and "<b>all</b>" in c.get("/?tab=ec2&who=nonsense").text
    prod = c.get("/prod?who=mine").text
    assert D not in prod and 'href="/prod?who=mine&amp;group=owner"' in prod
    assert D in c.get("/prod?group=owner").text and "owner: bob" in c.get("/prod?group=owner").text
    # the tab cookie redirect keeps the query
    c.cookies.set("airlock_tab", "prod")
    assert c.get("/?who=mine&group=owner").headers["location"] == "/prod?who=mine&group=owner"


# ---------------------------------------------------------------------------------------------------- T-F4-9

@pytest.mark.req("NOD-4")
def test_quota_edit_by_an_operator_persists_into_the_config_file(env):
    text = BASE + "# keep this comment\n" + ROLES + "  quotas: {bob: 2}\n"
    env.cfgfile.write_text(text)
    c = env.client()
    r = olga(c, "post", "/api/fleet/quotas", data={"kind": "user", "name": "carol", "limit": "4"})
    assert r.status_code == 200 and r.json()["limit"] == 4 and r.json()["user"] == "olga"
    cfg = C.load_config(str(env.cfgfile))
    assert cfg.fleet["quotas"] == {"bob": 2, "carol": 4} and "# keep this comment" in env.cfgfile.read_text()
    assert olga(c, "post", "/api/fleet/quotas", data={"kind": "node", "name": "JohnTestApi", "limit": "2"}).status_code == 200
    assert olga(c, "post", "/api/fleet/quotas", data={"kind": "default", "limit": "5"}).status_code == 200
    cfg = C.load_config(str(env.cfgfile))
    assert cfg.fleet["node_slots"] == {"JohnTestApi": 2} and cfg.fleet["max_sessions_per_user"] == 5
    assert user_limit_is(cfg, "carol", 4) and user_limit_is(cfg, "zed", 5)
    assert olga(c, "post", "/api/fleet/quotas", data={"kind": "user", "name": "bob", "limit": ""}).status_code == 200      # empty removes
    assert "bob" not in C.load_config(str(env.cfgfile)).fleet["quotas"]
    # the Settings form does the same and returns to the page; a bad value is reported, nothing is written
    r = olga(c, "post", "/settings/quotas", data={"kind": "user", "name": "dave", "limit": "3"})
    assert r.status_code == 303 and r.headers["location"] == "/settings" and C.load_config(str(env.cfgfile)).fleet["quotas"]["dave"] == 3
    before = env.cfgfile.read_text()
    assert olga(c, "post", "/api/fleet/quotas", data={"kind": "user", "name": "dave", "limit": "many"}).status_code == 400
    assert olga(c, "post", "/api/fleet/quotas", data={"kind": "user", "name": "d d", "limit": "3"}).status_code == 400
    assert olga(c, "post", "/api/fleet/quotas", data={"kind": "user", "name": "dave", "limit": "0"}).status_code == 400
    assert env.cfgfile.read_text() == before


def user_limit_is(cfg, user, n):
    return fleet.user_limit(cfg, user)[0] == n


@pytest.mark.req("NOD-4")
def test_quota_edit_by_a_non_operator_is_refused_and_nothing_is_written(env):
    env.cfgfile.write_text(BASE + ROLES)
    before = env.cfgfile.read_text()
    c = env.client()
    for who in ("vera", "alice", "sam"):                                   # viewer, an unlisted user and the OS user alike
        h = {HDR: who}
        for url in ("/api/fleet/quotas", "/settings/quotas"):
            r = c.post(url, data={"kind": "user", "name": "bob", "limit": "9"}, headers=h)
            assert r.status_code == 403, (who, url, r.status_code)
    assert env.cfgfile.read_text() == before
    assert env.audit("settings") == []
    # the settings page shows the limits read-only for them and the forms for an operator
    page = c.get("/settings", headers={HDR: "vera"}).text
    assert "Only operators can change limits" in page and "action=/settings/quotas" not in page
    assert "action=/settings/quotas" in c.get("/settings", headers={HDR: "olga"}).text
    # single-user mode: the one user is the operator, as for node edits today
    env.conf()
    c = env.client()
    assert c.post("/api/fleet/quotas", data={"kind": "default", "limit": "7"}).status_code == 200


# ---------------------------------------------------------------------------------------------------- T-F4-10

@pytest.mark.req("NOD-5")
@pytest.mark.req("MCP-7")
def test_the_shared_host_notice_is_on_the_settings_page_and_in_the_readme(env):
    c = env.client()
    page = c.get("/settings").text
    assert 'id=shared-host-notice' in page and "Shared host" in page
    for needle in ("fill every slot", "another user's private session", "reuse another user's token", "does not enforce anything inside the host"):
        assert needle in page.replace("&#x27;", "'"), needle
    readme = (ROOT / "README.md").read_text()
    assert "### Roles and quotas" in readme
    section = readme[readme.index("### Roles and quotas"):]
    section = section[:section.index("\n## ")] if "\n## " in section else section
    for needle in ("Shared host", "fill every slot", "another user's private session", "reuse another user's token", "OS user inside the host"):
        assert needle in section, needle
    from airlock.ui_roles import SHARED_HOST_NOTICE
    assert SHARED_HOST_NOTICE in readme.replace("\n", " ") or "Shared host" in readme


@pytest.mark.req("GOV-1")
def test_docs_state_the_rules_and_the_example_config_loads(env):
    spec = (ROOT / "SPEC.md").read_text()
    assert "Roles and visibility" in spec and "404" in spec[spec.index("Roles and visibility"):]
    ex = (ROOT / "airlock.example.yaml").read_text()
    assert "#   users:" in ex and "#   user_header:" in ex and "#   node_slots:" in ex
    block = re.search(r"# fleet:\n((?:#.*\n)+)", ex)
    uncommented = "fleet:\n" + "".join(line[2:] + "\n" for line in block.group(1).splitlines() if not line.startswith("# fleet"))
    cfg = C.load_config(str(env.conf(uncommented) and env.cfgfile))
    assert cfg.fleet["users"] and cfg.fleet["default_visibility"] in C.FLEET_VISIBILITIES


# ---------------------------------------------------------------------------------------------------- inbox filtering and CLI

@pytest.mark.req("GOV-1")
def test_inbox_items_follow_the_session_and_unowned_proposals_belong_to_operators(env):
    env.conf("fleet:\n  users: {olga: operator}\n")
    env.sess(A, owner="alice", mode="gateway", status="running")
    env.sess(B, owner="bob", mode="gateway", status="running")
    fake_approval(env.tmp / "sessions" / A / "inbox", tool="t_alice")
    fake_approval(env.tmp / "sessions" / B / "inbox", tool="t_bob")
    cfg = C.load_config(str(env.cfgfile))
    assert [i.tool for i in inbox.items(cfg, "alice")] == ["t_alice"]
    assert sorted(i.tool for i in inbox.items(cfg, "olga")) == ["t_alice", "t_bob"]
    assert inbox.waiting_count(cfg, "bob") == 1 and inbox.waiting_count(cfg, "olga") == 2
    assert inbox.proposal_allowed(cfg, "olga", "decide", "") and not inbox.proposal_allowed(cfg, "alice", "see", "")
    assert not inbox.proposal_allowed(cfg, "alice", "see", B) and inbox.proposal_allowed(cfg, "alice", "decide", A)
    with pytest.raises(ConfigError, match="unknown inbox item"):
        inbox.decide(f"done:{B}", "seen", "alice", cfg=cfg)
    with pytest.raises(fleet.AccessError) as ex:
        env.conf("fleet:\n  users: {olga: operator}\n  default_visibility: everyone\n")
        inbox.decide(f"approval:{B}:{next((env.tmp / 'sessions' / B / 'inbox' / 'approvals').glob('*.json')).stem}", "approved", "alice",
                     cfg=C.load_config(str(env.cfgfile)))
    assert ex.value.status == 403


@pytest.mark.req("GOV-1")
def test_cli_checks_the_role_too(env, capsys):
    from airlock import cli
    env.conf("fleet:\n  users: {olga: operator}\n")
    env.sess(B, owner="bob", status="running")
    env.docker({("exec",): "pane\n"})
    with pytest.raises(ConfigError, match="unknown session"):
        cli.cmd_peek(SimpleNamespace(session=B, lines=10, json=False), env.cfg)
    with pytest.raises(ConfigError, match="unknown session"):
        cli.cmd_session(SimpleNamespace(action="stop", id=B), env.cfg)
    env.conf("fleet:\n  users: {olga: operator}\n  default_visibility: everyone\n")
    cli.cmd_peek(SimpleNamespace(session=B, lines=10, json=False), env.cfg)
    assert "pane" in capsys.readouterr().out
    with pytest.raises(ConfigError, match="may not send"):
        cli.cmd_send(SimpleNamespace(session=B, text=["hi"]), env.cfg)
