"""Fleet F2: the Needs-you inbox (docs/fleet/FLEET_TESTPLAN.md T-F2-*)."""
import json
import re
import time

import pytest
from starlette.testclient import TestClient

from airlock import access, cli, envs, fleet, gateway, gwsession, inbox, patternstore, session, ui, ui_prod
from airlock import config as C
from airlock.config import register_secret
from fleet_helpers import SECRET, FakeDocker, fake_approval, fake_session, write_hook_state

CFG = """version: 1
nodes:
  - {name: JohnTestApi, host: 10.0.1.11}
environments:
  - name: uat
    kube_context: uat-ctx
    exec: {mode: direct}
    tools:
      - kubernetes: {mode: read, namespaces: [app]}
"""
TPL = "select status, count(*) from orders where created_at > now() - interval '{{ hours:int }} hours' group by status"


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
    monkeypatch.setattr(session, "docker", FakeDocker({("inspect",): "", ("stats",): ""}))
    monkeypatch.setattr(C, "EXTRA_SECRETS", set())
    monkeypatch.setenv("AIRLOCK_USER", "alice")
    cfgfile = tmp_path / "airlock.yaml"
    cfgfile.write_text(CFG)
    e = type("Env", (), {})()
    e.tmp, e.cfgfile, e.cfg = tmp_path, cfgfile, C.load_config(str(cfgfile))
    e.inbox = lambda sid: tmp_path / "sessions" / sid / "inbox"
    e.client = lambda **kw: TestClient(ui.make_app(str(cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=True, **kw)
    return e


def gw(env, sid, **kw):
    return fake_session(env.tmp, sid, "gateway", environment="uat", **kw)


def audit_rows(sid):
    from airlock import audit
    p = audit.HOME / "audit" / f"{sid}.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def queue_proposal(env, sid="bbbbbb22", task="orders per status"):
    prop = access.parse_submission("uat", sid, {"task": task, "queries": [
        {"kind": "sql", "name": "orders_by_status", "description": "Orders per status", "template": TPL,
         "params": {"hours": {"min": 1, "max": 168, "default": 6}}, "evidence": "orders/models.py:12"}]})
    d = env.inbox(sid) / "proposals"
    d.mkdir(exist_ok=True)
    (d / f"{prop.id}.json").write_text(json.dumps({"type": "bundle", "proposal": prop.model_dump(mode="json"),
                                                   "feasibility": {i: {"ok": True} for i, _, _ in prop.items()}}))
    return prop.id


def approve_route():
    patternstore.PatternStore().put_route(access.Route(env="uat", kind="postgres", transport="direct", secret="PG_DSN", schemas=["public"]), by="test")


@pytest.mark.req("INB-1")
def test_approvals_of_two_sessions_appear_oldest_first_with_tool_risk_owner_age(env):
    gw(env, "aaaaaa11", owner="bob")
    gw(env, "bbbbbb22")
    gw(env, "cccccc33", status="stopped")                       # a stopped session has nobody waiting
    now = time.time()
    new = fake_approval(env.inbox("aaaaaa11"), tool="kubectl.delete_pod", risk="destructive", args={"pod": "web-1"})
    old = fake_approval(env.inbox("bbbbbb22"), tool="kubectl.get_logs", risk="read")
    fake_approval(env.inbox("cccccc33"), tool="ignored")
    for sid, rec, age in (("aaaaaa11", new, 10), ("bbbbbb22", old, 120)):
        rec["ts"] = now - age
        (env.inbox(sid) / "approvals" / f"{rec['id']}.json").write_text(json.dumps(rec))
    its = inbox.items(env.cfg)
    assert [i.id for i in its] == [f"approval:bbbbbb22:{old['id']}", f"approval:aaaaaa11:{new['id']}"]
    o, n = its
    assert (o.kind, o.tool, o.risk, o.owner, o.node, o.session) == ("approval", "kubectl.get_logs", "read", "alice", "uat", "bbbbbb22")
    assert (n.tool, n.risk, n.owner) == ("kubectl.delete_pod", "mutating", "bob")
    assert 115 <= o.age <= 130 and 5 <= n.age <= 20
    api = env.client().get("/api/fleet/inbox").json()
    assert api["count"] == 2 and [i["id"] for i in api["items"]] == [i.id for i in its] and api["by_kind"] == {"approval": 2, "proposal": 0, "done": 0, "paused": 0, "net": 0}
    page = env.client().get("/inbox").text
    assert "kubectl.get_logs" in page and "kubectl.delete_pod" in page and "bob" in page and page.index("get_logs") < page.index("delete_pod")
    assert "<title>AirlockAI - Inbox (2)</title>" in page


@pytest.mark.req("INB-2")
@pytest.mark.req("NFR-4")
def test_approve_through_the_api_flips_the_file_and_is_audited_with_the_user(env):
    gw(env, "aaaaaa11")
    rec = fake_approval(env.inbox("aaaaaa11"), tool="kubectl.restart")
    iid = f"approval:aaaaaa11:{rec['id']}"
    c = env.client()
    r = c.post(f"/api/fleet/inbox/{iid}/decide", data={"decision": "approved"})
    assert r.status_code == 200 and r.json()["decision"] == "approved" and r.json()["user"] == "alice"
    assert json.loads((env.inbox("aaaaaa11") / "approvals" / f"{rec['id']}.json").read_text())["state"] == "approved"
    row = next(x for x in audit_rows("aaaaaa11") if x["kind"] == "inbox.decide")
    assert row["payload"]["user"] == "alice" and row["payload"]["decision"] == "approved" and row["payload"]["item"] == iid
    assert row["actor"] == "alice" and audit_chain_ok("aaaaaa11")
    assert c.get("/api/fleet/inbox").json()["count"] == 0       # gone from the inbox
    # the ApprovalQueue (the gateway side) sees the decision
    q = gateway.ApprovalQueue(env.inbox("aaaaaa11"), timeout=2)
    rec2 = fake_approval(env.inbox("aaaaaa11"), tool="kubectl.scale")
    inbox.decide(f"approval:aaaaaa11:{rec2['id']}", "session", "carol")
    assert gateway.list_approvals(env.inbox("aaaaaa11"), "session")[0]["id"] == rec2["id"] and q.timeout == 2


def audit_chain_ok(sid):
    from airlock.audit import Audit
    return Audit(sid).verify()


@pytest.mark.req("INB-2")
def test_reject_needs_the_confirm_field_two_click_pattern(env):
    gw(env, "aaaaaa11")
    rec = fake_approval(env.inbox("aaaaaa11"), tool="kubectl.restart")
    iid = f"approval:aaaaaa11:{rec['id']}"
    f = env.inbox("aaaaaa11") / "approvals" / f"{rec['id']}.json"
    c = env.client()
    r = c.post(f"/api/fleet/inbox/{iid}/decide", data={"decision": "rejected"})
    assert r.status_code == 409 and r.json()["confirm_required"] and "Reject" in r.json()["question"]
    assert json.loads(f.read_text())["state"] == "pending" and not audit_rows("aaaaaa11")     # nothing changed, nothing audited
    r = c.post(f"/api/fleet/inbox/{iid}/decide", data={"decision": "rejected", "confirm": "1"})
    assert r.status_code == 200 and json.loads(f.read_text())["state"] == "rejected"
    assert [x["payload"]["decision"] for x in audit_rows("aaaaaa11") if x["kind"] == "inbox.decide"] == ["rejected"]
    # the page: Approve is one click, Reject is armed (P6) and carries the confirm field
    fake_approval(env.inbox("aaaaaa11"), tool="kubectl.other")
    page = c.get("/inbox").text
    assert 'data-arm="Reject?"' in page and "name=confirm value=1" in page


@pytest.mark.req("INB-2")
def test_unknown_or_already_decided_items_are_refused_with_a_message_and_no_change(env):
    gw(env, "aaaaaa11")
    rec = fake_approval(env.inbox("aaaaaa11"), tool="t", state="approved")
    f = env.inbox("aaaaaa11") / "approvals" / f"{rec['id']}.json"
    before = f.read_text()
    c = env.client()
    r = c.post(f"/api/fleet/inbox/approval:aaaaaa11:{rec['id']}/decide", data={"decision": "rejected", "confirm": "1"})
    assert r.status_code == 409 and "already approved" in r.json()["error"] and f.read_text() == before
    for bad in ("approval:aaaaaa11:ffffffffffff", "approval:zzzz:ffffffffffff", "approval:aaaaaa11:../../x", "proposal:ffffffffffff:q0", "nonsense", "approval:aaaaaa11"):
        r = c.post(f"/api/fleet/inbox/{bad}/decide", data={"decision": "approved"})
        assert r.status_code == 404 and "unknown" in r.json()["error"], bad
    assert c.post("/api/fleet/inbox/approval:aaaaaa11:ffffffffffff/decide", data={"decision": "maybe"}).status_code == 400
    assert c.post("/api/fleet/inbox/done:aaaaaa11/decide", data={"decision": "seen"}).status_code == 404      # not finished: nothing to mark
    with pytest.raises(C.ConfigError):
        inbox.decide(f"approval:aaaaaa11:{rec['id']}", "approved", "  ")
    assert f.read_text() == before and not audit_rows("aaaaaa11")
    # a browser form post is sent back to the page with the reason
    r = TestClient(ui.make_app(str(env.cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=False).post(
        f"/api/fleet/inbox/approval:aaaaaa11:{rec['id']}/decide", data={"decision": "approved"}, headers={"accept": "text/html"})
    assert r.status_code == 303 and r.headers["location"].startswith("/inbox?error=")


@pytest.mark.req("NFR-3")
@pytest.mark.req("NFR-5")
def test_secret_args_are_redacted_and_markup_in_a_tool_name_is_escaped(env):
    register_secret(SECRET)
    gw(env, "aaaaaa11")
    fake_approval(env.inbox("aaaaaa11"), tool="<script>alert(1)</script>", risk="write",
                  args={"token": SECRET, "cmd": f"curl -H 'x: {SECRET}'", "n": 1})
    c = env.client()
    api = c.get("/api/fleet/inbox")
    assert SECRET not in api.text and api.json()["items"][0]["args"]["n"] == 1
    page = c.get("/inbox").text
    assert SECRET not in page and "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    out = cli_out(env, ["inbox"]) + cli_out(env, ["inbox", "--json"])
    assert SECRET not in out


def cli_out(env, argv, capsys=None):
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        try:
            cli.main(["--config", str(env.cfgfile), *argv])
        except SystemExit as e:
            assert e.code in (0, None)
    return buf.getvalue()


@pytest.mark.req("INB-3")
def test_nav_badge_equals_the_item_count_on_every_page_and_is_absent_at_zero(env):
    gw(env, "aaaaaa11")
    c = env.client()
    pages = ("/", "/prod", "/settings", "/inbox")
    badge = re.compile(r'id=inbox-badge[^>]*>(\d+)<')
    for p in pages:
        assert "inbox-badge" not in c.get(p).text, p
    fake_approval(env.inbox("aaaaaa11"), tool="a")
    fake_approval(env.inbox("aaaaaa11"), tool="b")
    gw(env, "bbbbbb22")
    queue_proposal(env)
    n = c.get("/api/fleet/inbox").json()["count"]
    assert n == 3
    for p in pages:
        m = badge.search(c.get(p).text)
        assert m and int(m.group(1)) == n, p
    assert "<title>AirlockAI - Inbox (3)</title>" in c.get("/inbox").text


@pytest.mark.req("INB-4")
def test_a_done_unseen_session_is_listed_and_mark_seen_removes_it(env, monkeypatch):
    fake_session(env.tmp, "aaaaaa11", "sandbox", owner="alice")
    fd = FakeDocker({("inspect",): "/air-agent-aaaaaa11 true\n", ("stats",): "air-agent-aaaaaa11|50.0%|20MiB / 1GiB\n"})
    monkeypatch.setattr(session, "docker", fd)
    if True:  # noqa
        assert fleet.collect(env.cfg)[0].state == "working"
        fd.script[("stats",)] = "air-agent-aaaaaa11|0.0%|20MiB / 1GiB\n"
        c = env.client()
        api = c.get("/api/fleet/inbox").json()
        assert [(i["id"], i["kind"], i["session"], i["owner"]) for i in api["items"]] == [("done:aaaaaa11", "done", "aaaaaa11", "alice")]
        page = c.get("/inbox").text
        assert "Mark seen" in page and "Review changes" in page and "/sessions/aaaaaa11/peek" in page
        r = c.post("/api/fleet/inbox/done:aaaaaa11/decide", data={"decision": "seen"})
        assert r.status_code == 200
        assert c.get("/api/fleet/inbox").json()["count"] == 0
        assert [x["payload"]["decision"] for x in audit_rows("aaaaaa11") if x["kind"] == "inbox.decide"] == ["seen"]
        assert c.post("/api/fleet/inbox/done:aaaaaa11/decide", data={"decision": "seen"}).status_code == 404      # already seen


@pytest.mark.req("INB-1")
def test_pending_proposals_appear_and_decide_through_proposals_decide(env, monkeypatch):
    gw(env, "bbbbbb22", owner="bob")
    approve_route()
    pid = queue_proposal(env)
    c = env.client()
    its = c.get("/api/fleet/inbox").json()["items"]
    assert [(i["id"], i["kind"], i["owner"], i["node"], i["risk"]) for i in its] == [(f"proposal:{pid}:q0", "proposal", "bob", "uat", "mutating")]
    assert "orders_by_status" in its[0]["tool"] and its[0]["text"] == "orders per status"
    assert "orders_by_status" in c.get("/inbox").text
    called = []
    orig = inbox.PR.decide
    monkeypatch.setattr(inbox.PR, "decide", lambda *a, **k: called.append(k) or orig(*a, **k))
    r = c.post(f"/api/fleet/inbox/proposal:{pid}:q0/decide", data={"decision": "approved"})
    assert r.status_code == 200 and called and called[0]["approve"] == ["q0"] and called[0]["by"] == "alice"
    assert patternstore.PatternStore().get("orders_by_status").enabled
    assert c.get("/api/fleet/inbox").json()["count"] == 0
    assert any(x["kind"] == "inbox.decide" and x["payload"]["user"] == "alice" for x in audit_rows("bbbbbb22"))
    assert c.post(f"/api/fleet/inbox/proposal:{pid}:q0/decide", data={"decision": "approved"}).status_code == 409
    # a rejection of a second proposal needs the confirm field too
    pid2 = queue_proposal(env, task="again")
    assert c.post(f"/api/fleet/inbox/proposal:{pid2}:q0/decide", data={"decision": "rejected"}).status_code == 409
    assert c.post(f"/api/fleet/inbox/proposal:{pid2}:q0/decide", data={"decision": "rejected", "confirm": "1"}).status_code == 200
    assert patternstore.PatternStore().proposal(pid2)["items"][0]["decision"] == "rejected"


@pytest.mark.req("NFR-1")
def test_decide_without_the_token_or_with_a_wrong_origin_is_refused(env, raw_ui):
    gw(env, "aaaaaa11")
    rec = fake_approval(env.inbox("aaaaaa11"), tool="t")
    f = env.inbox("aaaaaa11") / "approvals" / f"{rec['id']}.json"
    url = f"/api/fleet/inbox/approval:aaaaaa11:{rec['id']}/decide"
    base = "http://127.0.0.1:8800"
    app = ui.make_app(str(env.cfgfile), ui_token="t0k")
    stranger = TestClient(app, base_url=base, headers={"origin": base})
    assert stranger.post(url, data={"decision": "approved"}).status_code == 401           # no token cookie
    assert stranger.get("/inbox").status_code == 401 and stranger.get("/api/fleet/inbox").status_code == 401
    wrong = TestClient(app, base_url=base, cookies={"airlock_ui": "t0k"}, headers={"origin": "http://evil.example"})
    assert wrong.post(url, data={"decision": "approved"}).status_code == 403              # wrong Origin
    noorigin = TestClient(app, base_url=base, cookies={"airlock_ui": "t0k"})
    assert noorigin.post(url, data={"decision": "approved"}).status_code == 403            # no Origin
    assert TestClient(app, base_url="http://evil.example", cookies={"airlock_ui": "t0k"}).get("/inbox").status_code == 421   # Host
    assert json.loads(f.read_text())["state"] == "pending"
    ok = TestClient(app, base_url=base, cookies={"airlock_ui": "t0k"}, headers={"origin": base})
    assert ok.post(url, data={"decision": "approved"}).status_code == 200


def test_the_cli_lists_the_inbox_as_text_and_json(env):
    gw(env, "aaaaaa11")
    rec = fake_approval(env.inbox("aaaaaa11"), tool="kubectl.restart", risk="write")
    js = json.loads(cli_out(env, ["inbox", "--json"]))
    assert js["count"] == 1 and js["items"][0]["id"] == f"approval:aaaaaa11:{rec['id']}" and js["by_kind"] == env.client().get("/api/fleet/inbox").json()["by_kind"]
    txt = cli_out(env, ["inbox"])
    assert rec["id"] in txt and "kubectl.restart" in txt and "1 waiting" in txt
    assert cli_out(env, ["inbox"]).count("\x1b") == 0
