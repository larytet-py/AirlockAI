"""Fleet F11: network access requests (docs/fleet/FLEET_TESTPLAN.md T-F11-*)."""
import asyncio
import importlib
import io
import json
import os
import re
from contextlib import redirect_stdout

import pytest

from airlock import audit, cli, egress_proxy, fleet, inbox, mcpreg, netaccess, replay, session
from airlock import config as C
from airlock.config import ConfigError, register_secret
from fleet_helpers import SECRET, FakeClock
from test_fleet_spawn import HDR, ROLES, env  # noqa: F401  (the fixture and constants of F5)

SB, SB2 = "aaaaaa11", "bbbbbb22"
H = "api.example.test"


@pytest.fixture
def n(env):
    """env plus a running sandbox session of alice with the network-access wiring (egress file, base allowlist) and helpers."""
    env.conf()

    def mk(sid=SB, owner="alice", **kw):
        f = env.tmp / "sessions" / sid / "session.json"
        fields = {"status": "running", "egress_file": True, "allow_base": ["api.anthropic.com:443"], "allow": ["api.anthropic.com:443"],
                  "started_at": 1_700_000_000.0, **kw}
        if f.exists():                                              # change an existing record (owner, visibility)
            st = {**json.loads(f.read_text()), "owner": owner, **fields}
            f.write_text(json.dumps(st))
        else:
            st = env.sess(sid, owner=owner, **fields)
        d = env.tmp / "sessions" / sid / "egress"
        d.mkdir(exist_ok=True)
        (d / "allow").write_text("")
        return st
    env.mk = mk
    env.mk()
    env.tool = lambda sid=SB, cfg=None: netaccess.NetTool(sid, audit.Audit(sid), cfg)
    env.ask = lambda host=H, port=443, reason="to run the tests", sid=SB: json.loads(env.tool(sid).call(
        "request_access", {"host": host, "port": port, "reason": reason})["result"])
    env.allow = lambda sid=SB: (env.tmp / "sessions" / sid / "egress" / "allow").read_text().split()
    env.files = lambda sid=SB: sorted(p.name for p in (env.tmp / "sessions" / sid / "access").glob("*.json")) \
        if (env.tmp / "sessions" / sid / "access").exists() else []
    env.kinds = lambda sid=SB, prefix="egress.": [x for x in env.audit(sid) if x["kind"].startswith(prefix)]
    env.status = lambda rid, sid=SB: json.loads(env.tool(sid).call("access_status", {"id": rid})["result"])["status"]
    env.cli = lambda *argv: cli_out(env, list(argv))
    return env


def cli_out(env, argv):
    buf = io.StringIO()
    code = 0
    with redirect_stdout(buf):
        try:
            cli.main(["--config", str(env.cfgfile), *argv])
        except SystemExit as e:
            code = e.code or 0
    return code, buf.getvalue()


# ---------------------------------------------------------------------------------------------------- T-F11-1

@pytest.mark.req("NET-1")
def test_request_access_files_a_pending_request_and_grants_nothing(n):
    tools = {t.name for t in n.tool().list_tools()}
    assert tools == {"request_access", "access_status"}
    out = n.ask()
    assert out["status"] == "pending" and re.fullmatch(r"[0-9a-f]{12}", out["id"])
    assert n.allow() == [] and n.files() == [f"{out['id']}.json"]                    # the file allow list is untouched
    rec = json.loads((n.tmp / "sessions" / SB / "access" / f"{out['id']}.json").read_text())
    assert (rec["host"], rec["port"], rec["state"], rec["reason"]) == (H, 443, "pending", "to run the tests")
    assert n.status(out["id"]) == "pending"
    assert [x["kind"] for x in n.kinds()] == ["egress.request"] and n.audit(SB)[-1]["actor"] == "agent"


@pytest.mark.req("NET-1")
def test_access_status_follows_granted_denied_and_expired(n):
    with FakeClock() as clock:
        g, d, x = n.ask(H), n.ask("b.example.test"), n.ask("c.example.test")
        netaccess.decide(n.cfg, SB, g["id"], "approved", "alice")
        netaccess.decide(n.cfg, SB, d["id"], "rejected", "alice")
        assert (n.status(g["id"]), n.status(d["id"]), n.status(x["id"])) == ("granted", "denied", "pending")
        clock.advance(netaccess.DEFAULT_TIMEOUT_S + 1)                            # nobody decided x; g (1 h) is still live
        assert (n.status(g["id"]), n.status(x["id"])) == ("granted", "expired")
        clock.advance(3600)
        assert n.status(g["id"]) == "expired"                                    # the grant ran out
    assert not n.tool().call("access_status", {"id": "nope"})["ok"]
    assert not n.tool().call("access_status", {"id": "0" * 12})["ok"]
    assert not n.tool().call("request_access", {"host": H, "port": 443})["ok"]       # reason is required
    assert not n.tool().call("request_access", {"host": H, "port": 443, "reason": "x", "extra": 1})["ok"]
    assert not n.tool().call("other", {})["ok"]


@pytest.mark.req("NET-1")
def test_a_repeat_of_a_pending_request_returns_the_same_id_and_a_stopped_session_cannot_ask(n):
    a = n.ask()
    assert n.ask()["id"] == a["id"] and len(n.files()) == 1
    n.mk("dddddd44", status="stopped")
    assert not n.tool("dddddd44").call("request_access", {"host": H, "port": 443, "reason": "x"})["ok"]
    n.sess("eeeeee55", owner="alice", status="running")                                  # a session started before the wiring existed
    assert not n.tool("eeeeee55").call("request_access", {"host": H, "port": 443, "reason": "x"})["ok"]
    assert not (n.tmp / "sessions" / "eeeeee55" / "access").exists()
    assert not n.tool().call("request_access", {"host": "api.anthropic.com", "port": 443, "reason": "x"})["ok"]    # already allowed


# ---------------------------------------------------------------------------------------------------- T-F11-2

@pytest.mark.req("NET-2")
@pytest.mark.req("INB-1")
def test_the_inbox_lists_the_request_and_the_nav_count_includes_it(n):
    base = inbox.count(n.cfg)
    r = n.ask(reason="fetch the docs")
    its = [i for i in inbox.items(n.cfg) if i.kind == "net"]
    assert len(its) == 1 and inbox.count(n.cfg) == base + 1
    i = its[0]
    assert i.id == f"net:{SB}:{r['id']}" and i.session == SB and i.owner == "alice" and i.age >= 0
    assert i.tool == f"wants network: {H}:443" and i.text == "fetch the docs" and i.args == {"host": H, "port": 443}
    assert set(i.decisions) == {"approved", "session", "rejected"}
    page = n.client().get("/inbox").text
    assert f"wants network: {H}:443" in page and "reason: fetch the docs" in page and SB in page and "Approve" in page and "Peek" in page
    assert re.search(r"id=inbox-badge[^>]*>(\d+)<", page).group(1) == str(base + 1)
    snap = inbox.snapshot(n.cfg)
    assert snap["by_kind"]["net"] == 1


@pytest.mark.req("NET-2")
@pytest.mark.req("INB-2")
def test_approve_and_a_two_click_reject_use_the_decision_path_and_audit_the_user(n):
    c = n.client()
    a, b = n.ask(H), n.ask("b.example.test")
    key = lambda r: f"net:{SB}:{r['id']}"       # noqa: E731
    out = c.post(f"/api/fleet/inbox/{key(a)}/decide", data={"decision": "approved"}, headers={"accept": "application/json"})
    assert out.status_code == 200 and out.json()["decision"] == "approved"
    assert f"{H}:443" in n.allow()
    q = c.post(f"/api/fleet/inbox/{key(b)}/decide", data={"decision": "rejected"}, headers={"accept": "application/json"})
    assert q.status_code == 409 and q.json()["confirm_required"] and n.status(b["id"]) == "pending"        # the first click only asks
    ok = c.post(f"/api/fleet/inbox/{key(b)}/decide", data={"decision": "rejected", "confirm": "1"}, headers={"accept": "application/json"})
    assert ok.status_code == 200 and n.status(b["id"]) == "denied"
    again = c.post(f"/api/fleet/inbox/{key(a)}/decide", data={"decision": "approved"}, headers={"accept": "application/json"})
    assert again.status_code == 409 and "already" in again.json()["error"]
    dec = [x for x in n.audit(SB) if x["kind"] == "inbox.decide"]
    assert [(x["payload"]["user"], x["payload"]["item_kind"], x["payload"]["decision"]) for x in dec] == [("alice", "net", "approved"), ("alice", "net", "rejected")]
    until_stop = n.ask("c.example.test")
    c.post(f"/api/fleet/inbox/{key(until_stop)}/decide", data={"decision": "session"}, headers={"accept": "application/json"})
    rec = netaccess.get(SB, until_stop["id"])
    assert rec["state"] == "granted" and rec["expires_at"] == 0 and rec["ttl"] == 0                    # "Until session stops"


# ---------------------------------------------------------------------------------------------------- T-F11-3

@pytest.mark.req("NET-3")
def test_approve_appends_exactly_host_port_and_the_proxy_allows_it_without_a_restart(n, monkeypatch):
    n.mk(SB, allow=["api.anthropic.com:443", "mcp.example.test:443"])                              # an MCP server is connected: its own line
    (n.tmp / "sessions" / SB / "egress" / "allow").write_text("mcp.example.test:443\n")
    r = n.ask()
    monkeypatch.setattr(egress_proxy, "ALLOW_FILE", str(n.tmp / "sessions" / SB / "egress" / "allow"))
    monkeypatch.setattr(egress_proxy, "ALLOW", {"api.anthropic.com:443"})
    assert not egress_proxy.allowed(f"{H}:443")
    with FakeClock() as clock:
        netaccess.decide(n.cfg, SB, r["id"], "approved", "alice")
        assert n.allow() == [f"{H}:443", "mcp.example.test:443"]                                   # exactly the target, the MCP line kept
        assert (n.tmp / "sessions" / SB / "egress" / "allow").read_text() == f"{H}:443\nmcp.example.test:443\n"
        assert egress_proxy.allowed(f"{H}:443") and egress_proxy.allowed("mcp.example.test:443")
        assert not egress_proxy.allowed(f"{H}:80") and not egress_proxy.allowed(f"x.{H}:443")
        clock.advance(3601)
        netaccess.sweep(n.cfg, force=True)
        assert n.allow() == ["mcp.example.test:443"] and not egress_proxy.allowed(f"{H}:443")      # expiry removes the line
        assert not list((n.tmp / "sessions" / SB / "egress").glob("*.tmp"))                        # atomic: no temp file left
    g = [x for x in n.kinds() if x["kind"] == "egress.grant"][0]["payload"]
    assert (g["user"], g["host"], g["port"], g["ttl"], g["request"]) == ("alice", H, 443, 3600, r["id"]) and g["reason"] == "to run the tests"
    assert [x["kind"] for x in n.kinds()][-1] == "egress.expired"


@pytest.mark.req("NET-3")
def test_a_grant_survives_an_mcp_connect_and_disconnect_and_ttl_zero_lasts_until_stop(n):
    n.mk("dddddd44", template="dev", mcp=[])
    r = n.ask(sid="dddddd44")
    netaccess.decide(n.cfg, "dddddd44", r["id"], "approved", "alice", ttl=0)
    with FakeClock() as clock:
        clock.advance(10 * 86400)
        netaccess.sweep(n.cfg, force=True)
        assert n.allow("dddddd44") == [f"{H}:443"]                                              # 0 = until stop: never expires
    mcpreg.write_allow("dddddd44", ["mcp.example.test:443"])                                     # what connect and disconnect do
    assert n.allow("dddddd44") == [f"{H}:443", "mcp.example.test:443"]
    mcpreg.write_allow("dddddd44", [])
    assert n.allow("dddddd44") == [f"{H}:443"]


# ---------------------------------------------------------------------------------------------------- T-F11-4

@pytest.mark.req("NET-3")
def test_reject_and_expiry_are_audited_and_the_agent_sees_denied_or_expired(n):
    with FakeClock() as clock:
        r, x = n.ask(H), n.ask("b.example.test")
        netaccess.decide(n.cfg, SB, r["id"], "rejected", "alice")
        assert n.status(r["id"]) == "denied" and n.allow() == []
        clock.advance(netaccess.DEFAULT_TIMEOUT_S + 5)
        out = netaccess.sweep(n.cfg, force=True)
        assert out["expired_pending"] == 1 and n.status(x["id"]) == "expired"
        with pytest.raises(ConfigError, match="already expired"):
            netaccess.decide(n.cfg, SB, x["id"], "approved", "alice")
        assert n.allow() == []
        assert [i for i in inbox.items(n.cfg) if i.kind == "net"] == []
    ev = {k["kind"]: k["payload"] for k in n.kinds() if k["kind"] in ("egress.deny", "egress.expired")}
    assert ev["egress.deny"]["user"] == "alice" and ev["egress.deny"]["host"] == H and ev["egress.expired"]["was"] == "pending"
    assert ev["egress.expired"]["host"] == "b.example.test"


# ---------------------------------------------------------------------------------------------------- T-F11-5

BAD = [
    ("93.184.216.34", 443), ("127.0.0.1", 443), ("169.254.169.254", 80), ("10.1.2.3", 22), ("192.168.1.1", 443), ("172.16.0.1", 443),
    ("::1", 443), ("[::1]", 443), ("fe80::1", 443), ("fd00::1", 443), ("127.1", 80), ("0x7f.0.0.1", 80), ("2130706433", 80), ("1.2.3.4.5", 80),
    ("*.example.test", 443), ("*", 443), ("a*b.example.test", 443),
    ("https://api.example.test", 443), ("api.example.test/path", 443), ("user@api.example.test", 443), ("api.example.test:443", 443),
    ("api.example.test.", 443), (" api.example.test", 443), ("api.example.test\n", 443), ("api.exa mple.test", 443), ("-a.example.test", 443),
    ("a..example.test", 443), ("", 443), (None, 443), (5, 443), ("a" * 64 + ".example.test", 443), (("a" * 60 + ".") * 5 + "test", 443),
    ("localhost", 80), ("foo.localhost", 80), ("printer.local", 80), ("db.internal", 5432), ("metadata.google.internal", 80),
    ("metadata", 80), ("instance-data", 80), ("kubernetes.default.svc", 443), ("nohost", 443), ("x.home.arpa", 80), ("x.lan", 80),
    (H, 0), (H, 65536), (H, -1), (H, "0"), (H, "65536"), (H, "4 43"), (H, "x"), (H, True), (H, 4.5), (H, None), (H, [443]),
]


@pytest.mark.req("NET-4")
@pytest.mark.parametrize("host,port", BAD, ids=[repr(b)[:50] for b in BAD])
def test_validation_refuses_when_filed_and_when_approved(n, host, port):
    out = n.tool().call("request_access", {"host": host, "port": port, "reason": "x"})
    assert out["ok"] is False and n.files() == [] and n.allow() == []
    with pytest.raises(ConfigError):
        netaccess.validate_target(host, port, n.cfg)


@pytest.mark.req("NET-4")
def test_a_good_target_is_normalised_and_the_control_plane_names_are_refused(n, monkeypatch):
    assert netaccess.validate_target("API.Example.TEST", "443", n.cfg) == ("api.example.test", 443)
    assert netaccess.validate_target("a-b.c1.example.test", 65535)[1] == 65535
    cfg = n.conf("fleet:\n  control_hosts: [console.example.test]\n")
    for h in ("console.example.test", "x.console.example.test"):
        with pytest.raises(ConfigError, match="never be granted"):
            netaccess.validate_target(h, 443, cfg)
    import socket
    monkeypatch.setattr(socket, "gethostname", lambda: "ctl.example.test")                           # this host's own name is the control plane
    for h in ("ctl.example.test", "ui.ctl.example.test"):
        with pytest.raises(ConfigError, match="never be granted"):
            netaccess.validate_target(h, 443)


@pytest.mark.req("NET-4")
def test_approval_validates_again_and_a_hand_edited_request_file_is_refused(n, monkeypatch):
    r = n.ask()
    f = n.tmp / "sessions" / SB / "access" / f"{r['id']}.json"
    good = json.loads(f.read_text())
    for host, port in (("169.254.169.254", 80), ("10.0.0.5", 443), ("evil.localhost", 443), ("x.example.test", 70000), ("*.example.test", 443)):
        f.write_text(json.dumps({**good, "host": host, "port": port}))
        with pytest.raises(ConfigError, match="request file refused"):
            netaccess.decide(n.cfg, SB, r["id"], "approved", "alice")
        assert n.allow() == [] and netaccess.requests(SB) == [] and [i for i in inbox.items(n.cfg) if i.kind == "net"] == []   # hidden, not listed
    for bad in ("not json", json.dumps([1]), json.dumps({**good, "id": "ffffffffffff"}), json.dumps({**good, "state": "granted-ish"}), "{}"):
        f.write_text(bad)
        assert netaccess.get(SB, r["id"]) is None
        assert netaccess.active_grants(SB) == []
    f.write_text("x" * 20000)
    assert netaccess.get(SB, r["id"]) is None                                                    # too big to be ours
    f.unlink()
    f.symlink_to(n.tmp / "airlock.yaml")                                                         # a symlink is not a request
    assert netaccess.get(SB, r["id"]) is None
    f.unlink()
    f.write_text(json.dumps({**good, "state": "granted", "host": "10.0.0.5", "expires_at": 0}))   # a forged grant is not in the allow file
    netaccess.sweep(n.cfg, force=True)
    mcpreg.write_allow(SB, [])
    assert n.allow() == []
    f.write_text(json.dumps({**good, "state": "granted", "expires_at": 0, "reason": "ok\x00\x1b[31m" + "z" * 400}))
    mcpreg.write_allow(SB, [])
    assert n.allow() == [f"{H}:443"] and len(netaccess.get(SB, r["id"])["reason"]) <= 300
    monkeypatch.setattr(netaccess, "resolve", lambda host: ["10.0.0.9"])                          # a public-looking name that resolves private
    r2 = n.ask("b.example.test")
    with pytest.raises(ConfigError, match="resolves to a loopback, link-local or private"):
        netaccess.decide(n.cfg, SB, r2["id"], "approved", "alice")
    assert "b.example.test:443" not in n.allow()


# ---------------------------------------------------------------------------------------------------- T-F11-6

@pytest.mark.req("NET-4")
@pytest.mark.req("NFR-5")
def test_the_reason_is_cleaned_truncated_redacted_and_stays_text(n):
    register_secret(SECRET)
    evil = f'<img src=x onerror="window.__pwned=1"><script>alert(1)</script>'
    text = f"line1\nline2\ttab\x00\x07\x1b[31mred‮​ {evil} token {SECRET} " + "z" * 600
    assert "\n" not in netaccess.clean_reason(text) and "\x00" not in netaccess.clean_reason(text)
    r = n.ask(reason=text)
    rec = netaccess.get(SB, r["id"])["reason"]
    assert len(rec) == 300 and SECRET not in rec and "\x1b" not in rec and "‮" not in rec and "​" not in rec
    assert rec.startswith("line1 line2 tab") and "***" in netaccess.clean_reason(f"a {SECRET} b")
    assert SECRET not in (n.tmp / "sessions" / SB / "access" / f"{r['id']}.json").read_text()
    assert SECRET not in json.dumps(n.audit(SB))
    short = n.ask("b.example.test", reason=f'<img src=x onerror="window.__pwned=1"><script>alert(1)</script> {SECRET}')
    page = n.client().get("/inbox").text
    assert "<img src=x onerror" not in page and "<script>alert(1)</script>" not in page and SECRET not in page
    assert "&lt;img src=x onerror=" in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    api = n.client().get("/api/fleet/inbox").text
    assert SECRET not in api and short["id"] in api
    assert SECRET not in n.cli("inbox")[1] + n.cli("access", "list")[1] + n.cli("access", "list", "--json")[1]
    assert netaccess.clean_reason(None) == "" and netaccess.clean_reason(12) == "12"


# ---------------------------------------------------------------------------------------------------- T-F11-7

@pytest.mark.req("NET-5")
def test_at_most_five_pending_and_a_recent_denial_is_answered_without_a_new_item(n):
    with FakeClock() as clock:
        ids = [n.ask(f"h{i}.example.test") for i in range(5)]
        out = n.tool().call("request_access", {"host": "h6.example.test", "port": 443, "reason": "x"})
        assert out["ok"] is False and "too many" in out["error"] and len(n.files()) == 5                # the sixth is refused
        netaccess.decide(n.cfg, SB, ids[0]["id"], "rejected", "alice")
        clock.advance(60)
        again = n.ask("h0.example.test")
        assert {k: again[k] for k in ("id", "status", "host", "port")} == {"id": ids[0]["id"], "status": "denied", "host": "h0.example.test", "port": 443}
        assert len(n.files()) == 5 and len([i for i in inbox.items(n.cfg) if i.kind == "net"]) == 4
        assert n.ask("h6.example.test")["status"] == "pending"                                          # a slot is free again
        clock.advance(netaccess.DENY_WINDOW_S)
        netaccess.decide(n.cfg, SB, ids[1]["id"], "rejected", "alice")                                   # (a slot is needed: five are waiting)
        assert n.ask("h0.example.test", reason="again")["status"] == "pending"                          # ten minutes later it may ask again
    # the limit is per session
    n.mk(SB2)
    assert n.ask(sid=SB2)["status"] == "pending"


# ---------------------------------------------------------------------------------------------------- T-F11-8

@pytest.mark.req("NET-5")
@pytest.mark.req("GOV-1")
def test_roles_viewer_sees_without_buttons_stranger_and_hidden_are_refused(n):
    n.conf(ROLES)
    n.mk(SB, owner="alice", visibility="team")
    n.mk(SB2, owner="alice", visibility="private")
    r, h = n.ask(), n.ask(sid=SB2)
    key, hkey = f"net:{SB}:{r['id']}", f"net:{SB2}:{h['id']}"
    c = n.client()
    j = {"accept": "application/json"}

    def post(who, k, **data):
        return c.post(f"/api/fleet/inbox/{k}/decide", data={"decision": "approved", **data}, headers={HDR: who, **j})
    page = c.get("/inbox", headers={HDR: "vera"}).text                      # a viewer sees the team session's request, no buttons
    assert key in page and "you can see this, not decide it" in page and ">Approve<" not in page and hkey not in page
    assert [i["id"] for i in c.get("/api/fleet/inbox", headers={HDR: "vera"}).json()["items"] if i["kind"] == "net"] == [key]
    assert c.get("/api/fleet/inbox", headers={HDR: "vera"}).json()["items"][0]["decisions"] == []
    v = post("vera", key)
    assert v.status_code == 403 and n.allow() == [] and n.status(r["id"]) == "pending"
    s = post("carol", key)                                                    # a stranger cannot even see it: the same answer as an unknown item
    unknown = post("carol", f"net:{SB}:ffffffffffff")
    assert s.status_code == 404 and unknown.status_code == 404 and s.json() == unknown.json()
    hid = post("vera", hkey)                                                  # a hidden session (private to alice) is a 404
    assert hid.status_code == 404 and hid.json()["error"] == "unknown inbox item"
    assert post("vera", f"net:{SB2}:ffffffffffff").json() == hid.json()
    ok = post("olga", key)                                                    # an operator decides
    assert ok.status_code == 200 and f"{H}:443" in n.allow()
    own = post("alice", hkey)                                                 # and so does the owner
    assert own.status_code == 200
    assert netaccess.get(SB2, h["id"])["decided_by"] == "alice" and netaccess.get(SB, r["id"])["decided_by"] == "olga"
    with pytest.raises(fleet.AccessError):
        netaccess.add(n.cfg, SB, f"{H}:8443", "vera")


# ---------------------------------------------------------------------------------------------------- T-F11-9 and T-F11-11

def fresh_proxy(monkeypatch, log, allow=""):
    monkeypatch.setenv("ALLOW", allow or "api.anthropic.com:443")
    monkeypatch.setenv("DENIED_LOG", str(log))
    proxy = importlib.import_module("airlock.egress_proxy")
    return importlib.reload(proxy)


@pytest.mark.req("NET-6")
def test_the_proxy_denied_log_is_bounded_folded_and_free_of_control_text(monkeypatch, tmp_path):
    log = tmp_path / "denied"
    p = fresh_proxy(monkeypatch, log)
    for i in range(5000):
        p.note_denied(f"host{i}.example.test:443", "not-allowed")                  # a hostile agent tries to fill the disk
    p.note_denied("same.example.test:443", "not-allowed")
    for _ in range(999):
        p.note_denied("same.example.test:443", "not-allowed")
    p.note_denied("evil\x1b[31m\n" + "A" * 5000 + ":443", "not-allowed")
    p.note_denied("sk-planted-0123456789.example.test:443", "not-allowed")
    assert p.flush_denied() and not p.flush_denied()                                 # nothing new: nothing written
    lines = log.read_text().splitlines()
    assert len(lines) <= p.DENIED_MAX and log.stat().st_size <= p.DENIED_MAX * 300
    assert all(len(ln) <= 300 for ln in lines)
    rows = [json.loads(ln) for ln in lines]
    same = [r for r in rows if r["target"] == "same.example.test:443"][0]
    assert same["count"] == 1000                                                      # folded into one line with a count
    assert not any("\x1b" in ln or "\\n" in ln for ln in lines)
    assert not (tmp_path / "denied.tmp").exists()                                     # replaced atomically
    importlib.reload(p)                                                               # without DENIED_LOG nothing is written
    monkeypatch.delenv("DENIED_LOG")
    q = importlib.reload(p)
    q.note_denied("a.example.test:443", "x")
    assert q.flush_denied() is False


@pytest.mark.req("NET-6")
@pytest.mark.req("OBS-1")
def test_the_controller_turns_the_denied_log_into_folded_audit_events_and_replay_marks_them(n):
    d = n.tmp / "sessions" / SB / "egress-log"
    d.mkdir()

    def write(rows):
        (d / "denied").write_text("".join(json.dumps({"ts": 1_700_000_000 + i, "target": t, "count": c, "reason": "not-allowed"}) + "\n"
                                           for i, (t, c) in enumerate(rows)))
    write([("evil.example.test:443", 3), ("other.example.test:22", 1)])
    assert netaccess.sweep(n.cfg, force=True)["denied_events"] == 2
    ev = [x["payload"] for x in n.kinds(prefix="egress.denied")]
    assert {(e["host"], e["port"], e["count"]) for e in ev} == {("evil.example.test", 443, 3), ("other.example.test", 22, 1)}
    netaccess.sweep(n.cfg, force=True)
    assert len(n.kinds(prefix="egress.denied")) == 2                                  # the same counts again: no new event
    write([("evil.example.test:443", 10), ("other.example.test:22", 1)])
    netaccess.sweep(n.cfg, force=True)
    new = n.kinds(prefix="egress.denied")[2:]
    assert [(x["payload"]["host"], x["payload"]["count"], x["payload"]["total"]) for x in new] == [("evil.example.test", 7, 10)]
    write([("evil.example.test:443", 2)])                                             # the proxy restarted: counts began again
    netaccess.sweep(n.cfg, force=True)
    assert n.kinds(prefix="egress.denied")[-1]["payload"]["count"] == 2
    (d / "denied").write_text("garbage\n" + json.dumps({"target": "<b>x</b>", "count": 1}) + "\n" + json.dumps({"target": "a.test:1", "count": -4}) + "\n" +
                              json.dumps({"target": "ok.example.test:443", "count": 10**12}) + "\n")
    before = len(n.kinds(prefix="egress.denied"))
    netaccess.sweep(n.cfg, force=True)
    assert len(n.kinds(prefix="egress.denied")) == before                              # hostile lines are ignored
    out = replay.replay(SB, kinds={"egress"})
    den = [e for e in out["events"] if e["kind"] == "egress.denied"]
    assert den and all(e["lane"] == "egress" and e["denied"] for e in den) and out["denied"] == len(den)
    (d / "denied").write_text("".join(json.dumps({"target": f"h{i}.example.test:443", "count": 1}) + "\n" for i in range(200)))
    before = len(n.kinds(prefix="egress.denied"))
    netaccess.sweep(n.cfg, force=True)
    assert len(n.kinds(prefix="egress.denied")) - before == netaccess.DENIED_EVENTS_PER_INGEST   # one sweep writes a bounded number of events


@pytest.mark.req("NET-6")
def test_the_egress_lane_shows_the_request_grant_deny_expire_and_revoke_events(n):
    r, x = n.ask(), n.ask("b.example.test")
    netaccess.decide(n.cfg, SB, r["id"], "approved", "alice")
    netaccess.decide(n.cfg, SB, x["id"], "rejected", "alice")
    netaccess.revoke(SB, "stop", "alice")
    out = replay.replay(SB, kinds={"egress"})
    marks = {e["kind"]: e["denied"] for e in out["events"]}
    assert marks == {"egress.request": False, "egress.grant": False, "egress.deny": True, "egress.revoke": False}
    assert out["lanes"]["egress"] == 5 and out["chain"]["ok"]


@pytest.mark.req("NET-6")
@pytest.mark.req("NET-8")
def test_a_refused_connect_answers_403_naming_request_access_and_lands_in_the_log(monkeypatch, tmp_path):
    log = tmp_path / "denied"
    allow = tmp_path / "allow"
    allow.write_text("")
    monkeypatch.setenv("ALLOW_FILE", str(allow))
    p = fresh_proxy(monkeypatch, log)

    async def connect(port, target):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        head = await r.readuntil(b"\r\n\r\n")
        n = int(re.search(rb"Content-Length: (\d+)", head).group(1))
        body = await r.readexactly(n)
        w.close()
        return head, body

    async def run():
        srv = await asyncio.start_server(p.handle, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        head, body = await connect(port, "blocked.example.test:443")
        assert head.startswith(b"HTTP/1.1 403") and b"request_access" in body and b"blocked.example.test:443" in body
        assert b"text/plain" in head
        await connect(port, "blocked.example.test:443")
        _, body = await connect(port, "ev\x01il<script>.example.test:443")
        assert b"<script>" not in body and b"\x01" not in body
        srv.close()
    asyncio.run(run())
    assert p.flush_denied()
    rows = {json.loads(ln)["target"]: json.loads(ln) for ln in log.read_text().splitlines()}
    assert rows["blocked.example.test:443"]["count"] == 2 and rows["blocked.example.test:443"]["reason"] == "not-allowed"


# ---------------------------------------------------------------------------------------------------- T-F11-10

@pytest.fixture
def started(n):
    """A session started through start_session from template `dev` (it has the docs MCP server), with grants possible."""
    def start(mcp=("docs",)):
        return session.start_session(n.cfg, ["JohnTestApi"], mount_names=[], fleet={"owner": "alice", "template": "dev", "mcp": list(mcp)})
    n.start = start
    return n


@pytest.mark.req("NET-7")
def test_stop_sleep_and_kill_remove_grants_and_keep_the_mcp_lines_until_their_own_revoke(started):
    n = started
    st = n.start()
    sid = st["id"]
    d = n.tmp / "sessions" / sid
    assert (d / "egress-log").is_dir() and oct((d / "egress-log").stat().st_mode & 0o777) == "0o777"
    run = next(c for c in n.fd.calls if c[0] == "run" and f"air-egress-{sid}" in c)
    assert f"{d / 'egress'}:/egress:ro" in run and f"{d / 'egress-log'}:/egress-log" in run and "DENIED_LOG=/egress-log/denied" in run
    agent = next(c for c in n.fd.calls if c[0] == "run" and f"air-agent-{sid}" in c)
    assert f"{d}:/airlock:ro" in agent and not any(x.startswith("-v") and "egress" in x for x in agent)     # the agent mounts the session read-only
    out = netaccess.add(n.cfg, sid, f"{H}:443", "alice")
    assert out["state"] == "granted" and (d / "egress" / "allow").read_text().split() == [f"{H}:443", "mcp.example.test:443"]
    assert netaccess.revoke(sid, "test", "alice") == [f"{H}:443"]
    assert (d / "egress" / "allow").read_text().split() == ["mcp.example.test:443"]                  # the MCP line stays
    assert netaccess.revoke(sid, "again") == [] and len(n.kinds(sid, "egress.revoke")) == 1
    # stop: the grant goes, then the MCP lines by their own revoke
    netaccess.add(n.cfg, sid, f"{H}:443", "alice")
    session.stop_session(n.cfg, sid)
    assert (d / "egress" / "allow").read_text() == "" and netaccess.active_grants(sid) == []
    assert [x["payload"]["hosts"] for x in n.kinds(sid, "egress.revoke")] == [[f"{H}:443"], [f"{H}:443"]]
    session.stop_session(n.cfg, sid)
    assert len(n.kinds(sid, "egress.revoke")) == 2                                                  # a second stop audits nothing more
    assert not any(r["state"] == "granted" for r in netaccess.requests(sid))
    with pytest.raises(ConfigError):                                                                 # a stopped session takes no new grant
        netaccess.add(n.cfg, sid, "z.example.test:443", "alice")


@pytest.mark.req("NET-7")
def test_kill_and_sleep_revoke_once_and_a_woken_session_starts_without_grants(started):
    n = started
    st = n.start(mcp=())
    sid = st["id"]
    r = n.ask(sid=sid)
    netaccess.decide(n.cfg, sid, r["id"], "approved", "alice")
    p = n.ask("b.example.test", sid=sid)
    session.sleep_session(n.cfg, sid)                                                                # sleep = stop
    assert netaccess.active_grants(sid) == [] and n.status(r["id"], sid) == "expired" and n.status(p["id"], sid) == "expired"
    assert [x["payload"] for x in n.kinds(sid, "egress.revoke")][0]["pending_dropped"] == 1
    woke = session.wake_session(n.cfg, n.cfgfile, sid, "alice")
    assert woke["status"] == "running"
    assert (n.tmp / "sessions" / sid / "egress" / "allow").read_text() == ""                          # no grants came back
    assert netaccess.active_grants(sid) == [] and len(n.kinds(sid, "egress.revoke")) == 1
    r2 = n.ask("c.example.test", sid=sid)
    netaccess.decide(n.cfg, sid, r2["id"], "approved", "alice")
    session.kill_session(n.cfg, sid, "alice")
    assert netaccess.active_grants(sid) == [] and len(n.kinds(sid, "egress.revoke")) == 2            # kill + the stop inside it: audited once
    assert [x["payload"]["reason"] for x in n.kinds(sid, "egress.revoke")][-1] == "kill"
    assert (n.tmp / "sessions" / sid / "egress" / "allow").read_text() == ""


# ---------------------------------------------------------------------------------------------------- T-F11-12

@pytest.mark.req("NET-9")
def test_cli_list_grant_deny_and_add_with_json(n):
    r, x = n.ask(), n.ask("b.example.test", reason="second\nline")
    code, out = n.cli("access", "list")
    assert code == 0 and H in out and "b.example.test" in out and "pending" in out and "second line" in out and "2 request(s)" in out
    code, js = n.cli("access", "list", "--json", "--session", SB)
    rows = json.loads(js)["requests"]
    assert code == 0 and {(q["host"], q["state"]) for q in rows} == {(H, "pending"), ("b.example.test", "pending")} and all(q["can_decide"] for q in rows)
    code, out = n.cli("access", "grant", r["id"], "--ttl", "120", "--json")
    g = json.loads(out)
    assert code == 0 and g["state"] == "granted" and g["ttl"] == 120 and g["session"] == SB and f"{H}:443" in n.allow()
    assert n.cli("access", "deny", f"{SB}/{x['id']}")[0] == 0 and n.status(x["id"]) == "denied"
    code, out = n.cli("access", "add", SB, "c.example.test:8443", "--ttl", "0")
    assert code == 0 and "granted c.example.test:8443" in out and "c.example.test:8443" in n.allow()
    assert netaccess.requests(SB)[-1]["expires_at"] == 0
    assert n.cli("access", "add", SB, "10.0.0.1:22")[0] == 2                                           # same validation
    assert n.cli("access", "add", SB, "169.254.169.254:80")[0] == 2 and n.cli("access", "add", SB, "nocolon")[0] == 2
    assert n.cli("access", "add", SB, "x.example.test:99999")[0] == 2
    assert n.cli("access", "grant", r["id"])[0] == 2                                                   # already granted
    assert n.cli("access", "grant", "ffffffffffff")[0] == 2
    assert n.cli("access", "add", "nosuchsession", "x.example.test:443")[0] == 2
    assert n.cli("access", "add", SB, "x.example.test:443", "--ttl", "99999999")[0] == 2
    ev = [(k["kind"], k["payload"]["user"], k["payload"].get("direct")) for k in n.kinds() if k["kind"] in ("egress.grant", "egress.deny")]
    assert ev == [("egress.grant", "alice", None), ("egress.deny", "alice", None), ("egress.grant", "alice", True)]
    assert n.cli("access", "list", "extra")[0] == 2


@pytest.mark.req("NET-9")
def test_cli_respects_roles(n):
    n.conf(ROLES.replace("users: {olga: operator, vera: viewer}", "users: {olga: operator, vera: viewer, alice: viewer}"))
    n.mk(SB, owner="bob", visibility="team")
    n.ask()
    assert n.cli("access", "add", SB, "x.example.test:443")[0] == 2            # alice is a viewer of bob's session
    n.mp.setenv("AIRLOCK_USER", "olga")
    assert n.cli("access", "add", SB, "x.example.test:443")[0] == 0           # an operator may
    assert "x.example.test:443" in n.allow()


# ---------------------------------------------------------------------------------------------------- compatibility and wiring

@pytest.mark.req("NET-1")
def test_old_sessions_and_configs_load_unchanged_and_the_proxy_starts_with_only_allow(n, monkeypatch):
    n.sess("dddddd44", owner="alice", status="running")                             # no egress_file, no access dir, no egress-log
    assert netaccess.requests("dddddd44") == [] and netaccess.active_grants("dddddd44") == []
    assert netaccess.revoke("dddddd44") == [] and netaccess.sweep(n.cfg, force=True) is not None
    assert [i for i in inbox.items(n.cfg) if i.kind == "net"] == []
    C.load_config(str(n.cfgfile))
    for bad in ("fleet:\n  control_hosts: [a_b]\n", "fleet:\n  net_ttl_s: -1\n", "fleet:\n  net_request_timeout_s: 1\n", "fleet:\n  net_ttl_s: 99999999\n"):
        with pytest.raises(ConfigError):
            n.conf(bad)
    n.conf("fleet:\n  net_ttl_s: 600\n  net_request_timeout_s: 60\n  control_hosts: [console.example.test]\n")
    r = n.ask()
    netaccess.decide(n.cfg, SB, r["id"], "approved", "alice")
    assert netaccess.get(SB, r["id"])["ttl"] == 600
    monkeypatch.delenv("ALLOW_FILE", raising=False)
    monkeypatch.delenv("DENIED_LOG", raising=False)
    monkeypatch.setenv("ALLOW", "api.example.test:443")
    p = importlib.reload(importlib.import_module("airlock.egress_proxy"))
    assert p.ALLOW == {"api.example.test:443"} and p.allowed("api.example.test:443") and not p.allowed("x.example.test:443")


@pytest.mark.req("NET-1")
def test_every_sandbox_start_runs_the_host_mcp_with_the_access_tools_and_a_gateway_session_does_not(started):
    n = started
    st = n.start(mcp=())
    sid = st["id"]
    assert st["gitmcp"]["repos"] == {}                                               # no git folder, still the access server
    mcp = json.loads((session.Path(st["workspace"]) / ".mcp-git.json").read_text())["mcpServers"]
    assert list(mcp) == ["airlock"] and mcp["airlock"]["headers"] == {"Authorization": "Bearer ${MCP_TOKEN}"}
    run = next(c for c in n.fd.calls if c[0] == "run" and f"air-egress-{sid}" in c)
    assert any(x.startswith(f"RELAY={8766}=") for x in run)
    i = next(i for i, c in enumerate(n.fd.calls) if c[0] == "run" and f"air-agent-{sid}" in c)
    agent = n.fd.calls[i]
    assert "MCP_TOKEN" in agent and any(x == f"MCP_URL=http://egress:8766/mcp/" for x in agent)
    assert n.fd.envs[i]["MCP_TOKEN"] and "MCP_TOKEN=" not in " ".join(agent)         # by name only
    notes = (session.Path(st["workspace"]) / "AIRLOCK_NODES.md").read_text()
    assert "request_access" in notes and "access_status" in notes and "git.commit_push" not in notes
    spec = netaccess.NetTool(sid, audit.Audit(sid)).list_tools()
    assert all(t.schema["type"] == "object" for t in spec)
    assert os.environ.get("AIRLOCK_NET_RESOLVE") == "off"
    n.sess("gggggg77", mode="gateway", owner="alice")
    assert not netaccess.pending("gggggg77") and not n.tool("gggggg77").call("request_access", {"host": H, "port": 443, "reason": "x"})["ok"]
