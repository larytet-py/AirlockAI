"""Fleet F3: peek, send, broadcast, tmux harness, detached flag (docs/fleet/FLEET_TESTPLAN.md T-F3-*)."""
import json
import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from airlock import audit, cli, fleet, gwsession, session, ui
from airlock import config as C
from airlock import peek as P
from airlock.config import ConfigError, register_secret
from fleet_helpers import SECRET, FakeDocker, fake_approval, fake_session, write_hook_state

CFG = "version: 1\nnodes:\n  - {name: JohnTestApi, host: 10.0.1.11}\n"
SID, SID2, SID3 = "aaaaaa11", "bbbbbb22", "cccccc33"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    for mod in (session, gwsession):
        monkeypatch.setattr(mod, "SESSIONS", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()
    monkeypatch.setattr(C, "EXTRA_SECRETS", set())
    monkeypatch.setenv("AIRLOCK_USER", "alice")
    cfgfile = tmp_path / "airlock.yaml"
    cfgfile.write_text(CFG)
    e = type("Env", (), {})()
    e.tmp, e.cfgfile, e.cfg = tmp_path, cfgfile, C.load_config(str(cfgfile))

    def docker(script=None):
        fd = FakeDocker(script or {})
        monkeypatch.setattr(session, "docker", fd)
        return fd
    e.docker = docker

    def fleet_block(block):
        """Turns on F4 roles: with a `fleet:` block alice is a plain owner and bob a stranger (default config is single-user)."""
        cfgfile.write_text(CFG + block)
        e.cfg = C.load_config(str(cfgfile))
    e.fleet_block = fleet_block
    e.client = lambda: TestClient(ui.make_app(str(cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=False)
    e.sess = lambda sid=SID, **kw: fake_session(tmp_path, sid, "sandbox", owner=kw.pop("owner", "alice"), **kw)
    docker()
    return e


def audit_rows(sid):
    p = audit.HOME / "audit" / f"{sid}.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


CAP = ("exec", f"air-agent-{SID}", "tmux", "capture-pane")


@pytest.mark.req("INT-2")
def test_peek_runs_capture_pane_with_the_exact_argv(env):
    env.sess()
    fd = env.docker({CAP: "line one\nline two\n"})
    assert P.peek(SID, 50) == "line one\nline two"
    assert fd.calls == [("exec", f"air-agent-{SID}", "tmux", "capture-pane", "-p", "-t", "main", "-S", "-50")]


@pytest.mark.req("INT-2")
@pytest.mark.req("NFR-3")
def test_peek_redacts_a_planted_secret_and_truncates_with_a_marker(env):
    register_secret(SECRET)
    env.sess()
    env.docker({CAP: f"token is {SECRET}\n\x1b[31mred\x1b[0m\n"})
    out = P.peek(SID)
    assert SECRET not in out and "token is" in out and "\x1b" not in out and "red" in out
    env.docker({CAP: "x" * (P.OUTPUT_CAP + 500) + "END\n"})
    out = P.peek(SID)
    assert out.startswith("[... truncated") and out.endswith("END") and len(out) < P.OUTPUT_CAP + 100
    for bad in (0, 2001, "abc", -3):
        with pytest.raises(ConfigError):
            P.peek(SID, bad)


SEND = ("exec", f"air-agent-{SID}", "tmux", "send-keys")


@pytest.mark.req("INT-3")
def test_send_types_literal_text_as_one_argv_element_then_enter(env):
    env.sess()
    fd = env.docker()
    text = "fix it; echo \"$HOME\" 'quoted'\nsecond line `rm -rf /`"
    P.send(SID, text, "alice")
    assert fd.calls == [("exec", f"air-agent-{SID}", "tmux", "send-keys", "-t", "main", "-l", "--", text),
                        ("exec", f"air-agent-{SID}", "tmux", "send-keys", "-t", "main", "Enter")]
    assert all(c[0] == "exec" for c in fd.calls)           # docker exec with argv, no `bash -c`
    for bad in ("", "   ", "x" * (P.TEXT_MAX + 1)):
        with pytest.raises(ConfigError):
            P.send(SID, bad, "alice")
    assert len(fd.calls) == 2


@pytest.mark.req("INT-3")
@pytest.mark.req("INT-1")
def test_send_to_a_blocked_session_or_without_tmux_is_refused(env):
    env.sess()
    fd = env.docker()
    write_hook_state(env.tmp / "sessions" / SID, "blocked", detail="waiting for approval: kubectl_apply")
    with pytest.raises(ConfigError, match="blocked.*kubectl_apply"):
        P.send(SID, "hello", "alice")
    assert fd.calls == [] and audit_rows(SID) == []
    (env.tmp / "sessions" / SID / "agent-state.json").unlink()
    gone = (127, "", "OCI runtime exec failed: executable file not found in $PATH: tmux")
    fd = env.docker({SEND: gone, CAP: gone})
    with pytest.raises(ConfigError, match="not available"):
        P.send(SID, "hello", "alice")
    with pytest.raises(ConfigError, match="not available"):
        P.peek(SID)
    assert audit_rows(SID) == []                            # nothing was sent, nothing is audited
    env.sess("dddddd44", status="stopped")
    with pytest.raises(ConfigError, match="not running"):
        P.send("dddddd44", "hello", "alice")


@pytest.mark.req("NFR-4")
def test_send_is_audited_with_user_and_redacted_text(env):
    register_secret(SECRET)
    env.sess()
    P.send(SID, f"use {SECRET} please", "alice")
    rows = audit_rows(SID)
    assert [r["kind"] for r in rows] == ["session.send"] and rows[0]["payload"]["user"] == "alice"
    assert "please" in rows[0]["payload"]["text"] and SECRET not in json.dumps(rows)
    assert audit.Audit(SID).verify()


@pytest.mark.req("INT-4")
def test_broadcast_sends_per_session_audits_each_and_reports_the_skipped(env):
    env.sess(SID)
    env.sess(SID2)
    env.sess(SID3, owner="bob")
    env.fleet_block("fleet:\n  default_visibility: everyone\n")      # F4: a session of another user is not writable
    fd = env.docker()
    out = P.broadcast([SID, SID2, SID3, SID, "nosuch11"], "status please", "alice", env.cfg)
    assert out["sent"] == [SID, SID2]
    assert {s["id"] for s in out["skipped"]} == {SID3, "nosuch11"}
    assert "not yours" in next(s["reason"] for s in out["skipped"] if s["id"] == SID3)
    assert fd.count("exec", f"air-agent-{SID}", "tmux", "send-keys") == 2 and not any(SID3 in c[1] for c in fd.calls)
    assert [len(audit_rows(s)) for s in (SID, SID2, SID3)] == [1, 1, 0]
    with pytest.raises(ConfigError):
        P.broadcast([], "x", "alice")


@pytest.mark.req("INT-1")
def test_dockerfile_installs_tmux_and_only_the_claude_command_uses_it():
    df = (ROOT / "agent-image" / "Dockerfile").read_text()
    assert re.search(r"apt-get install[^\n]*\\\n[^\n]*\btmux\b", df)
    claude = " ".join(session.CLAUDE_CMD)
    assert "tmux -u new-session -A -s main" in claude and "command -v tmux" in claude
    assert "LANG=C.UTF-8" in claude and "LC_ALL=C.UTF-8" in claude         # no UTF-8 locale in the container: tmux drew box lines as "_"
    plain = " ".join(session.CLAUDE_CMD_PLAIN)
    assert "tmux" not in plain and session.CLAUDE_CMD_PLAIN[-2:] == ["claude", "--dangerously-skip-permissions"]
    # the old command is the fallback, verbatim, after the tmux branch
    assert session.CLAUDE_CMD[2].endswith(session.CLAUDE_CMD_PLAIN[2]) and session.CLAUDE_CMD[3:] == session.CLAUDE_CMD_PLAIN[3:]
    src = (ROOT / "airlock" / "ui.py").read_text()
    shell = re.search(r'"shell": (\[[^\]]*\])', src).group(1)
    assert "tmux" not in shell and "bash -l" in shell


@pytest.mark.req("FLT-7")
def test_detached_is_set_for_zero_tmux_clients_and_cleared_with_one(env):
    env.sess()
    live = {("inspect",): f"/air-agent-{SID} true\n", ("stats",): f"air-agent-{SID}|0.0%|20MiB / 1GiB\n"}
    LC = ("exec", f"air-agent-{SID}", "tmux", "list-clients", "-t", "main")
    fd = env.docker({**live, LC: ""})
    assert "detached" in fleet.collect(env.cfg, detached=True)[0].flags
    assert fd.calls[-1] == LC
    fd = env.docker({**live, LC: "/dev/pts/0: main [80x24 xterm] (utf8)\n"})
    assert "detached" not in fleet.collect(env.cfg, detached=True)[0].flags
    fd = env.docker({**live, LC: (127, "", "tmux: not found")})              # no tmux: unknown, not detached
    assert "detached" not in fleet.collect(env.cfg, detached=True)[0].flags
    fd = env.docker({**live, LC: ""})
    assert "detached" not in fleet.collect(env.cfg)[0].flags and fd.count("exec") == 0    # opt-in: default makes no extra call
    env.docker({("inspect",): "", ("stats",): "", LC: ""})                   # container gone: no check, stopped
    assert fleet.collect(env.cfg, detached=True)[0].flags == []
    c = env.client()
    env.docker({**live, LC: ""})
    assert c.get("/api/fleet").json()["rows"][0]["flags"] == []              # the request never waits for tmux: the first answer has no sample
    fleet.bg_wait()
    fleet.invalidate()
    assert c.get("/api/fleet").json()["rows"][0]["flags"] == ["detached"]    # the next one has it
    assert c.get("/api/fleet?detached=0").json()["rows"][0]["flags"] == []
    fleet.invalidate()
    c.get("/?tab=ec2")
    fleet.bg_wait()
    fleet.invalidate()
    assert "detached" in c.get("/?tab=ec2").text


API = f"/api/fleet/sessions/{SID}"


@pytest.mark.req("NFR-1")
@pytest.mark.req("NFR-5")
def test_endpoints_need_the_token_and_origin_and_the_panel_escapes_terminal_text(env, raw_ui):
    env.sess()
    env.docker({CAP: "<script>alert(1)</script> \x1b[1;31m<b>bold</b>\x1b[0m \x1b]0;title\x07done\n"})
    stranger = TestClient(ui.make_app(str(env.cfgfile), ui_token="tok"), base_url="http://127.0.0.1:8800")
    for method, path in (("get", f"{API}/peek"), ("get", f"/sessions/{SID}/peek"), ("post", f"{API}/send"), ("post", "/api/fleet/broadcast")):
        assert getattr(stranger, method)(path, headers={"origin": "http://127.0.0.1:8800"}).status_code == 401, path
    c = TestClient(ui.make_app(str(env.cfgfile), ui_token="tok"), base_url="http://127.0.0.1:8800", cookies={"airlock_ui": "tok"})
    assert c.post(f"{API}/send", data={"text": "x"}).status_code == 403                       # no Origin
    assert c.post(f"{API}/send", data={"text": "x"}, headers={"origin": "http://evil.example"}).status_code == 403
    assert c.post("/api/fleet/broadcast", data={"text": "x"}, headers={"origin": "http://evil.example"}).status_code == 403
    assert TestClient(ui.make_app(str(env.cfgfile), ui_token="tok"), base_url="http://evil.example",
                      cookies={"airlock_ui": "tok"}).get(f"{API}/peek").status_code == 421
    j = c.get(f"{API}/peek").json()                                                           # the API returns data, not markup:
    assert "\x1b" not in j["text"] and "title" not in j["text"] and "<b>bold</b>" in j["text"]  # ANSI gone, text kept verbatim
    page = c.get(f"/sessions/{SID}/peek").text
    assert "textContent" in page and "innerHTML" not in page and "<script>alert(1)" not in page and "src=" not in page
    assert c.get("/sessions/zz/peek").status_code == 404 and c.get("/api/fleet/sessions/zz/peek").status_code == 404
    assert c.get(f"{API}/peek?lines=99999").status_code == 400 and c.get(f"{API}/peek?lines=x").status_code == 400
    ok = c.post(f"{API}/send", data={"text": "hi"}, headers={"origin": "http://127.0.0.1:8800"})
    assert ok.status_code == 200 and ok.json() == {"ok": True, "id": SID}
    big = c.post(f"{API}/send", data={"text": "x" * 9000}, headers={"origin": "http://127.0.0.1:8800"})
    assert big.status_code == 400 and "too long" in big.json()["error"]
    write_hook_state(env.tmp / "sessions" / SID, "blocked", detail="needs approval")
    assert c.post(f"{API}/send", data={"text": "hi"}, headers={"origin": "http://127.0.0.1:8800"}).status_code == 409


@pytest.mark.req("API-2")
def test_broadcast_endpoint_and_the_bulk_bar_field(env):
    env.sess(SID)
    env.sess(SID3, owner="bob")
    env.fleet_block("fleet:\n  default_visibility: everyone\n")
    env.docker({("inspect",): f"/air-agent-{SID} true\n", ("stats",): f"air-agent-{SID}|0.0%|20MiB / 1GiB\n"})
    c = env.client()
    r = c.post("/api/fleet/broadcast", data={"text": "go", "ids": [SID, SID3]}).json()
    assert r["sent"] == [SID] and r["skipped"][0]["id"] == SID3
    r = c.post("/api/fleet/broadcast", data={"text": "go", "ssel": [SID]}, headers={"accept": "text/html", "referer": "http://127.0.0.1:8800/prod"})
    assert r.status_code == 303 and r.headers["location"].startswith("/prod?info=sent%20to%201")
    assert c.post("/api/fleet/broadcast", data={"text": "go"}).status_code == 400
    page = c.get("/?tab=ec2").text
    assert 'class=bcast' in page and 'formaction="/api/fleet/broadcast"' in page and f"/sessions/{SID}/peek" in page
    assert 'class=bcast' in c.get("/prod").text


@pytest.mark.req("INT-10")
def test_keyboard_handler_ignores_keys_while_an_input_has_focus():
    from airlock.ui_kit import KIT_JS, KIT_HTML
    start = KIT_JS.index("document.addEventListener('keydown',ev=>{\n  if(ev.key==='Enter'&&ev.target.classList&&ev.target.classList.contains('bcast')")
    handler = KIT_JS[start:KIT_JS.index("// Reload the page", start)]
    guard = handler.index("closest('input:not([type=checkbox]),textarea,select,[contenteditable]'))return;")
    for key in ("'j'", "'k'", "'x'", "'b'", "'n'", "'Enter'", "'?'", "test(ev.key)"):
        assert guard < (handler.rindex(f"ev.key==={key}") if key != "test(ev.key)" else handler.index(key)), key
    assert handler.index("ev.ctrlKey||ev.metaKey||ev.altKey") < guard
    assert "classList.contains('bcast')" in KIT_JS[start:start + 400] and "location.href=['/?tab=ec2','/prod','/inbox','/settings','/nodes']" in handler
    assert all(k in KIT_HTML for k in ("<kbd>b</kbd>", "<kbd>n</kbd>", "<kbd>1</kbd>"))


@pytest.mark.req("API-2")
def test_cli_peek_and_send_commands(env, capsys, monkeypatch):
    env.sess(SID, name="web")
    fd = env.docker({CAP: "hello\n"})
    monkeypatch.setattr("sys.argv", ["airlock", "--config", str(env.cfgfile), "peek", "web", "--lines", "5"])
    with pytest.raises(SystemExit) as x:
        cli.main()
    assert x.value.code == 0 and capsys.readouterr().out.strip() == "hello" and fd.calls[0][-1] == "-5"
    monkeypatch.setattr("sys.argv", ["airlock", "--config", str(env.cfgfile), "send", SID, "run", "the", "tests"])
    with pytest.raises(SystemExit) as x:
        cli.main()
    assert x.value.code == 0 and fd.calls[-2][-1] == "run the tests" and audit_rows(SID)[0]["payload"]["user"] == "alice"
    monkeypatch.setattr("sys.argv", ["airlock", "--config", str(env.cfgfile), "peek", "nosuch"])
    with pytest.raises(SystemExit) as x:
        cli.main()
    assert x.value.code == 2


@pytest.mark.req("INB-1")
def test_inbox_peek_and_review_links_point_to_the_peek_panel():
    from airlock import ui_inbox
    from airlock.inbox import Item
    ap = ui_inbox.row_html(Item("approval:aaaaaa11:ab12", "approval", "aaaaaa11", "alice", "kubectl_apply", {}, "mutating", 0, 5, decisions=["session"]))
    dn = ui_inbox.row_html(Item("done:aaaaaa11", "done", "aaaaaa11", "alice", "", {}, "", 0, 5, text="finished"))
    assert 'href="/sessions/aaaaaa11/peek"' in ap and "/audit/" not in ap
    assert 'href="/sessions/aaaaaa11/peek#changes"' in dn and "/audit/" not in dn      # F8: Review changes opens the Changes tab


@pytest.mark.integration
@pytest.mark.req("INT-1")
def test_real_image_tmux_round_trip_and_survives_a_dropped_client():
    """T-F3-11 (needs docker and the built agent image): start tmux, send `echo hi`, peek shows it, kill the client, the process survives."""
    import subprocess
    import time
    name = "air-agent-f3int01"
    d = lambda *a, **k: subprocess.run(["docker", *a], capture_output=True, text=True, **k)       # noqa: E731
    d("rm", "-f", name)
    try:
        assert d("run", "-d", "--name", name, session.IMAGE, "sleep", "infinity").returncode == 0
        assert d("exec", name, "tmux", "new-session", "-d", "-s", "main", "-x", "100", "-y", "30", "sh -c 'sleep 1000'").returncode == 0
        P_ = lambda *a: d("exec", name, "tmux", *a)         # noqa: E731
        P_("send-keys", "-t", "main", "-l", "--", "echo hi")
        P_("send-keys", "-t", "main", "Enter")
        time.sleep(1)
        assert "sleep 1000" in d("exec", name, "ps", "-eo", "args").stdout            # the process runs under tmux
        assert P_("capture-pane", "-p", "-t", "main", "-S", "-20").returncode == 0
        client = subprocess.Popen(["docker", "exec", "-it", name, "tmux", "attach", "-t", "main"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        client.kill()
        time.sleep(1)
        assert "sleep 1000" in d("exec", name, "ps", "-eo", "args").stdout            # still there after the client died
    finally:
        d("rm", "-f", name)


@pytest.mark.req("NFR-7")
def test_a_hung_docker_exec_times_out_instead_of_hanging(monkeypatch):
    """docker(timeout=...) turns a hung call into a failed result (rc 124), so a web request cannot hang."""
    import subprocess

    def hang(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(subprocess, "run", hang)
    p = session.docker("exec", "x", "tmux", "list-clients", check=False, timeout=0.5)
    assert p.returncode == 124 and "timed out" in p.stderr
    with pytest.raises(RuntimeError):
        session.docker("exec", "x", "true", timeout=0.5)


@pytest.mark.req("INT-1")
def test_peek_says_why_there_is_no_terminal_without_blaming_the_image(env):
    env.sess()
    none_yet = (1, "", "error connecting to /tmp/tmux-1000/default (No such file or directory)")
    env.docker({CAP: none_yet})
    with pytest.raises(ConfigError) as e:
        P.peek(SID)
    msg = str(e.value)
    assert "Open claude" in msg and "by hand" in msg and "image built before" not in msg      # tmux exists, nobody opened the agent
    env.docker({CAP: (127, "", "OCI runtime exec failed: executable file not found in $PATH: tmux")})
    with pytest.raises(ConfigError, match="no tmux.*airlock image"):
        P.peek(SID)
