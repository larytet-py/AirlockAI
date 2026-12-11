"""Fleet F12: session names in headings, titles and URLs (docs/fleet/FLEET_TESTPLAN.md T-F12-*)."""
import json
import re

import pytest
from starlette.testclient import TestClient

from airlock import audit, gwsession, session, sshaccess, ui, ui_prod
from airlock import config as C
import fleet_helpers as H
from fleet_helpers import FakeDocker, fake_session

CFG = "version: 1\nnodes:\n  - {name: JohnTestApi, host: 10.0.1.11}\n"
ROLES = "fleet:\n  user_header: X-Remote-User\n  default_visibility: private\n  users: {olga: operator, vera: viewer}\n"
A, B, C3, D = "aaaaaa11", "bbbbbb22", "cccccc33", "dddddd44"
EVIL = '"><img src=x onerror=1>'
HDR = {"x-remote-user": "bob"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    for mod in (session, gwsession):
        monkeypatch.setattr(mod, "SESSIONS", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()
    monkeypatch.setattr(ui_prod, "HOME", tmp_path / "_home")
    monkeypatch.setattr(C, "EXTRA_SECRETS", set())
    monkeypatch.setenv("AIRLOCK_USER", "alice")
    monkeypatch.setattr(session, "docker", FakeDocker({}))
    cfgfile = tmp_path / "airlock.yaml"
    cfgfile.write_text(CFG)
    e = type("Env", (), {})()
    e.tmp, e.cfgfile = tmp_path, cfgfile
    e.client = lambda: TestClient(ui.make_app(str(cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=False)
    e.roles = lambda: cfgfile.write_text(CFG + ROLES)

    def sess(sid, **kw):
        st = fake_session(tmp_path, sid, "sandbox", owner=kw.pop("owner", "alice"), **kw)
        H.write_chain(audit.HOME, sid, [("controller", "session.start", {"mode": "sandbox"})])
        return st
    e.sess = sess
    return e


def pages(sid):
    return {"peek": f"/sessions/{sid}/peek", "term": f"/sessions/{sid}/term?cmd=claude", "replay": f"/replay/{sid}", "audit": f"/audit/{sid}"}


def title_of(html):
    return re.search(r"<title>(.*?)</title>", html, re.S).group(1)


def h1_of(html):
    return re.search(r"<h1[^>]*>(.*?)</h1>", html, re.S).group(1)


@pytest.mark.req("FLT-13")
def test_named_session_shows_name_then_id_in_heading_and_title(env):            # T-F12-1
    env.sess(A, name="finviz")
    c = env.client()
    for kind in ("peek", "replay", "audit"):
        t = c.get(pages(A)[kind]).text
        assert h1_of(t) == f"{kind.capitalize()} finviz <code>aaaaaa11</code>", (kind, h1_of(t))
        assert title_of(t) == f"finviz - {kind.capitalize()}", kind
    assert title_of(c.get(pages(A)["term"]).text) == "finviz - claude"


@pytest.mark.req("FLT-13")
def test_unnamed_session_shows_the_id_only(env):
    env.sess(A)
    c = env.client()
    assert h1_of(c.get(pages(A)["peek"]).text) == "Peek <code>aaaaaa11</code>"
    assert title_of(c.get(pages(A)["peek"]).text) == "AirlockAI - Peek aaaaaa11"
    assert h1_of(c.get(pages(A)["replay"]).text) == "Replay <code>aaaaaa11</code>"
    assert h1_of(c.get(pages(A)["audit"]).text) == "Audit <code>aaaaaa11</code>"
    assert title_of(c.get(pages(A)["term"]).text) == "claude aaaaaa11"


@pytest.mark.req("FLT-13")
@pytest.mark.req("NFR-5")
def test_markup_in_a_name_stays_text_on_every_page(env):                         # T-F12-2
    env.sess(A, name=EVIL)          # written straight into the session file: the rename pattern would refuse it
    c = env.client()
    for kind, path in pages(A).items():
        t = c.get(path).text
        assert "<img" not in t, kind
        assert "&lt;img src=x onerror=1&gt;" in title_of(t), kind
        assert kind == "term" or "&lt;img src=x onerror=1&gt;" in h1_of(t), kind        # the terminal page has a title only
    # and through the rename route (pattern forbids it, so the name is never stored)
    env.sess(B)
    c.post(f"/sessions/{B}/name", data={"name": EVIL}, follow_redirects=False)
    assert "<img" not in c.get(pages(B)["peek"]).text


@pytest.mark.req("FLT-13")
def test_rename_shows_on_next_load(env):                                          # T-F12-3
    env.sess(A, name="first")
    c = env.client()
    assert "first - Peek" in c.get(pages(A)["peek"]).text
    st = session.load_state(A)
    st["name"] = "second"
    session.state_path(A).write_text(json.dumps(st))
    t = c.get(pages(A)["peek"]).text
    assert title_of(t) == "second - Peek" and h1_of(t).startswith("Peek second ")


@pytest.mark.req("FLT-14")
def test_unique_name_redirects_to_the_id_url_and_keeps_the_query(env):           # T-F12-4, T-F12-8
    env.sess(A, name="finviz")
    c = env.client()
    for path, want in (("/sessions/finviz/peek", f"/sessions/{A}/peek"), ("/sessions/finviz/term?cmd=claude", f"/sessions/{A}/term?cmd=claude"),
                       ("/replay/finviz", f"/replay/{A}"), ("/audit/finviz", f"/audit/{A}")):
        r = c.get(path)
        assert r.status_code == 303 and r.headers["location"] == want, (path, r.status_code, r.headers.get("location"))
        assert "finviz" not in r.headers["location"]
    follow = TestClient(ui.make_app(str(env.cfgfile)), base_url="http://127.0.0.1:8800", follow_redirects=True)
    assert "finviz - Peek" in follow.get("/sessions/finviz/peek").text


@pytest.mark.req("FLT-14")
def test_ambiguous_unknown_or_id_like_names_answer_the_missing_session_404(env):    # T-F12-5
    env.sess(A, name="dup")
    env.sess(B, name="dup")
    env.sess(C3, name="finviz")
    env.sess(D, name=A)             # a name that equals another session's id: the id wins
    c = env.client()
    for kind in ("peek", "term", "replay", "audit"):
        want = c.get(pages("nosuch")[kind])
        assert want.status_code == 404, kind
        for name in ("dup", "nosuch", "Finviz"):         # ambiguous, unknown, wrong case (some 404 bodies echo the requested text, as for a missing id)
            r = c.get(pages(name)[kind])
            assert r.status_code == 404 and r.text.replace(name, "X") == want.text.replace("nosuch", "X") and "location" not in r.headers, (kind, name, r.status_code)
        r = c.get(pages(A)[kind])
        assert r.status_code != 303, kind                 # the id URL serves the session, it is not redirected to D


@pytest.mark.req("FLT-14")
@pytest.mark.req("GOV-2")
def test_hidden_sessions_are_not_resolvable_and_do_not_make_a_name_ambiguous(env):   # T-F12-5, T-F12-6
    env.roles()
    env.sess(A, name="secret", owner="olga", visibility="private")
    env.sess(B, name="shared", owner="olga", visibility="private")
    env.sess(C3, name="shared", owner="olga", visibility="everyone")
    c = env.client()
    for kind in ("peek", "term", "replay", "audit"):
        missing = c.get(pages("nosuch")[kind], headers=HDR)
        r = c.get(pages("secret")[kind], headers=HDR)
        assert r.status_code == 404 and r.text.replace("secret", "X") == missing.text.replace("nosuch", "X"), kind
        r = c.get(pages("shared")[kind], headers=HDR)             # bob sees only C3: one visible, so it resolves to it
        assert r.status_code == 303 and r.headers["location"].split("?")[0].count(C3) == 1 and B not in r.headers["location"], kind
        r = c.get(pages("shared")[kind], headers={"x-remote-user": "olga"})      # olga sees both: ambiguous
        assert r.status_code == 404, kind


@pytest.mark.req("FLT-14")
def test_names_are_for_get_pages_only(env):                                       # T-F12-7
    env.sess(A, name="finviz")
    c = env.client()
    for method, path in (("post", "/api/fleet/sessions/finviz/send"), ("post", "/sessions/finviz/stop"), ("post", "/sessions/finviz/name"),
                         ("post", "/api/fleet/sessions/finviz/kill"), ("get", "/api/fleet/sessions/finviz/peek"), ("get", "/api/fleet/sessions/finviz/replay"),
                         ("post", "/sessions/finviz/peek"), ("post", "/replay/finviz"), ("post", "/audit/finviz")):
        r = c.get(path) if method == "get" else c.post(path, data={"text": "x"})
        assert r.status_code in (404, 405, 400, 422) and "location" not in r.headers, (method, path, r.status_code)
    assert c.get(f"/api/fleet/sessions/{A}/peek").status_code != 404


@pytest.mark.req("FLT-13")
def test_rename_during_a_start_is_not_lost_and_does_not_undo_the_start(env):
    """The start saves its own, older copy of the record; a rename made meanwhile must survive it, and a rename that
    loaded the record earlier must not write the old status back."""
    env.sess(A, status="starting")
    mine = session.load_state(A)                      # the start's copy
    sshaccess.set_name(A, "finviz2")                  # the rename, while the start is under way
    mine["status"] = "running"
    mine["containers"] = ["air-agent-" + A]
    session.save_state(mine, keep_edits=True)         # the start's last save
    now = session.load_state(A)
    assert now["name"] == "finviz2" and now["status"] == "running" and now["containers"] == ["air-agent-" + A]
    sshaccess.set_name(A, "")                         # clearing a name also goes through the record as one step
    assert "name" not in session.load_state(A) and session.load_state(A)["status"] == "running"
