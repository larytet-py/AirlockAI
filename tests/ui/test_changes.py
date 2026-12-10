"""T-F8 in a real browser: the Changes tab of the peek page, collision banner, gate chips, two-click pause, viewer without controls."""
import json
import re

import pytest

from conftest import visit
from fakes import CA, CB, CC, CH, EVIL_FILE

pytestmark = pytest.mark.ui


def open_changes(page, app, sid, width=1280, name="changes"):
    visit(page, app, f"/sessions/{sid}/peek", width, name)
    page.locator("#tab-chg").click()
    page.wait_for_function("document.querySelectorAll('#chgrepos table tbody tr').length > 0")


def no_overflow(page, width):
    over = page.evaluate("() => [document.documentElement.scrollWidth, window.innerWidth, document.body.scrollWidth]")
    assert over[0] <= over[1] and over[2] <= over[1], f"horizontal overflow at {width}px: {over}"


def paused(app, sid) -> bool:
    return bool(json.loads((app.site.home / "sessions" / sid / "session.json").read_text()).get("paused"))


def unpause(app, sid):
    p = app.site.home / "sessions" / sid / "session.json"
    st = json.loads(p.read_text())
    for k in [k for k in st if k.startswith("paused")]:
        st.pop(k)
    p.write_text(json.dumps(st))


@pytest.mark.req("CHG-1")
@pytest.mark.req("NFR-5")
def test_changes_tab_lists_files_with_counts_and_keeps_hostile_names_as_text(changes_app, page_for):
    page = page_for(changes_app, user="alice")
    open_changes(page, changes_app, CA, name="changes-list")
    text = page.locator("#chgrepos").inner_text()
    assert "/workspace" in text and "src/a.py" in text and "+2" in text and "-1" in text
    assert "img/logo.png" in text and "binary" in text                        # binary: no counts
    assert "new.txt" in text and "renamed from old.txt" in text and "notes.md" in text and "untracked" in text
    assert EVIL_FILE in text                                                  # the name is shown as text ...
    assert page.locator("#chgrepos img, #chgrepos script").count() == 0       # ... never as markup
    assert page.evaluate("window.__pwned") is None
    assert "files changed" in page.locator("#chgsum").inner_text()
    assert re.search(r"\(\d+\)", page.locator("#tab-chg").inner_text())


@pytest.mark.req("CHG-2")
def test_collision_banner_names_the_file_and_the_peer_and_hides_a_private_session(changes_app, page_for):
    page = page_for(changes_app, user="vera")                                   # a viewer sees the team sessions CA and CB, not carol's private CH
    open_changes(page, changes_app, CA, name="changes-collide")
    banner = page.locator("#collide .banner")
    assert banner.is_visible() and banner.get_attribute("role") == "alert"
    items = banner.locator("li").all_inner_texts()
    assert any("src/a.py" in t and CB in t for t in items), items                     # a visible peer: named
    assert any("src/a.py" in t and "another session" in t for t in items)      # carol's private session: never by id or owner
    blob = page.content()
    assert CH not in blob and "carol" not in blob
    assert banner.locator("button").count() == 0                               # a viewer may not pause anything
    # alice (a stranger to bob's team session) learns of neither peer: both are "another session"
    al = page_for(changes_app, user="alice")
    open_changes(al, changes_app, CA, name="changes-collide-alice")
    texts = al.locator("#collide .banner li").all_inner_texts()
    assert len(texts) == 2 and all("src/a.py is also changed by another session" in t for t in texts)
    assert CB not in al.content() and CH not in al.content() and "bob" not in al.content() and "carol" not in al.content()


@pytest.mark.req("CHG-2")
def test_pause_peer_needs_two_clicks_and_only_sets_a_flag(changes_app, page_for):
    app = changes_app
    unpause(app, CB)
    page = page_for(app, user="alice")
    open_changes(page, app, CA, name="changes-pause")
    # bob's session is visible to alice (team) but she is a plain owner of her own: she may not pause it, so no button for it
    assert page.locator("#collide button.pausebtn").count() == 0
    # an operator may pause it: two clicks
    op = page_for(app, user="olga")
    open_changes(op, app, CA, name="changes-pause-op")
    btns = op.locator("#collide button.pausebtn")
    assert sorted(btns.all_inner_texts()) == sorted([f"Pause {CB}", f"Pause {CH}"])     # the operator sees every peer by id
    b = btns.filter(has_text=CB)
    b.click()
    assert "armed" in b.get_attribute("class") and b.inner_text() == f"Pause {CB}?"
    op.wait_for_timeout(300)
    assert not paused(app, CB)                                                # the first click only armed it
    b.click()
    op.wait_for_function("document.getElementById('msg').textContent.includes('a flag only')")
    assert paused(app, CB)
    st = json.loads((app.site.home / "sessions" / CB / "session.json").read_text())
    assert st["status"] == "running" and st["paused_by"] == "olga" and st["paused_for"] == CA        # nothing was stopped
    assert not paused(app, CH) and not paused(app, CA)                                              # only the clicked peer
    # the row says so, and the owner finds it in the Inbox
    own = page_for(app, user="bob")
    visit(own, app, "/?tab=ec2", 1280, "changes-paused-row")
    assert "paused" in own.locator(f'tr[data-sid="{CB}"]').inner_text()
    visit(own, app, "/inbox", 390, "changes-paused-inbox")
    assert "Paused" in own.locator(f'tr[data-key="paused:{CB}"]').inner_text()
    own.get_by_role("button", name="Resume").click()
    own.wait_for_function("!document.querySelector('tr[data-key=\"paused:" + CB + "\"]')")
    assert not paused(app, CB)


@pytest.mark.req("CHG-3")
def test_gate_run_shows_chips_with_text_and_the_output(changes_app, page_for):
    app = changes_app
    page = page_for(app, user="alice")
    open_changes(page, app, CA, name="changes-gate")
    chips = page.locator("#gate .chip").all_inner_texts()
    assert [c.strip() for c in chips] == ["tests: not run", "lint: not run", "types: not run"]
    n = len(app.site.gate_runs())
    page.get_by_role("button", name="Run gate").click()
    page.wait_for_function("document.getElementById('gate').textContent.includes('tests: pass')", timeout=15000)
    chips = [c.strip() for c in page.locator("#gate .chip").all_inner_texts()]
    assert chips == ["tests: pass", "lint: fail", "types: pass"]               # text, not only colour
    page.wait_for_function("document.getElementById('rungate').textContent==='Run gate'&&!document.getElementById('rungate').disabled")
    runs = app.site.gate_runs()[n:]
    assert [r[2][-3:] for r in runs] == [["sh", "-c", "pytest -q"], ["sh", "-c", "ruff check ."], ["sh", "-c", "mypy ."]]
    assert all(r[0] == CA and r[1] in ("/workspace", "/src/app") for r in runs)    # inside the container, in the changed repository
    page.locator("#gateout summary", has_text="lint output").click()
    assert "E501 line too long" in page.locator("#gateout").inner_text()
    audit = (app.site.home / "audit" / f"{CA}.jsonl").read_text()
    assert '"session.gate"' in audit and "alice" in audit


@pytest.mark.req("GOV-1")
@pytest.mark.req("CHG-2")
def test_a_viewer_sees_the_changes_and_no_controls(changes_app, page_for):
    page = page_for(changes_app, user="vera")
    open_changes(page, changes_app, CA, name="changes-viewer")
    assert "src/a.py" in page.locator("#chgrepos").inner_text() and page.locator("#collide .banner").is_visible()
    assert page.get_by_role("button", name="Run gate").count() == 0
    assert page.locator("#collide button").count() == 0
    assert page.locator("#text, #sendb").count() == 0
    r = page.request.post(changes_app.url + f"/api/fleet/sessions/{CB}/pause", headers={"origin": changes_app.url, "X-Remote-User": "vera"})
    assert r.status == 403
    r = page.request.post(changes_app.url + f"/api/fleet/sessions/{CA}/gate/run", headers={"origin": changes_app.url, "X-Remote-User": "vera"})
    assert r.status == 403


@pytest.mark.req("CHG-1")
@pytest.mark.parametrize("width", [1280, 390])
def test_changes_tab_has_no_overflow_or_console_errors(changes_app, page_for, width):
    page = page_for(changes_app, user="alice", width=width)
    visit(page, changes_app, f"/sessions/{CA}/peek#changes", width, "changes-hash")
    page.wait_for_function("document.querySelectorAll('#chgrepos table tbody tr').length > 0")
    assert page.locator("#chgpane").is_visible() and page.locator("#termpane").is_hidden()
    no_overflow(page, width)
    page.get_by_role("button", name="Run gate").click()
    page.wait_for_function("document.getElementById('gate').textContent.includes('lint: fail')", timeout=15000)
    no_overflow(page, width)
    page.screenshot(path=str(__import__("pathlib").Path(__file__).parent / "shots" / f"changes-after-gate-{width}.png"), full_page=True)
    page.watch.check()
    page.locator("#tab-term").click()
    assert page.locator("#out").is_visible()


@pytest.mark.req("CHG-2")
@pytest.mark.req("FLT-9")
@pytest.mark.parametrize("width", [1280, 390])
def test_fleet_list_shows_the_overlap_tag_and_the_strip_counts_it(changes_app, page_for, width):
    page = page_for(changes_app, user="vera", width=width)
    page.goto(changes_app.url + "/?tab=ec2")                                  # the first render starts the background refresh ...
    page.wait_for_timeout(2600)                                               # ... and a later one (after the 2 s row cache) has the flags
    visit(page, changes_app, "/?tab=ec2", width, "changes-fleet")
    assert "overlap" in page.locator(f'tr[data-sid="{CA}"]').inner_text()
    assert "overlap" in page.locator(f'tr[data-sid="{CB}"]').inner_text()
    assert "overlap" not in page.locator(f'tr[data-sid="{CC}"]').inner_text()
    strip = page.locator(".strip").inner_text().replace("\n", " ")
    assert re.search(r"overlapping\s+2\b", strip)                              # equals summary(): CA and CB (carol's CH is hidden from a viewer)
    tag = page.locator(f'tr[data-sid="{CA}"] .chip', has_text="overlap").first
    assert "src/a.py is also changed by" in tag.get_attribute("title")
    assert CH not in page.content() and "carol" not in page.content()
    page.locator(".strip").get_by_role("link", name=re.compile(r"^overlapping 2$")).click()
    page.wait_for_url("**state=overlapping")
    assert page.locator(f'tr[data-sid="{CA}"]').count() == 1 and page.locator(f'tr[data-sid="{CC}"]').count() == 0
