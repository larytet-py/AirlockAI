"""T-F10-4: the peek page in a real browser."""
import pytest

from conftest import visit
from fakes import BLOCKED_SB, MARKUP, RUNNING

pytestmark = pytest.mark.ui


@pytest.mark.req("INT-1")
def test_peek_text_refreshes_after_the_pane_changes(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{RUNNING}/peek", 1280, "peek-refresh")
    page.wait_for_function("document.getElementById('out').textContent.includes('hello from the fake pane')")
    app.site.pane(RUNNING, "$ claude\nsecond screen after a change\n")
    page.wait_for_function("document.getElementById('out').textContent.includes('second screen after a change')", timeout=8000)
    assert "updated" in page.locator("#stamp").inner_text()


@pytest.mark.req("INT-1")
def test_peek_stops_refreshing_when_unchecked(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{RUNNING}/peek", 1280, "peek-live")
    app.site.pane(RUNNING, "first\n")
    page.wait_for_function("document.getElementById('out').textContent.trim()==='first'", timeout=8000)
    page.locator("#live").uncheck()
    app.site.pane(RUNNING, "changed while paused\n")
    page.wait_for_timeout(2800)
    assert page.locator("#out").inner_text().strip() == "first"
    app.site.pane(RUNNING, "$ claude\nhello from the fake pane\n")


@pytest.mark.req("INT-1")
def test_markup_in_the_pane_stays_text(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{MARKUP}/peek", 1280, "peek-markup-text")
    page.wait_for_function("document.getElementById('out').textContent.includes('<img src=x')")
    assert page.locator("#out img, #out script, #out b").count() == 0
    assert "<b>bold</b> &amp; text" in page.locator("#out").inner_text()
    assert page.evaluate("window.__pwned") is None


@pytest.mark.req("INT-2")
def test_send_posts_and_the_box_clears(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{RUNNING}/peek", 1280, "peek-send")
    n = len(app.site.sends())
    page.locator("#text").fill("please run the tests")
    page.locator("#text").press("Enter")
    page.wait_for_function("document.getElementById('text').value===''")
    page.wait_for_function("document.getElementById('msg').textContent==='sent'")
    sends = app.site.sends()
    assert len(sends) == n + 2                                         # the literal text, then Enter
    assert sends[-2][0] == RUNNING and "please run the tests" in sends[-2] and sends[-1][-1] == "Enter"
    assert page.locator("#sendb").is_enabled()


@pytest.mark.req("INT-2")
def test_send_is_disabled_for_a_blocked_session_and_the_server_still_refuses(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{BLOCKED_SB}/peek", 1280, "peek-blocked")
    page.wait_for_function("document.getElementById('sendb').disabled")       # F5: the peek response carries the state
    assert "blocked" in page.locator("#sendb").get_attribute("title").lower()
    n = len(app.site.sends())
    page.locator("#text").fill("go on")
    page.locator("#text").press("Enter")                                      # Enter in the box does not send either
    page.wait_for_timeout(300)
    assert page.locator("#text").input_value() == "go on"                     # nothing was lost
    resp = page.request.post(app.url + f"/api/fleet/sessions/{BLOCKED_SB}/send", form={"text": "x"}, headers={"origin": app.url})
    assert resp.status == 409 and "blocked" in resp.json()["error"]           # a hand-made request is refused by the server
    assert len(app.site.sends()) == n                                         # and nothing was typed into the terminal


@pytest.mark.req("INT-2")
def test_an_empty_send_does_nothing(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{RUNNING}/peek", 1280, "peek-empty")
    n = len(app.site.sends())
    page.locator("#text").fill("   ")
    page.locator("#sendb").click()
    page.wait_for_timeout(300)
    assert len(app.site.sends()) == n and page.locator("#msg").inner_text() == ""
