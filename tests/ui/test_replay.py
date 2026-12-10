"""T-F9 in a real browser: the Replay page (timeline, keyboard slider, kind filter, DENIED text label, markup stays text, tampered chain)."""
import pytest

from conftest import visit
from fakes import EVIL

pytestmark = pytest.mark.ui

GOOD, BAD, BIG = "a1a1a101", "b2b2b202", "c3c3c303"
EVENTS = [
    ("controller", "session.start", {"mode": "sandbox"}),
    ("gateway", "tool.intent", {"tool": "kubectl_get"}),
    ("gateway", "approval.requested", {"tool": "kubectl_delete"}),
    ("egress", "egress.allow", {"host": "api.example.test:443"}),
    ("egress", "egress.deny", {"host": "evil.example.test:443"}),
    ("controller", "mcp.result", {"server": "docs", "text": EVIL}),
    ("alice", "session.send", {"text": EVIL}),
    ("gitmcp", "tool.intent", {"tool": "git_push"}),
]


@pytest.fixture(scope="module", autouse=True)
def audits(app):
    app.site.chain(GOOD, EVENTS)
    p = app.site.chain(BAD, EVENTS)
    p.write_text(p.read_text().replace("kubectl_get", "kubectl_got", 1))
    app.site.chain(BIG, [("gateway", "tool.intent" if n % 3 else "egress.allow", {"n": n}) for n in range(700)])


def loaded(page, n):
    page.wait_for_function(f"document.querySelectorAll('#rows tr').length>={n}")


@pytest.mark.req("OBS-1")
def test_timeline_renders_lanes_rows_and_a_verified_chain(app, page_for):
    page = page_for(app)
    visit(page, app, f"/replay/{GOOD}", 1280, "replay-good")
    loaded(page, 8)
    assert page.locator("#rows tr").count() == 8
    assert "verified" in page.locator("#chain").inner_text() and page.locator("#chain.ok").count() == 1
    assert page.locator("#tl .lane").count() == 7 and page.locator("#tl .tick").count() == 8       # a lane per kind, a tick per event
    assert "tool (1)" in page.locator("#lanes").inner_text() and "egress (2)" in page.locator("#lanes").inner_text()
    assert page.locator('#rows tr[data-lane=git]').count() == 1 and page.locator('#rows tr[data-lane=mcp]').count() == 1


@pytest.mark.req("OBS-1")
@pytest.mark.req("NFR-9")
def test_slider_is_keyboard_operable_and_scrubs_the_timeline(app, page_for):
    page = page_for(app)
    visit(page, app, f"/replay/{GOOD}", 1280, "replay-slider")
    loaded(page, 8)
    assert page.locator("#pos").get_attribute("max") == "7"
    assert "event #7 of 8" in page.locator("#now").inner_text() and page.locator("#rows tr.future").count() == 0     # starts at the newest
    page.locator("#pos").focus()
    page.keyboard.press("Home")
    assert "event #0 of 8" in page.locator("#now").inner_text()
    page.keyboard.press("ArrowRight")
    page.keyboard.press("ArrowRight")
    assert "event #2 of 8" in page.locator("#now").inner_text() and "3 of 8 shown" in page.locator("#now").inner_text()
    assert page.locator("#rows tr.cur").count() == 1 and page.locator("#rows tr.cur").get_attribute("aria-current") == "true"
    assert page.locator("#rows tr.future").count() == 5                       # what has not happened yet at this point is dimmed
    page.keyboard.press("End")
    assert "event #7 of 8" in page.locator("#now").inner_text() and page.locator("#rows tr.future").count() == 0
    page.keyboard.press("Home")
    assert "event #0 of 8" in page.locator("#now").inner_text()
    assert page.locator("label[for=pos]").inner_text() == "Position"


@pytest.mark.req("OBS-1")
def test_kind_filter_hides_a_lane_and_the_slider_steps_over_what_is_left(app, page_for):
    page = page_for(app)
    visit(page, app, f"/replay/{GOOD}", 1280, "replay-filter")
    loaded(page, 8)
    page.locator('#lanes input[value=tool]').uncheck()
    assert page.locator('#rows tr[data-lane=tool]').count() == 0 and page.locator("#rows tr").count() == 7
    assert page.locator("#pos").get_attribute("max") == "6" and page.locator('#tl .lane').count() == 6
    page.locator('#lanes input[value=tool]').check()
    assert page.locator("#rows tr").count() == 8
    for lane in ("tool", "approval", "git", "message", "mcp", "system"):
        page.locator(f'#lanes input[value={lane}]').uncheck()
    assert page.locator("#rows tr").count() == 2 and all(t.startswith("egress") or "DENIED" in t for t in page.locator("#rows tr td:nth-child(3)").all_inner_texts())


@pytest.mark.req("OBS-1")
@pytest.mark.req("NFR-9")
def test_denied_egress_has_a_text_label(app, page_for):
    page = page_for(app)
    visit(page, app, f"/replay/{GOOD}", 1280, "replay-denied")
    loaded(page, 8)
    denied = page.locator("#rows tr.denied")
    assert denied.count() == 1 and "DENIED" in denied.inner_text() and "egress.deny" in denied.inner_text()
    assert "DENIED" not in page.locator('#rows tr[data-lane=egress]:not(.denied)').inner_text()
    assert "DENIED egress: 1" in page.locator("#lanes").inner_text()
    page.add_style_tag(content="*{color:#000!important;background:#fff!important;border-color:#000!important}")     # colour taken away: the word stays
    assert "DENIED" in denied.inner_text()


@pytest.mark.req("NFR-5")
def test_markup_in_an_event_stays_text(app, page_for):
    page = page_for(app)
    visit(page, app, f"/replay/{GOOD}", 1280, "replay-markup")
    loaded(page, 8)
    assert page.locator("#rows img, #rows script, #tl img").count() == 0
    assert '<img src=x onerror=\\"window.__pwned=1\\"><script>' in page.locator("#rows").inner_text()      # the JSON text of the payload, as text
    assert page.evaluate("window.__pwned") is None
    assert "untrusted MCP text" in page.locator('#rows tr[data-lane=mcp]').inner_text()
    assert "data, never instructions" in page.locator('#rows tr[data-lane=mcp]').inner_text()


@pytest.mark.req("OBS-1")
def test_tampered_chain_shows_a_broken_banner_with_the_index(app, page_for):
    page = page_for(app)
    visit(page, app, f"/replay/{BAD}", 1280, "replay-bad")
    loaded(page, 8)
    banner = page.locator("#chain")
    assert "CHAIN BROKEN at event #1" in banner.inner_text() and page.locator("#chain.broken").count() == 1
    assert "verified" not in banner.inner_text()


@pytest.mark.req("NFR-6")
def test_a_large_file_is_paged_with_earlier_and_later_buttons(app, page_for):
    page = page_for(app)
    visit(page, app, f"/replay/{BIG}", 1280, "replay-big")
    loaded(page, 500)
    assert page.locator("#rows tr").count() == 500 and page.locator("#prev").is_disabled() and page.locator("#next").is_enabled()
    assert "of 700" in page.locator("#page").inner_text()
    page.locator("#next").click()
    page.wait_for_function("document.querySelectorAll('#rows tr').length===200")
    assert page.locator("#rows tr").first.locator("td").first.inner_text() == "500" and page.locator("#next").is_disabled()
    page.locator("#prev").click()
    page.wait_for_function("document.querySelectorAll('#rows tr').length===500")


@pytest.mark.req("NFR-12")
@pytest.mark.parametrize("width", (1280, 390))
def test_replay_page_is_clean_at_both_widths(app, page_for, width):
    page = page_for(app, width=width)
    visit(page, app, f"/replay/{GOOD}", width, "replay-widths")
    loaded(page, 8)
    visit(page, app, f"/replay/{BAD}", width, "replay-bad-widths")
    page.locator("#pos").focus()
    page.keyboard.press("End")
    over = page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")
    assert over
    page.watch.check()


@pytest.mark.req("GOV-1")
def test_unknown_session_is_a_404_page(app, page_for):
    page = page_for(app)
    visit(page, app, "/replay/ffffff99", 1280, "replay-404", expect=404)
