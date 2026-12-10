"""T-F10-5 (state chips, bulk bar, broadcast) and rename in place."""
import json

import pytest

from conftest import visit
from fakes import BLOCKED_GW, BLOCKED_SB, DONE, MARKUP, RUNNING, STOPPED

pytestmark = pytest.mark.ui


def chip_text(page, sid) -> str:
    return page.locator(f'tr[data-sid="{sid}"] [data-f=agent] .chip .t').first.inner_text().strip()


@pytest.mark.req("FLT-1")
def test_every_state_chip_has_text(app, page_for):
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "ec2-chips")
    assert chip_text(page, RUNNING) == "working"
    assert chip_text(page, DONE) == "done"
    assert chip_text(page, STOPPED) == "stopped"
    assert chip_text(page, BLOCKED_SB) == "blocked"
    for chip in page.locator("[data-f=agent] .chip").all():
        assert chip.inner_text().strip(), "a chip without text"          # the state is never only a color


@pytest.mark.req("FLT-1")
def test_prod_chip_for_a_gateway_session_is_blocked(app, page_for):
    page = page_for(app)
    visit(page, app, "/prod", 1280, "prod-chips")
    assert chip_text(page, BLOCKED_GW) == "blocked"


@pytest.mark.req("NFR-3")
def test_markup_in_a_session_name_is_text_in_the_table(app, page_for):
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "ec2-markup")
    assert page.locator("tr[data-sid] img, tr[data-sid] script").count() == 0
    assert "<img src=x" in page.locator(f'tr[data-sid="{MARKUP}"]').inner_text()
    assert page.evaluate("window.__pwned") is None


@pytest.mark.req("FLT-1")
def test_bulk_bar_select_and_broadcast_with_enter(app, page_for):
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "ec2-bulk")
    bar = page.locator(".bbar[data-for=sess]")
    assert bar.is_hidden()
    page.locator(f'tr[data-sid="{RUNNING}"] input.rowsel').check()
    page.locator(f'tr[data-sid="{MARKUP}"] input.rowsel').check()
    assert bar.is_visible() and "2 sessions" in bar.locator(".count").inner_text()
    n = len(app.site.sends())
    field = bar.locator("input.bcast")
    field.fill("status please")
    field.press("Enter")                                            # Enter clicks Broadcast, never "Stop & remove"
    page.wait_for_url("**info=*")
    assert "sent to 2 sessions" in page.locator("p.ok").inner_text()
    new = app.site.sends()[n:]
    assert sorted({s[0] for s in new}) == sorted([RUNNING, MARKUP]) and len(new) == 4
    for sid in (RUNNING, MARKUP, DONE):                              # nothing was stopped or removed
        assert json.loads((app.site.home / "sessions" / sid / "session.json").read_text())["status"] == "running"
    assert page.locator(f'tr[data-sid="{RUNNING}"]').count() == 1


@pytest.mark.req("INT-3")
def test_enter_in_the_broadcast_field_never_stops_sessions(app, page_for):
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "ec2-bcast-enter")
    posted = []
    page.on("request", lambda r: posted.append(r.url) if r.method == "POST" else None)
    page.locator(f'tr[data-sid="{BLOCKED_SB}"] input.rowsel').check()
    field = page.locator(".bbar[data-for=sess] input.bcast")
    field.fill("hello")
    field.press("Enter")
    page.wait_for_url(lambda u: "info=" in u or "error=" in u)
    assert posted and all(u.endswith("/api/fleet/broadcast") for u in posted), posted


@pytest.mark.req("INT-3")
def test_bulk_stop_needs_two_clicks_and_clear_works(app, page_for):
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "ec2-bulk-arm")
    page.locator(f'tr[data-sid="{RUNNING}"] input.rowsel').check()
    btn = page.locator(".bbar[data-for=sess] button[data-arm-tpl]")
    btn.click()
    assert "armed" in btn.get_attribute("class")
    page.locator(".bbar[data-for=sess] button.x").click()           # clear the selection: the bar goes, nothing was posted
    assert page.locator(".bbar[data-for=sess]").is_hidden()
    assert page.locator(f'tr[data-sid="{RUNNING}"]').count() == 1


@pytest.mark.req("FLT-1")
@pytest.mark.req("FLT-12")
def test_rename_in_place(app, page_for):
    app.site.session("c2c2c202", name="before", task="x")
    app.site.hook("c2c2c202", "working", "x")
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "ec2-rename")
    row = page.locator('tr[data-sid="c2c2c202"]')
    row.locator(".nm").first.click()
    box = row.locator(".nmwrap input[name=name]")
    assert box.is_visible() and box.input_value() == "before"
    box.press("Escape")                                             # Esc cancels
    assert row.locator(".nm").first.is_visible() and row.locator(".nm").first.inner_text() == "before"
    row.locator(".nm").first.click()
    box.fill("after-name")
    box.press("Enter")
    page.wait_for_url("**/")  # redirect back to the list
    page.wait_for_selector('tr[data-sid="c2c2c202"] .nm:text("after-name")')
    assert json.loads((app.site.home / "sessions" / "c2c2c202" / "session.json").read_text())["name"] == "after-name"
