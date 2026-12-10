"""T-F12-9 in a real browser: a session is reachable by name, and its pages show the name in the heading and the tab title."""
import pytest

from conftest import visit
from fakes import MARKUP, RUNNING

pytestmark = pytest.mark.ui

NAME = "build-api"          # the seeded name of RUNNING


@pytest.mark.parametrize("width", [1280, 390])
@pytest.mark.req("FLT-13")
@pytest.mark.req("FLT-14")
def test_peek_by_name_lands_on_the_id_url_with_the_name_in_heading_and_title(app, page_for, width):
    page = page_for(app)
    visit(page, app, f"/sessions/{NAME}/peek?x=1", width, "names-peek")
    assert page.url.endswith(f"/sessions/{RUNNING}/peek?x=1")
    assert page.title() == f"{NAME} - Peek"
    h1 = page.locator("main h1")
    assert h1.inner_text().strip() == f"Peek {NAME} {RUNNING}" and h1.locator("code").inner_text() == RUNNING
    page.wait_for_function("document.getElementById('out').textContent.includes('hello from the fake pane')")     # the polling works on the id


@pytest.mark.parametrize("width", [1280, 390])
@pytest.mark.req("FLT-13")
@pytest.mark.req("FLT-14")
def test_replay_by_name(app, page_for, width):
    page = page_for(app)
    visit(page, app, f"/replay/{NAME}", width, "names-replay")
    assert page.url.endswith(f"/replay/{RUNNING}")
    assert page.title() == f"{NAME} - Replay"
    assert page.locator("main h1").inner_text().strip() == f"Replay {NAME} {RUNNING}"


@pytest.mark.parametrize("width", [1280, 390])
@pytest.mark.req("FLT-13")
@pytest.mark.req("FLT-14")
def test_terminal_by_name_has_the_name_in_the_tab_title(app, page_for, width):
    page = page_for(app)
    page.route_web_socket("**/sessions/*/ws*", lambda ws: ws.send(b"hi\r\n"))
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{app.url}/sessions/{NAME}/term?cmd=claude", wait_until="networkidle")
    assert page.url.endswith(f"/sessions/{RUNNING}/term?cmd=claude")
    assert page.title() == f"{NAME} - claude"


@pytest.mark.req("FLT-13")
def test_markup_in_a_name_stays_text_in_the_heading_and_title(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{MARKUP}/peek", 1280, "names-markup")
    assert "<img" in page.locator("main h1").inner_text() and page.locator("main h1 img").count() == 0
    assert "<img" in page.title() and page.evaluate("window.__pwned") is None


@pytest.mark.req("FLT-14")
def test_an_unknown_name_is_the_same_404_page(app, page_for):
    page = page_for(app)
    visit(page, app, "/sessions/no-such-name/peek", 1280, "names-404", expect=404)
