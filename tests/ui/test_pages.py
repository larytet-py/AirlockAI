"""T-F10-1, T-F10-2: every page loads at 1280 and 390 px, clean, no horizontal overflow, with a screenshot."""
import pytest

from conftest import SHOTS, visit
from fakes import BLOCKED_GW, MARKUP, RUNNING

pytestmark = pytest.mark.ui

PAGES = [("ec2", "/?tab=ec2"), ("prod", "/prod"), ("inbox", "/inbox"), ("peek", f"/sessions/{RUNNING}/peek"), ("settings", "/settings"),
         ("audit", f"/audit/{RUNNING}"), ("audit-gw", f"/audit/{BLOCKED_GW}"), ("access", "/settings/access"), ("peek-markup", f"/sessions/{MARKUP}/peek"),
         ("node-sources", "/nodes/JohnTestApi/sources"), ("spawn", "/spawn"), ("nodes", "/nodes"), ("peek-gw", f"/sessions/{BLOCKED_GW}/peek"), ("mcp", "/mcp"), ("replay", f"/replay/{RUNNING}"), ("replay-gw", f"/replay/{BLOCKED_GW}")]
WIDTHS = (1280, 390)


@pytest.mark.req("NFR-12")
@pytest.mark.parametrize("width", WIDTHS)
@pytest.mark.parametrize("name,path", PAGES, ids=[n for n, _ in PAGES])
def test_page_is_clean_at_both_widths(app, page_for, name, path, width):      # T-F10-1, T-F10-2
    page = page_for(app, width=width)
    visit(page, app, path, width, name)
    assert (SHOTS / f"{name}-{width}.png").stat().st_size > 1000


@pytest.mark.req("NFR-12")
def test_every_page_and_width_has_a_screenshot(app, page_for):                 # T-F10-2: the run fails if one is missing
    page = page_for(app)
    for name, path in PAGES:
        for w in WIDTHS:
            shot = SHOTS / f"{name}-{w}.png"
            shot.unlink(missing_ok=True)
            visit(page, app, path, w, name)
            assert shot.exists() and shot.stat().st_size > 1000, f"missing screenshot {shot.name}"
