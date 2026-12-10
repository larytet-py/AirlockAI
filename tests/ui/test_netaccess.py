"""T-F11-13: network access requests in a real browser: the inbox item, Approve, the two-click Reject, text-only reasons, both widths."""
import json

import pytest

from conftest import visit
from fakes import EVIL, NETS

pytestmark = pytest.mark.ui


def row(page, key):
    return page.locator(f'tr[data-key="{key}"]')


def kinds(app, sid):
    f = app.site.home / "audit" / f"{sid}.jsonl"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


@pytest.mark.req("NET-2")
@pytest.mark.req("NFR-12")
@pytest.mark.parametrize("width", [1280, 390])
def test_the_request_shows_host_reason_session_and_owner_without_overflow(net_app, page_for, width):
    rid = net_app.site.net_request(NETS, "files.example.test", 8443, "download the fixtures")
    page = page_for(net_app, width=width)
    visit(page, net_app, "/inbox", width, "net-inbox")
    r = row(page, f"net:{NETS}:{rid}")
    text = r.inner_text()
    assert r.count() == 1
    for word in ("wants network: files.example.test:8443", "download the fixtures", NETS, "alice", "network"):
        assert word in text
    assert r.get_by_role("button", name="Approve", exact=True).count() == 1 and r.get_by_role("link", name="Peek").count() == 1
    assert r.get_by_role("button", name="Reject").count() == 1


@pytest.mark.req("NET-2")
@pytest.mark.req("NET-3")
def test_approve_removes_the_row_and_appends_the_target(net_app, page_for):
    rid = net_app.site.net_request(NETS, "approve.example.test")
    key = f"net:{NETS}:{rid}"
    page = page_for(net_app)
    visit(page, net_app, "/inbox", 1280, "net-approve")
    before = page.locator("#inbox-badge").inner_text()
    row(page, key).get_by_role("button", name="Approve", exact=True).click()
    page.wait_for_url("**/inbox?info=*")
    assert row(page, key).count() == 0 and "approved" in page.locator("p.okmsg").inner_text()
    assert net_app.site.net_state(NETS, rid) == "granted" and "approve.example.test:443" in net_app.site.allow_lines(NETS)
    assert int(page.locator("#inbox-badge").inner_text() if page.locator("#inbox-badge").count() else 0) == int(before) - 1
    grant = [e for e in kinds(net_app, NETS) if e["kind"] == "egress.grant"][-1]["payload"]
    assert grant["user"] == "alice" and grant["host"] == "approve.example.test"


@pytest.mark.req("NET-2")
@pytest.mark.req("INB-3")
def test_reject_needs_two_clicks(net_app, page_for):
    rid = net_app.site.net_request(NETS, "reject.example.test")
    key = f"net:{NETS}:{rid}"
    page = page_for(net_app)
    visit(page, net_app, "/inbox", 1280, "net-reject")
    btn = row(page, key).locator("button[data-arm]")
    btn.click()
    assert btn.inner_text() == "Reject?" and "armed" in btn.get_attribute("class")
    page.wait_for_timeout(300)
    assert row(page, key).count() == 1 and net_app.site.net_state(NETS, rid) == "pending"
    btn.click()
    page.wait_for_url("**/inbox?info=*")
    assert row(page, key).count() == 0 and net_app.site.net_state(NETS, rid) == "denied"
    assert "reject.example.test:443" not in net_app.site.allow_lines(NETS)
    assert any(e["kind"] == "egress.deny" and e["payload"]["user"] == "alice" for e in kinds(net_app, NETS))


@pytest.mark.req("NET-4")
@pytest.mark.req("NFR-5")
def test_markup_in_the_reason_stays_text_and_a_forged_file_is_not_listed(net_app, page_for):
    rid = net_app.site.net_request(NETS, "markup.example.test", reason=EVIL)
    forged = net_app.site.net_request(NETS, "169.254.169.254", reason="metadata")
    page = page_for(net_app)
    visit(page, net_app, "/inbox", 1280, "net-markup")
    r = row(page, f"net:{NETS}:{rid}")
    assert "<img src=x" in r.inner_text() and "window.__pwned=1" in r.inner_text()          # shown as characters
    assert r.locator("img, script").count() == 0 and page.evaluate("() => window.__pwned") is None
    assert row(page, f"net:{NETS}:{forged}").count() == 0
    page.set_viewport_size({"width": 390, "height": 900})
    assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")
