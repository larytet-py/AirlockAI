"""T-F10-3: the Needs-you inbox in a real browser."""
import json

import pytest

from conftest import visit
from fakes import BLOCKED_GW

pytestmark = pytest.mark.ui


def badge(page) -> int:
    loc = page.locator("#inbox-badge")
    return int(loc.inner_text()) if loc.count() else 0


def row(page, key):
    return page.locator(f'tr[data-key="{key}"]')


def approval_state(app, sid, aid) -> str:
    return json.loads((app.site.home / "sessions" / sid / "inbox" / "approvals" / f"{aid}.json").read_text())["state"]


@pytest.mark.req("INB-2")
def test_approve_posts_and_the_row_goes(app, page_for):
    rec = app.site.approval(BLOCKED_GW, tool="kubectl_scale", args={"replicas": 2})
    key = f"approval:{BLOCKED_GW}:{rec['id']}"
    page = page_for(app)
    visit(page, app, "/inbox", 1280, "inbox-approve")
    before = badge(page)
    assert row(page, key).count() == 1 and before >= 1
    row(page, key).get_by_role("button", name="Approve", exact=True).click()
    page.wait_for_url("**/inbox?info=*")
    assert row(page, key).count() == 0
    assert approval_state(app, BLOCKED_GW, rec["id"]) == "approved"
    assert "approved" in page.locator("p.okmsg").inner_text()
    assert badge(page) == before - 1                       # the nav badge follows


@pytest.mark.req("INB-3")
def test_reject_needs_a_second_click(app, page_for):
    rec = app.site.approval(BLOCKED_GW, tool="kubectl_delete", args={"pod": "x"})
    key = f"approval:{BLOCKED_GW}:{rec['id']}"
    page = page_for(app)
    visit(page, app, "/inbox", 1280, "inbox-reject")
    btn = row(page, key).locator("button[data-arm]")
    btn.click()                                            # arms: the label is the question, nothing is posted
    assert btn.inner_text() == "Reject?" and "armed" in btn.get_attribute("class")
    page.wait_for_timeout(300)
    assert row(page, key).count() == 1 and approval_state(app, BLOCKED_GW, rec["id"]) == "pending"
    btn.click()                                            # second click within 3 s runs it
    page.wait_for_url("**/inbox?info=*")
    assert row(page, key).count() == 0
    assert approval_state(app, BLOCKED_GW, rec["id"]) == "rejected"


@pytest.mark.req("INB-3")
def test_reject_disarms_after_three_seconds(app, page_for):
    rec = app.site.approval(BLOCKED_GW, tool="kubectl_patch")
    key = f"approval:{BLOCKED_GW}:{rec['id']}"
    page = page_for(app)
    visit(page, app, "/inbox", 1280, "inbox-disarm")
    btn = row(page, key).locator("button[data-arm]")
    btn.click()
    page.wait_for_function("(k) => !document.querySelector(`tr[data-key=\"${k}\"] button.armed`)", arg=key, timeout=6000)
    assert btn.inner_text() == "Reject" and approval_state(app, BLOCKED_GW, rec["id"]) == "pending"


@pytest.mark.req("INB-4")
def test_mark_seen_removes_a_done_row_and_updates_the_badge(app, page_for):
    app.site.new_done("c1c1c101")
    page = page_for(app)
    visit(page, app, "/inbox", 1280, "inbox-seen")
    before = badge(page)
    r = row(page, "done:c1c1c101")
    assert r.count() == 1 and "Finished" in r.inner_text()
    r.get_by_role("button", name="Mark seen").click()
    page.wait_for_url("**/inbox?info=*")
    assert row(page, "done:c1c1c101").count() == 0
    assert badge(page) == before - 1
    assert "seen" in page.locator("p.okmsg").inner_text()


@pytest.mark.req("INB-2")
def test_inbox_is_usable_at_390px(app, page_for):
    page = page_for(app, width=390)
    visit(page, app, "/inbox", 390, "inbox-narrow")
    assert page.locator("table[aria-label='Needs you']").count() == 1
