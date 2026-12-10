"""T-F10-7: roles in a real browser (a second app whose config has a `fleet:` block; the user comes from the X-Remote-User header)."""
import pytest

from conftest import visit
from fakes import HIDDEN, RUNNING

pytestmark = pytest.mark.ui


@pytest.mark.req("GOV-1")
def test_viewer_sees_no_write_buttons(roles_app, page_for):
    page = page_for(roles_app, user="vera")
    visit(page, roles_app, "/?tab=ec2", 1280, "roles-viewer-ec2")
    row = page.locator(f'tr[data-sid="{RUNNING}"]')
    assert row.count() == 1                                          # team visibility: a viewer sees it
    assert row.locator("input.rowsel, [data-claude], .cmd, button:not(.kebab), .menu button").count() == 0
    assert row.locator(".menu a").all_inner_texts() == ["Peek", "Replay"]      # the only things the menu offers: look, not touch
    assert row.locator(".opens a").count() == 2            # peek and replay are allowed
    assert page.locator("tr[data-kind=sess] input.rowsel").count() == 0
    assert page.locator("#addnode").count() == 0 and page.locator("[data-show-form=addnode]").count() == 0
    assert page.locator("tr[data-kind=sess] .nm").count() == 0       # no click-to-rename


@pytest.mark.req("GOV-1")
def test_viewer_cannot_see_a_private_session(roles_app, page_for):
    page = page_for(roles_app, user="vera")
    visit(page, roles_app, "/?tab=ec2", 1280, "roles-viewer-list")
    assert page.locator(f'tr[data-sid="{HIDDEN}"]').count() == 0
    assert "secret" not in page.locator("main").inner_text()


@pytest.mark.req("GOV-1")
def test_a_hidden_session_gives_the_same_404_page_as_a_missing_one(roles_app, page_for):
    page = page_for(roles_app, user="vera")
    hidden = visit(page, roles_app, f"/sessions/{HIDDEN}/peek", 1280, "roles-hidden", expect=404)
    hidden_body = page.content()
    missing = visit(page, roles_app, "/sessions/9999aaaa/peek", 1280, "roles-missing", expect=404)
    assert hidden.status == missing.status == 404
    assert hidden_body.replace(HIDDEN, "X") == page.content().replace("9999aaaa", "X")
    assert "unknown session" in hidden_body and "secret" not in hidden_body


@pytest.mark.req("GOV-1")
def test_the_owner_and_an_operator_see_the_private_session(roles_app, page_for):
    for user in (None, "olga"):
        page = page_for(roles_app, user=user)
        visit(page, roles_app, f"/sessions/{HIDDEN}/peek", 1280, f"roles-private-{user or 'owner'}")
        page.wait_for_function("document.getElementById('out').textContent.includes('private pane')")


@pytest.mark.req("GOV-2")
def test_the_header_is_ignored_without_a_user_header_in_the_config(app, page_for):
    page = page_for(app, user="vera")                                # the plain app has no fleet block: vera is just the owner's browser
    visit(page, app, "/?tab=ec2", 1280, "roles-plain")
    assert page.locator("tr[data-kind=sess] input.rowsel").count() > 0


@pytest.mark.req("NOD-4")
def test_quota_edit_works_for_an_operator(roles_app, page_for):
    page = page_for(roles_app, user="olga")
    visit(page, roles_app, "/settings", 1280, "roles-quota-operator")
    form = page.locator("form:has(input[name=kind][value=user])")
    form.locator("input[name=name]").fill("carol")
    form.locator("input[name=limit]").fill("2")
    form.get_by_role("button", name="Set").click()
    page.wait_for_load_state("networkidle")
    row = page.locator("table[aria-label='Limits per user'] tr", has_text="carol")
    assert row.count() == 1 and row.inner_text().split()[-1] == "2"
    assert "quotas" in roles_app.site.config.read_text() and "carol" in roles_app.site.config.read_text()


@pytest.mark.req("NOD-4")
@pytest.mark.parametrize("user", ["vera", None])                     # a viewer, and the owner who is no operator
def test_quota_edit_is_absent_for_others(roles_app, page_for, user):
    page = page_for(roles_app, user=user)
    visit(page, roles_app, "/settings", 1280, f"roles-quota-{user or 'owner'}")
    assert page.locator("form[action='/settings/quotas']").count() == 0
    assert "Only operators can change limits" in page.locator("main").inner_text()
