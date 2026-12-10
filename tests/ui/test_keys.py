"""T-F10-6: keyboard shortcuts j k x Enter b n ?, and that they are ignored while an input has focus."""
import pytest

from conftest import visit
from fakes import BLOCKED_SB, DONE, RUNNING

pytestmark = pytest.mark.ui


def cursor(page) -> str | None:
    loc = page.locator("tr.cursor")
    return (loc.first.get_attribute("data-key") if loc.count() else None)


@pytest.fixture
def ec2(app, page_for):
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "ec2-keys")
    page.locator("body").click(position={"x": 5, "y": 5})
    return page


@pytest.mark.req("NFR-9")
def test_j_and_k_move_the_cursor(ec2):
    keys = ec2.evaluate("[...document.querySelectorAll('tr[data-kind]')].filter(r=>r.offsetParent).map(r=>r.dataset.key)")
    assert len(keys) >= 4
    ec2.keyboard.press("j")
    assert cursor(ec2) == keys[0]
    ec2.keyboard.press("j")
    assert cursor(ec2) == keys[1]
    ec2.keyboard.press("k")
    assert cursor(ec2) == keys[0]
    ec2.keyboard.press("k")
    assert cursor(ec2) == keys[0]                                    # stops at the top


@pytest.mark.req("NFR-9")
def test_x_ticks_the_row_and_escape_clears(ec2):
    sid_row = ec2.locator(f'tr[data-sid="{RUNNING}"]')
    sid_row.locator("td").nth(2).click()                             # a plain cell: sets the cursor
    assert cursor(ec2) == RUNNING
    ec2.keyboard.press("x")
    assert sid_row.locator("input.rowsel").is_checked()
    assert ec2.locator(".bbar[data-for=sess]").is_visible()
    ec2.keyboard.press("Escape")
    assert not sid_row.locator("input.rowsel").is_checked() and ec2.locator(".bbar[data-for=sess]").is_hidden()


@pytest.mark.req("NFR-9")
def test_n_jumps_to_the_next_session_that_needs_you(ec2):
    ec2.keyboard.press("n")
    first = cursor(ec2)
    assert first in (BLOCKED_SB, DONE)
    ec2.keyboard.press("n")
    second = cursor(ec2)
    assert second in (BLOCKED_SB, DONE) and second != first
    ec2.keyboard.press("n")
    assert cursor(ec2) == first                                       # wraps


@pytest.mark.req("NFR-9")
def test_enter_opens_claude_for_the_cursor_row(ec2, ctx_for, app):
    ec2.locator(f'tr[data-sid="{RUNNING}"]').locator("td").nth(2).click()
    with ec2.context.expect_page() as popup:
        ec2.keyboard.press("Enter")
    p = popup.value
    assert f"/sessions/{RUNNING}/term" in p.url and "cmd=claude" in p.url
    p.close()


@pytest.mark.req("NFR-9")
def test_b_focuses_the_broadcast_field_and_typing_there_is_text(ec2):
    ec2.locator(f'tr[data-sid="{RUNNING}"] input.rowsel').check()
    ec2.locator("body").click(position={"x": 5, "y": 5})
    ec2.keyboard.press("b")
    assert ec2.evaluate("document.activeElement.classList.contains('bcast')")
    before = cursor(ec2)
    ec2.keyboard.type("jkxn? b")                                      # all of these are plain text in an input
    assert ec2.locator("input.bcast").input_value() == "jkxn? b"
    assert cursor(ec2) == before and not ec2.locator("#keys").evaluate("d => d.open")


@pytest.mark.req("NFR-9")
def test_question_mark_opens_the_help_and_escape_closes_it(ec2):
    ec2.keyboard.press("?")
    assert ec2.locator("#keys").evaluate("d => d.open")
    ec2.keyboard.press("Escape")
    assert not ec2.locator("#keys").evaluate("d => d.open")


@pytest.mark.req("NFR-9")
def test_keys_are_ignored_while_an_input_has_focus(ec2):
    ec2.locator("button[data-show-form=addnode]").click()
    assert ec2.evaluate("document.activeElement.name") == "name"
    before = cursor(ec2)
    ec2.keyboard.type("j?x")
    assert ec2.locator("#addnode input[name=name]").input_value() == "j?x"
    assert cursor(ec2) == before and not ec2.locator("#keys").evaluate("d => d.open")
    assert ec2.locator("input.rowsel:checked").count() == 0


@pytest.mark.req("NFR-9")
def test_number_keys_switch_views(ec2):
    ec2.keyboard.press("3")
    ec2.wait_for_url("**/inbox")
    ec2.keyboard.press("4")
    ec2.wait_for_url("**/settings")
