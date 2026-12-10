"""F6 in a real browser: the Nodes page (thresholds as text, the start chip, both widths), the summary strip filters, Wake."""
import json
import re
import time

import pytest

from conftest import visit
from fakes import BLOCKED_GW, BLOCKED_SB, RUNNING, STOPPED

pytestmark = pytest.mark.ui

SLEPT = "5c5c5c01"


def clean(page):
    """No console error, page error or failed request. A poll cut short by our own navigation (ERR_ABORTED) is not a failure."""
    bad = [p for p in page.watch.problems if "ERR_ABORTED" not in p]
    assert not bad, "\n".join(bad)


def row(page, node):
    return page.locator(f'#nodes tr[data-node="{node}"]')


@pytest.mark.req("NOD-1")
@pytest.mark.req("NFR-9")
@pytest.mark.parametrize("width", [1280, 390])
def test_nodes_page_shows_thresholds_as_text_and_is_clean(nodes_app, page_for, width):
    page = page_for(nodes_app, width=width)
    visit(page, nodes_app, "/nodes", width, "nodes-data")                      # no console error, no failed request, no overflow
    john = row(page, "JohnTestApi").inner_text()
    assert "9.50 8.40 7.30" in john and "4 cores" in john
    assert "above 4 cores" in john and "89%" in john and "full" in john            # a word next to each red number, not colour alone
    assert "load 9.50 above 4 cores" in john and "disk / 89% full" in john
    assert "15.0 / 16 GB" in john or "15 / 16 GB" in john                          # memory: used / total
    assert "4 / 2" in john                                                          # four running sessions, two slots
    jane = row(page, "JaneTestApi").inner_text()
    assert "0.50 0.40 0.30" in jane and "50%" in jane and "above" not in jane and "full" not in jane
    assert "0 / 1" in jane
    assert page.locator("#nodes .hot").count() >= 3                                 # the class is there too, in addition to the text
    assert page.locator(".err").inner_text().strip() == ""
    assert "unreachable" in row(page, "JillTestApi").inner_text()                   # no ssh answer, no instance: unreachable, rest unaffected
    assert "up" in row(page, "JaneTestApi").inner_text()


@pytest.mark.req("NOD-2")
def test_the_start_chip_posts_to_the_existing_endpoint_and_then_pulses(nodes_app, page_for):
    page = page_for(nodes_app)
    visit(page, nodes_app, "/nodes", 1280, "nodes-start")
    chip = row(page, "JoeTestApi").locator("button.chip")
    assert "instance stopped" in chip.inner_text() and "start" in chip.inner_text()
    assert row(page, "JohnTestApi").locator("button.chip").count() == 0
    nodes_app.site.ec2_states({"i-0aaa": "running", "i-0bbb": "running", "i-0ccc": "pending"})     # what AWS says once the start request lands
    chip.click()
    page.wait_for_url("**/nodes?info=*")
    assert "JoeTestApi: start requested" in page.locator("#info").inner_text()
    assert any("start-instances" in c and "i-0ccc" in c for c in nodes_app.site.aws_calls())
    pulsing = row(page, "JoeTestApi").locator(".chip.c-warn.pulse")
    assert pulsing.count() == 1 and "instance starting" in pulsing.inner_text()
    assert row(page, "JoeTestApi").locator("button.chip").count() == 0                  # nothing to click while it starts
    page.watch.check()
    nodes_app.site.ec2_states({"i-0aaa": "running", "i-0bbb": "running", "i-0ccc": "stopped"})


@pytest.mark.req("NOD-1")
def test_the_nodes_tab_is_in_the_nav_and_key_5_opens_it(app, page_for):
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "ec2-for-nodes-key")
    assert page.locator("nav a.tab", has_text="Nodes").count() == 1
    page.keyboard.press("5")
    page.wait_for_url("**/nodes")
    assert page.locator("nav a.tab.on", has_text="Nodes").count() == 1


@pytest.mark.req("FLT-9")
@pytest.mark.parametrize("width", [1280, 390])
def test_the_summary_strip_counts_are_filter_links(app, page_for, width):
    page = page_for(app, width=width)
    visit(page, app, "/?tab=ec2", width, "ec2-strip")
    strip = page.locator(".strip")
    assert strip.is_visible()
    text = strip.inner_text()
    for word in ("blocked", "working", "done", "idle", "stopped", "stuck", "overlapping", "slots", "spend today"):
        assert word in text
    assert re.search(r"overlapping\s+\d+", text) and "spend today n/a" in text.replace("\n", " ")   # overlapping is a real count (F8); spend is n/a until a cost source
    assert page.locator(f'tr[data-sid="{RUNNING}"]').count() == 1 and page.locator(f'tr[data-sid="{BLOCKED_SB}"]').count() == 1
    strip.get_by_role("link", name=re.compile(r"^blocked \d+$")).click()
    page.wait_for_url("**/?tab=ec2&state=blocked")
    assert page.locator(f'tr[data-sid="{BLOCKED_SB}"]').count() == 1
    assert page.locator(f'tr[data-sid="{RUNNING}"]').count() == 0 and page.locator(f'tr[data-sid="{STOPPED}"]').count() == 0
    assert "aria-current" in page.locator(".strip .sc.on").evaluate("e=>e.outerHTML")
    page.get_by_role("link", name="by owner").click()                                 # the filter stays when the grouping changes
    page.wait_for_url(re.compile(r"state=blocked"))
    assert "group=owner" in page.url and page.locator(f'tr[data-sid="{BLOCKED_SB}"]').count() == 1
    page.locator(".strip .sc.on a", has_text="clear").click()
    page.wait_for_url(re.compile(r"/\?tab=ec2&group=owner$"))
    assert page.locator(f'tr[data-sid="{RUNNING}"]').count() == 1
    clean(page)


@pytest.mark.req("FLT-9")
def test_the_prod_strip_filters_gateway_sessions(app, page_for):
    page = page_for(app)
    visit(page, app, "/prod", 1280, "prod-strip")
    page.locator(".strip").get_by_role("link", name=re.compile(r"^blocked \d+$")).click()
    page.wait_for_url("**/prod?state=blocked")
    assert page.locator(f'tr[data-sid="{BLOCKED_GW}"]').count() == 1
    page.locator(".strip").get_by_role("link", name=re.compile(r"^idle \d+$")).click()
    page.wait_for_url("**/prod?state=idle")
    assert page.locator(f'tr[data-sid="{BLOCKED_GW}"]').count() == 0 and page.locator("#sess tbody").inner_text().strip()
    clean(page)


@pytest.mark.req("INT-2")
def test_peek_of_a_gateway_session_polls_without_a_console_error(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{BLOCKED_GW}/peek", 1280, "peek-gw")
    page.wait_for_timeout(300)
    assert "No terminal to show" in page.locator("#out").inner_text() or page.locator("#out").inner_text().strip()
    assert page.locator("#msg").inner_text().strip() == ""
    assert page.locator("#sendb").is_disabled()
    clean(page)


@pytest.mark.req("LIF-4")
def test_a_slept_session_has_a_wake_button_that_starts_it_again(nodes_app, page_for):
    nodes_app.site.session(SLEPT, mode="gateway", status="stopped", up=False, name="napper", slept_at=time.time() - 300,
                           ended_at=time.time() - 300, task="rest and wake", ttl={"idle_sleep_s": 600, "remove_s": 86400})
    (nodes_app.site.home / "ws" / SLEPT).mkdir(parents=True, exist_ok=True)
    (nodes_app.site.home / "ws" / SLEPT / "work.txt").write_text("keep me")
    page = page_for(nodes_app)
    visit(page, nodes_app, "/prod", 1280, "prod-wake")
    tr = page.locator(f'tr[data-sid="{SLEPT}"]')
    assert "stopped" in tr.locator("[data-f=agent]").inner_text()
    wake = tr.get_by_role("button", name=re.compile("Wake"))
    assert wake.count() == 1
    wake.click()
    page.wait_for_url(re.compile(r"/prod(\?.*)?$"))
    page.wait_for_timeout(500)
    st = json.loads((nodes_app.site.home / "sessions" / SLEPT / "session.json").read_text())
    err = page.locator("p.err").inner_text()
    assert st["status"] in ("running", "starting"), (st.get("status"), st.get("error"), err)
    assert "slept_at" not in st and st["name"] == "napper" and st["task"] == "rest and wake"
    assert (nodes_app.site.home / "ws" / SLEPT / "work.txt").read_text() == "keep me"
    log = [json.loads(x) for x in (nodes_app.site.home / "audit" / f"{SLEPT}.jsonl").read_text().splitlines()]
    assert "session.wake" in [x["kind"] for x in log]
    page.reload()
    assert page.locator(f'tr[data-sid="{SLEPT}"]').get_by_role("button", name=re.compile("Wake")).count() == 0
