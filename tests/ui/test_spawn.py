"""F5 in a real browser: the Spawn page, the kill switch (two clicks), the group edit in place, and what a viewer does not see."""
import json
import time

import pytest

from conftest import visit
from fakes import BLOCKED_GW, BLOCKED_SB, RUNNING

pytestmark = pytest.mark.ui

KILL_GW, GROUP_SB = "9a9a9a01", "9a9a9a02"


def record(app, sid) -> dict:
    return json.loads((app.site.home / "sessions" / sid / "session.json").read_text())


def audit_kinds(app, sid) -> list[dict]:
    f = app.site.home / "audit" / f"{sid}.jsonl"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


@pytest.mark.req("LIF-2")
@pytest.mark.parametrize("width", [1280, 390])
def test_spawn_page_shows_template_cards_and_the_form(app, page_for, width):
    page = page_for(app, width=width)
    visit(page, app, "/spawn", width, "spawn-cards")
    cards = page.locator("label.card")
    assert cards.count() == 2
    assert "One agent, model API only" in cards.first.inner_text() and "agent:dev" in cards.first.inner_text()
    assert cards.first.locator("input[type=radio]").is_checked()
    cards.nth(1).click()                                                  # choosing a card selects it
    assert cards.nth(1).locator("input").is_checked() and not cards.first.locator("input").is_checked()
    assert page.locator("select[name=node] option").all_inner_texts() == ["JohnTestApi", "JaneTestApi", "uat"]
    assert page.locator("input[name=count]").get_attribute("max") == "8"
    assert page.locator("a.tab", has_text="Spawn").count() in (0, 1)       # the tab strip is hidden on a phone


@pytest.mark.req("LIF-2")
def test_count_above_eight_is_stopped_by_the_form_and_by_the_server(app, page_for):
    page = page_for(app)
    visit(page, app, "/spawn", 1280, "spawn-count")
    page.locator("input[name=count]").fill("9")
    assert page.evaluate("document.querySelector('input[name=count]').validity.rangeOverflow") is True
    page.locator("#spawnb").click()
    assert page.url.endswith("/spawn")                                    # the browser refused to submit
    n = len(list((app.site.home / "sessions").glob("*")))
    page.evaluate("document.querySelector('input[name=count]').removeAttribute('max')")      # a hand-made request
    page.locator("#spawnb").click()
    page.wait_for_url("**/spawn?error=*")
    assert "out of range" in page.locator("#err").inner_text() and "1 to 8" in page.locator("#err").inner_text()
    assert len(list((app.site.home / "sessions").glob("*"))) == n         # nothing was created
    assert page.locator("p.err").is_visible()


@pytest.mark.req("LIF-2")
def test_spawn_refuses_a_loosened_request_with_the_reason(app, page_for):
    page = page_for(app)
    visit(page, app, "/spawn", 1280, "spawn-refused")
    resp = page.request.post(app.url + "/api/fleet/spawn", form={"template": "dev", "node": "JohnTestApi", "egress": "mirrors"},
                             headers={"origin": app.url})
    assert resp.status == 400 and "wider than template dev allows" in resp.json()["error"]


@pytest.mark.req("LIF-2")
@pytest.mark.req("FLT-11")
def test_spawn_succeeds_and_the_sessions_carry_the_template_group_and_task(app, page_for):
    page = page_for(app)
    visit(page, app, "/spawn", 1280, "spawn-ok")
    page.locator("label.card").first.click()
    page.locator("select[name=node]").select_option("uat")                 # a PROD environment: the gateway start path with the fake docker
    page.locator("input[name=count]").fill("2")
    page.locator("input[name=group]").fill("ui-batch")
    page.locator("textarea[name=task]").fill("check the pods <b>now</b>")
    page.locator("#spawnb").click()
    page.wait_for_url("**/prod*")
    deadline, found = time.time() + 40, []
    while time.time() < deadline and len(found) < 2:
        time.sleep(0.5)
        found = [r for r in (json.loads(f.read_text()) for f in (app.site.home / "sessions").glob("*/session.json")) if r.get("template") == "dev"]
    assert len(found) == 2, f"started: {found}"
    for r in found:
        assert (r["group"], r["task"], r["owner"], r["budget_usd"], r["mode"], r["image"]) == \
            ("ui-batch", "check the pods <b>now</b>", "alice", 5.0, "gateway", "agent:dev")
        assert r["ttl"] == {"idle_sleep_s": 3600, "remove_s": 86400}
    page.goto(app.url + "/prod", wait_until="networkidle")
    assert page.locator("tr[data-kind=psess] small.sub", has_text="ui-batch").count() == 2
    assert page.locator("tr[data-kind=psess] img, tr[data-kind=psess] b", has_text="now").count() == 0       # the task is text
    page.watch.check()


@pytest.mark.req("LIF-5")
def test_kill_is_two_clicks_and_the_first_posts_nothing(app, page_for):
    app.site.session(KILL_GW, mode="gateway", name="to-kill", task="doomed")
    page = page_for(app)
    visit(page, app, "/prod", 1280, "kill-two-click")
    row = page.locator(f'tr[data-sid="{KILL_GW}"]')
    btn = row.locator("button.btn", has_text="Kill")
    assert btn.count() == 1 and btn.inner_text() == "Kill"
    btn.click()                                                            # first click: arms
    assert btn.inner_text() == "Kill?" and "armed" in (btn.get_attribute("class") or "")
    page.wait_for_timeout(400)
    assert record(app, KILL_GW)["status"] == "running" and not any(x["kind"] == "session.kill" for x in audit_kinds(app, KILL_GW))
    btn.click()                                                            # second click: posts
    page.wait_for_load_state("networkidle")
    deadline = time.time() + 10
    while time.time() < deadline and record(app, KILL_GW)["status"] != "stopped":
        time.sleep(0.2)
    assert record(app, KILL_GW)["status"] == "stopped"
    k = [x for x in audit_kinds(app, KILL_GW) if x["kind"] == "session.kill"]
    assert len(k) == 1 and k[0]["payload"]["user"] == "alice" and k[0]["payload"]["egress_closed"] is True


@pytest.mark.req("LIF-5")
def test_kill_button_on_the_peek_page_is_two_clicks(app, page_for):
    sid = "9a9a9a03"
    app.site.session(sid, name="peek-kill")
    app.site.pane(sid, "$ claude\nworking\n")
    page = page_for(app)
    visit(page, app, f"/sessions/{sid}/peek", 1280, "peek-kill")
    btn = page.locator("#killb")
    btn.click()
    assert btn.inner_text() == "Kill session?"
    page.wait_for_timeout(300)
    assert record(app, sid)["status"] == "running"
    btn.click()
    page.wait_for_url(lambda u: "/peek" not in u)
    assert record(app, sid)["status"] in ("stopped", "needs_cleanup")      # the fake ssh node may not confirm the revoke
    assert any(x["kind"] == "session.kill" for x in audit_kinds(app, sid))
    page.wait_for_load_state("networkidle")
    page.watch.problems.clear()                                            # the open peek poll met the stopped session (409) before the redirect


@pytest.mark.req("FLT-11")
def test_group_is_edited_in_place_and_blank_clears_it(app, page_for):
    app.site.session(GROUP_SB, name="grp", task="grouping")
    page = page_for(app)
    visit(page, app, "/?tab=ec2", 1280, "group-edit")
    cell = page.locator(f'tr[data-sid="{GROUP_SB}"] [data-f=group]')
    cell.locator(".nm").click()                                            # P1: click turns the text into a field
    field = cell.locator("input[name=group]")
    assert field.is_visible()
    field.fill("alpha team")
    field.press("Enter")
    page.wait_for_load_state("networkidle")
    assert record(app, GROUP_SB)["group"] == "alpha team"
    cell = page.locator(f'tr[data-sid="{GROUP_SB}"] [data-f=group]')
    assert "alpha team" in cell.inner_text()
    cell.locator(".nm").click()
    cell.locator("input[name=group]").fill("")
    cell.locator("input[name=group]").press("Enter")
    page.wait_for_load_state("networkidle")
    assert "group" not in record(app, GROUP_SB)
    cell = page.locator(f'tr[data-sid="{GROUP_SB}"] [data-f=group]')
    cell.locator(".nm").click()
    cell.locator("input[name=group]").fill("bad;name")                     # the pattern stops it in the browser
    cell.locator("input[name=group]").press("Enter")
    page.wait_for_timeout(300)
    assert "group" not in record(app, GROUP_SB)
    page.watch.check()


@pytest.mark.req("GOV-1")
@pytest.mark.req("LIF-5")
def test_viewer_sees_no_kill_no_spawn_no_group_edit_and_no_decision_buttons(roles_app, page_for):
    page = page_for(roles_app, user="vera")
    visit(page, roles_app, "/?tab=ec2", 1280, "roles-viewer-f5")
    assert page.locator("button", has_text="Kill").count() == 0 and page.locator('[formaction$="/kill"]').count() == 0
    assert page.locator("tr[data-kind=sess] [data-f=group] .nm").count() == 0
    assert page.locator("a.tab", has_text="Spawn").count() == 0
    assert page.locator("tr[data-kind=nodes] input.rowsel, tr[data-kind=nodes] .kebab, tr[data-kind=nodes] .nm").count() == 0   # F10 follow-up
    visit(page, roles_app, "/spawn", 1280, "roles-viewer-spawn")
    assert page.locator("form#spawnf").count() == 0 and "may not start sessions" in page.locator("main").inner_text()
    visit(page, roles_app, "/prod", 1280, "roles-viewer-prod")                                                           # F10 follow-up
    assert "kubectl_delete" in page.locator("#wait").inner_text()
    assert page.locator("#wait button").count() == 0                       # no Approve, For this session, Reject
    assert page.locator("tr[data-kind=env] input.rowsel, tr[data-kind=env] .kebab, tr[data-kind=env] .nm").count() == 0
    assert page.locator("details", has_text="Add environment").count() == 0
    visit(page, roles_app, "/settings", 1280, "roles-viewer-settings")
    assert page.locator("form[action='/settings/sources'], #tokform, #loginform").count() == 0
    visit(page, roles_app, "/inbox", 1280, "roles-viewer-inbox")
    assert page.locator("tr[data-kind=inbox] form[action*=decide] button", has_text="Approve").count() == 0


@pytest.mark.req("GOV-1")
def test_operator_keeps_every_control(roles_app, page_for):
    page = page_for(roles_app, user="olga")
    visit(page, roles_app, "/?tab=ec2", 1280, "roles-operator-f5")
    assert page.locator(f'tr[data-sid="{RUNNING}"] button.btn', has_text="Kill").count() == 1
    assert page.locator("a.tab", has_text="Spawn").count() == 1
    assert page.locator("tr[data-kind=nodes] input.rowsel").count() == 2
    visit(page, roles_app, "/prod", 1280, "roles-operator-prod")
    assert page.locator("#wait button", has_text="Approve").count() >= 1
    assert page.locator("tr[data-kind=env] .kebab").count() == 1


@pytest.mark.req("INT-3")
def test_peek_send_is_disabled_for_a_blocked_session(app, page_for):
    page = page_for(app)
    visit(page, app, f"/sessions/{BLOCKED_SB}/peek", 1280, "peek-blocked-f5")
    page.wait_for_function("document.getElementById('sendb').disabled")
    assert "blocked" in page.locator("#sendb").get_attribute("title").lower()
    n = len(app.site.sends())
    page.locator("#text").fill("hello")
    page.locator("#text").press("Enter")
    page.wait_for_timeout(300)
    assert len(app.site.sends()) == n                                      # nothing was sent
    page.goto("about:blank")
    page.watch.problems.clear()                                            # the poll of the page we left is aborted by the navigation
    visit(page, app, f"/sessions/{RUNNING}/peek", 1280, "peek-not-blocked")
    page.wait_for_function("document.getElementById('out').textContent.length>0")
    assert page.locator("#sendb").is_enabled()
