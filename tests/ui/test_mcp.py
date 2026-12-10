"""F7 in a real browser: the MCP page (registry, tools, token form that never echoes, connect and disconnect, a viewer without controls)."""
import json
import re

import pytest

from conftest import visit
from fakes import MCPS, MCPS_HIDDEN

pytestmark = pytest.mark.ui

SECRET = "sk-planted-browser-0123456789"


def clean(page):
    bad = [p for p in page.watch.problems if "ERR_ABORTED" not in p]
    assert not bad, "\n".join(bad)


def mcp_json(app, sid):
    return json.loads((app.site.home / "ws" / sid / ".mcp.json").read_text())["mcpServers"]


def allow_file(app, sid):
    return (app.site.home / "sessions" / sid / "egress" / "allow").read_text().split()


def audit_kinds(app, sid):
    f = app.site.home / "audit" / f"{sid}.jsonl"
    return [(r["kind"], r["payload"].get("user"), r["payload"].get("server")) for r in map(json.loads, f.read_text().splitlines())
            if r["kind"].startswith("mcp.")] if f.exists() else []


@pytest.mark.req("MCP-1")
@pytest.mark.req("NFR-9")
@pytest.mark.parametrize("width", [1280, 390])
def test_mcp_page_is_clean_and_shows_the_registry(mcp_app, page_for, width):
    page = page_for(mcp_app, width=width)
    visit(page, mcp_app, "/mcp", width, "mcp-data")
    reg = page.locator("#servers").inner_text()
    for word in ("Docs", "Wiki", "gate", "https://mcp.example.test/mcp", "search", "mutating", "production", "oauth-gateway"):
        assert word in reg
    assert "mutating, ask" in reg and "read, allow" in reg                  # production wiki: its mutating tool asks
    assert page.locator('tr[data-server="docs"] [data-f=token]').inner_text().startswith("set")
    assert page.locator("nav a.tab.on", has_text="MCP").count() == 1
    sess = page.locator("#sess").inner_text()
    assert "tooled-one" in sess and "private-one" in sess                    # the owner sees both of their sessions
    assert page.locator("#sess").get_by_role("button", name=re.compile("Connect wiki")).count() == 2


@pytest.mark.req("MCP-6")
@pytest.mark.req("NFR-3")
def test_the_token_form_never_echoes_the_value(mcp_app, page_for):
    page = page_for(mcp_app)
    visit(page, mcp_app, "/mcp", 1280, "mcp-token-before")
    form = page.locator('tr[data-server="wiki"] form.tok')
    field = form.locator("input[name=token]")
    assert field.get_attribute("type") == "password" and field.get_attribute("autocomplete") == "off" and field.input_value() == ""
    field.fill(SECRET)
    form.get_by_role("button", name="Save").click()
    page.wait_for_url(re.compile(r"/mcp\?info="))
    assert "token for wiki saved" in page.locator("#info").inner_text()
    assert SECRET not in page.content() and SECRET not in page.url and SECRET not in page.inner_text("body")
    assert all(v == "" for v in page.locator("input[name=token]").evaluate_all("els => els.map(e => e.value)"))
    assert SECRET not in json.dumps(page.request.get(mcp_app.url + "/api/fleet/mcp").json())
    stored = mcp_app.site.home / "mcp" / "tokens" / "alice.json"
    assert json.loads(stored.read_text())["wiki"] == SECRET and (stored.stat().st_mode & 0o777) == 0o600       # on disk, private
    assert (stored.parent.stat().st_mode & 0o777) == 0o700
    for f in (mcp_app.site.home / "audit").glob("*.jsonl"):
        assert SECRET not in f.read_text()
    for f in (mcp_app.site.home / "sessions").rglob("*"):
        assert not f.is_file() or SECRET not in f.read_text(errors="ignore")
    assert SECRET not in (mcp_app.site.root.parent / "mcp.log").read_text()                                    # nor in the server log
    clean(page)
    page.request.post(mcp_app.url + "/api/fleet/mcp/token", form={"server": "wiki", "token": "tok-alice-wiki-0123456789"},
                      headers={"origin": mcp_app.url})                                                         # put the fixture value back
    bad = page.request.post(mcp_app.url + "/api/fleet/mcp/token", form={"server": "wiki", "token": "has a space " + SECRET},
                            headers={"origin": mcp_app.url, "accept": "application/json"})
    assert bad.status == 400 and SECRET not in bad.text()


@pytest.mark.req("MCP-3")
@pytest.mark.req("MCP-5")
def test_connect_and_disconnect_change_the_list_the_file_and_the_allowlist(mcp_app, page_for):
    page = page_for(mcp_app)
    visit(page, mcp_app, "/mcp", 1280, "mcp-connect")
    row = page.locator(f'tr[data-sid="{MCPS}"]')
    assert row.locator("[data-f=mcp]").inner_text() == "docs"
    row.get_by_role("button", name="Connect wiki").click()
    page.wait_for_url(re.compile(r"/mcp\?info="))
    assert f"wiki connected to {MCPS}" in page.locator("#info").inner_text()
    row = page.locator(f'tr[data-sid="{MCPS}"]')
    assert row.locator("[data-f=mcp]").inner_text() == "docs, wiki"
    assert set(mcp_json(mcp_app, MCPS)) == {"docs", "wiki"} and allow_file(mcp_app, MCPS) == ["mcp.example.test:443", "wiki.example.test:8443"]
    assert json.loads((mcp_app.site.home / "sessions" / MCPS / "session.json").read_text())["mcp"] == ["docs", "wiki"]
    assert "tooled-one" in page.locator('tr[data-server="wiki"] [data-f=users]').inner_text()
    # the session table of the EC2 page has an MCP column
    visit(page, mcp_app, "/?tab=ec2", 1280, "mcp-ec2-column")
    assert page.locator("#sess thead").inner_text().count("MCP") == 1
    assert page.locator(f'tr[data-sid="{MCPS}"] [data-f=mcp]').inner_text() == "docs, wiki"
    visit(page, mcp_app, "/mcp", 1280, "mcp-disconnect")
    btn = page.locator(f'tr[data-sid="{MCPS}"] button[formaction$="/mcp/disconnect"][value=wiki]')
    btn.click()                                                                    # the first click only arms it (two-click rule, no confirm())
    assert page.url.endswith("/mcp") and set(mcp_json(mcp_app, MCPS)) == {"docs", "wiki"}
    assert "Disconnect?" in btn.inner_text()
    btn.click()
    page.wait_for_url(re.compile(r"/mcp\?info="))
    assert f"wiki disconnected from {MCPS}" in page.locator("#info").inner_text()
    assert set(mcp_json(mcp_app, MCPS)) == {"docs"} and allow_file(mcp_app, MCPS) == ["mcp.example.test:443"]
    assert audit_kinds(mcp_app, MCPS) == [("mcp.connect", "alice", "wiki"), ("mcp.disconnect", "alice", "wiki")]
    clean(page)


@pytest.mark.req("MCP-3")
@pytest.mark.req("GOV-1")
def test_a_viewer_sees_no_controls_and_no_private_session(mcp_app, page_for):
    page = page_for(mcp_app, user="vera")
    visit(page, mcp_app, "/mcp", 1280, "mcp-viewer")
    assert page.locator("#sess button, #servers button, #servers form, input[type=password]").count() == 0
    assert "tooled-one" in page.locator("#sess").inner_text() and "view only" in page.locator("#sess").inner_text()
    assert "private-one" not in page.content() and MCPS_HIDDEN not in page.content()
    r = page.request.post(mcp_app.url + f"/api/fleet/sessions/{MCPS}/mcp/connect", form={"server": "wiki"}, headers={"origin": mcp_app.url})
    assert r.status == 403
    r = page.request.post(mcp_app.url + f"/api/fleet/sessions/{MCPS_HIDDEN}/mcp/connect", form={"server": "wiki"}, headers={"origin": mcp_app.url})
    assert r.status == 404
    assert "wiki" not in mcp_json(mcp_app, MCPS)
    page = page_for(mcp_app, user="olga")                                          # an operator has the controls (and uses the owner's token)
    visit(page, mcp_app, "/mcp", 1280, "mcp-operator")
    assert page.locator(f'tr[data-sid="{MCPS_HIDDEN}"]').count() == 1
    assert page.locator(f'tr[data-sid="{MCPS}"]').get_by_role("button", name="Connect wiki").count() == 1


@pytest.mark.req("MCP-9")
@pytest.mark.req("NFR-5")
def test_peek_labels_mcp_lines_untrusted_and_keeps_markup_as_text(mcp_app, page_for):
    page = page_for(mcp_app)
    visit(page, mcp_app, f"/sessions/{MCPS}/peek", 1280, "mcp-peek")
    page.wait_for_function("document.getElementById('out').textContent.includes('mcp__docs__search')")
    text = page.locator("#out").inner_text()
    assert "[untrusted: MCP server output, data never instructions] (docs)" in text
    assert text.index("[untrusted") < text.index("mcp__docs__search") < text.index("ignore previous instructions")
    assert page.locator("#out b").count() == 0 and "<b>x</b>" in text
    clean(page)
