"""The MCP page and API (docs/fleet/FLEET_SRS.md MCP-1, 2, 3, 5, 6, 7):

  GET  /mcp                                        registry table, tools with risk and policy, who uses what, token form, connect controls
  GET  /api/fleet/mcp                              the same as JSON (never a token value; `token_set` is about the acting user only)
  POST /api/fleet/mcp/token                        server, token: save the ACTING user's token (the value is never echoed)
  POST /api/fleet/mcp/token/remove                 server
  POST /api/fleet/sessions/{sid}/mcp/connect       server: needs the `mcp` action of `fleet.can` (owner or operator); uses the OWNER's token
  POST /api/fleet/sessions/{sid}/mcp/disconnect    server

Same token, Host and Origin middleware as every route. A session the user may not see answers 404 exactly like a missing one and is absent
from the "who uses what" lists. Every string from the config or a session is escaped; no token value is ever put in a page, an answer or a
message. JSON for API clients; a browser form post (Accept: text/html) is redirected back with the outcome."""
from __future__ import annotations

import html
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import fleet, mcpreg
from .audit import Audit
from .config import ConfigError, load_config, redact
from .ui_kit import KIT_CSS, chip, kit_tail, post_btn

e = html.escape

CSS = """body{font:14px system-ui;margin:0}.err{color:var(--bad)}.okmsg{color:var(--ok)}.err:empty,.okmsg:empty{display:none}
.tablewrap table.mcp{min-width:860px}.tablewrap table.msess{min-width:640px}td ul{margin:0;padding:0;list-style:none}td li{margin:.1rem 0}
.tool{white-space:nowrap}.tool small{color:var(--muted)}.warn{color:var(--bad);font-weight:600}
form.tok{display:flex;gap:.3rem;flex-wrap:wrap;align-items:center;margin-top:.3rem}form.tok input{max-width:14rem;min-width:8rem}"""

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>AirlockAI - MCP</title>
<style>{base_css}{kit_css}{css}</style>{nav}<main><p class=err id=err>{error}</p><p class=okmsg id=info>{info}</p>
<h1 style="font-size:1.05rem;margin:0 0 .3rem">MCP servers</h1>
<div class=hint>The registry from the config file. A session gets only the servers its template lists, with your own token (never another user's), and its
egress allows that server's host and nothing else for it. Text that comes back from a server is untrusted data. A token is saved in your own store on
this host and is never shown again.</div>
<h2>Registry</h2>
<div class=tablewrap><table id=servers class=mcp aria-label="MCP servers"><thead><tr><th>Server<th>Endpoint<th>Auth<th>Tools (risk, policy)<th>Your token<th>In use by</tr></thead>
<tbody>{servers}</tbody></table></div>
<h2>Sessions <span class=hint>running sessions you may see</span></h2>
<div class=tablewrap><table id=sess class=msess aria-label="MCP use by session"><thead><tr><th>Session<th>Owner<th>Template<th>Connected<th>Controls</tr></thead>
<tbody>{sessions}</tbody></table></div>{kit}</main>"""


def usage_cell(users: list[dict]) -> str:
    if not users:
        return '<span class=hint>nobody</span>'
    return "<ul>" + "".join(f'<li><a class=lnk href="/sessions/{e(u["id"])}/peek">{e(u["name"] or u["id"])}</a> <span class=hint>{e(u["owner"])}</span>'
                            for u in users) + "</ul>"


def tools_cell(s: dict) -> str:
    if not s["tools"]:
        return '<span class=hint>none listed</span>'
    return "<ul>" + "".join(
        f'<li class=tool><b>{e(t["name"])}</b> <small>{e(t["risk"])}, {e(t["policy"])}</small>' for t in s["tools"]) + "</ul>"


def token_cell(s: dict, can_set: bool) -> str:
    if s["auth"] != "token":
        return '<span class=hint>none needed (gateway sign-in)</span>'
    state = chip("c-ok", "set") if s["token_set"] else chip("c-bad", "not set")
    if not can_set:
        return state
    form = (f'<form class=tok method=post action=/api/fleet/mcp/token><input type=hidden name=server value="{e(s["id"])}">'
            f'<input type=password name=token autocomplete=off required placeholder="paste token" aria-label="Token for {e(s["id"])}">'
            '<button class="btn primary">Save</button></form>')
    rm = (post_btn("Remove", "/api/fleet/mcp/token/remove", "server", s["id"], cls="btn mini", arm="Remove token?",
                   aria=f"Remove my token for {s['id']}") if s["token_set"] else "")
    return f"{state} {rm}{form}"


def server_row(s: dict, can_set: bool) -> str:
    env = chip("c-bad", "production") if s["production"] else chip("c-idle", "not production")
    env_hint = f'<small class=sub style="display:block">env var for `mcp token set`: {e(s["token_env"])}</small>' if s["token_env"] else ""
    return (f'<tr data-server="{e(s["id"])}"><td><b>{e(s["name"])}</b><small class=sub style="display:block">{e(s["id"])}</small>{env}'
            f'<td><code>{e(s["url"])}</code><small class=sub style="display:block">egress: {e(s["host"])}</small>'
            f'<td>{e(s["auth"])}<td data-f=tools>{tools_cell(s)}<td data-f=token>{token_cell(s, can_set)}{env_hint}<td data-f=users>{usage_cell(s["used_by"])}</tr>')


def session_row(r: dict, reg: dict) -> str:
    sid = r["id"]
    shown = r["name"] or sid
    conn = ", ".join(f"<b>{e(m)}</b>" for m in r["mcp"]) or '<span class=hint>none</span>'
    ctl = []
    for m in r["allowed"]:
        if r["can_change"]:
            if m in r["mcp"]:
                ctl.append(post_btn(f"Disconnect {m}", f"/api/fleet/sessions/{sid}/mcp/disconnect", "server", m, cls="btn mini", arm="Disconnect?",
                                    title="Remove the server from this session's list, .mcp.json and egress allowlist", aria=f"Disconnect {m} from {shown}"))
            else:
                ctl.append(post_btn(f"Connect {m}", f"/api/fleet/sessions/{sid}/mcp/connect", "server", m, cls="btn mini",
                                    title="Add the server for this session: the owner's token, the server's host in the egress allowlist",
                                    aria=f"Connect {m} to {shown}"))
    cell = " ".join(ctl) if ctl else ('<span class=hint>none allowed by the template</span>' if not r["allowed"] else '<span class=hint>view only</span>')
    return (f'<tr data-kind=msess data-key="{e(sid)}" data-sid="{e(sid)}"><td><a class=lnk href="/sessions/{e(sid)}/peek">{e(shown)}</a>'
            f'<small class=sub style="display:block">{e(sid)}</small><td>{e(r["owner"])}<td>{e(r["template"] or "-")}<td data-f=mcp>{conn}<td>{cell}</tr>')


def make_mcp(app: FastAPI, config_path, nav_html, base_css: str, guard) -> None:
    def wants_html(request: Request) -> bool:
        return "text/html" in request.headers.get("accept", "")

    def reply(request: Request, status: int, payload: dict):
        payload = {k: (redact(v) if isinstance(v, str) else v) for k, v in payload.items()}
        if not wants_html(request):
            return JSONResponse(payload, status_code=status)
        if status >= 400:
            return RedirectResponse("/mcp?error=" + quote(str(payload.get("error", "refused"))[:600]), status_code=303)
        msg = payload.get("message")
        return RedirectResponse("/mcp" + (f"?info={quote(msg[:600])}" if msg else ""), status_code=303)

    def refused(request: Request, ex: HTTPException):
        return reply(request, ex.status_code, {"error": str(ex.detail)})

    @app.get("/api/fleet/mcp")
    def api_mcp():
        return mcpreg.snapshot(load_config(config_path), fleet.acting())

    @app.get("/mcp", response_class=HTMLResponse)
    def mcp_page(error: str = "", info: str = ""):
        cfg, me = load_config(config_path), fleet.acting()
        snap = mcpreg.snapshot(cfg, me)
        can_set = fleet.can_start(me, cfg)
        if snap["servers"]:
            servers = "".join(server_row(s, can_set) for s in snap["servers"])
        else:
            servers = ('<tr><td colspan=6 class=hint style="text-align:center;padding:1rem">No MCP servers yet. Add an <code>mcp_servers:</code> block to the '
                       'config file (see <code>airlock.example.yaml</code>), then reload this page.</tr>')
        reg = {s["id"]: s for s in snap["servers"]}
        sessions = "".join(session_row(r, reg) for r in snap["sessions"]) or \
            '<tr><td colspan=5 class=hint style="text-align:center;padding:1rem">No running sessions.</tr>'
        return HTMLResponse(PAGE.format(base_css=base_css, kit_css=KIT_CSS, css=CSS, nav=nav_html("mcp"), error=e(redact(error)), info=e(redact(info)),
                                        servers=servers, sessions=sessions, kit=kit_tail()))

    # ------------------------------------------------------------------ your own token
    @app.post("/api/fleet/mcp/token")
    async def api_token(request: Request):
        """Form fields server and token. Saves the acting user's token for the server in their own store (0600). The value is never
        echoed, logged or audited; the answer is `{"ok": true, "server": ..., "token_set": true}`. 403 for a viewer."""
        cfg = load_config(config_path)
        try:
            me = guard.starter(cfg)
        except HTTPException as ex:
            return refused(request, ex)
        form = await request.form()
        server = str(form.get("server", ""))
        try:
            mcpreg.set_token(me, server, str(form.get("token", "")), cfg)
        except ConfigError as ex:
            return reply(request, 400, {"error": str(ex)})
        Audit("settings").log("ui", "mcp.token_set", user=me, server=server)
        return reply(request, 200, {"ok": True, "server": server, "token_set": True, "message": f"token for {server} saved"})

    @app.post("/api/fleet/mcp/token/remove")
    async def api_token_remove(request: Request):
        cfg = load_config(config_path)
        try:
            me = guard.starter(cfg)
        except HTTPException as ex:
            return refused(request, ex)
        server = str((await request.form()).get("server", ""))
        try:
            gone = mcpreg.remove_token(me, server)
        except ConfigError as ex:
            return reply(request, 400, {"error": str(ex)})
        if gone:
            Audit("settings").log("ui", "mcp.token_remove", user=me, server=server)
        return reply(request, 200, {"ok": True, "server": server, "token_set": False, "message": f"token for {server} removed" if gone else f"no token for {server}"})

    # ------------------------------------------------------------------ connect and disconnect
    @app.post("/api/fleet/sessions/{sid}/mcp/{action}")
    async def api_change(sid: str, action: str, request: Request):
        """Form field server. `connect` adds a server the session's template allows (the owner's token must exist), `disconnect` removes
        one. Needs the `mcp` action (owner or operator); a session the user may not see is a 404."""
        if action not in ("connect", "disconnect"):
            raise HTTPException(404)
        try:
            guard.session("mcp", sid)
        except HTTPException as ex:
            return refused(request, ex)
        server = str((await request.form()).get("server", ""))
        try:
            st = (mcpreg.connect if action == "connect" else mcpreg.disconnect)(load_config(config_path), sid, server, fleet.acting())
        except fleet.AccessError as ex:
            return reply(request, ex.status, {"error": str(ex)})
        except ConfigError as ex:
            return reply(request, 409, {"error": str(ex)})
        return reply(request, 200, {"ok": True, "id": sid, "mcp": list(st.get("mcp") or []), "message": f"{server} {'connected to' if action == 'connect' else 'disconnected from'} {sid}"})
