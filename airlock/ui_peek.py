"""Peek panel, send and broadcast (docs/fleet/FLEET_SRS.md INT-2..4, INT-10, API-2): GET /api/fleet/sessions/{sid}/peek,
POST /api/fleet/sessions/{sid}/send, POST /api/fleet/broadcast and the page /sessions/{sid}/peek. Same token, Host and Origin
middleware as every route. Terminal text is data: peek.py strips escape sequences and redacts, the page inserts it with
textContent only."""
from __future__ import annotations

import html
import re
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import peek as P
from . import session
from . import fleet
from .config import ConfigError, load_config, redact
from .ui_changes import CSS as CHG_CSS, PANEL as CHG_PANEL, SCRIPT as CHG_SCRIPT, make_changes
from .ui_kit import ARM_JS, KIT_CSS
from . import ui_names as N

e = html.escape

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>@TITLE@</title>
<style>@BASE@@KIT@body{font:14px system-ui;margin:0}
.peek{display:flex;flex-direction:column;height:calc(100vh - 2rem)}.peek pre{flex:1;min-height:8rem;margin:.4rem 0;padding:.6rem;overflow:auto;
background:#000;color:#ddd;border-radius:8px;font:12.5px/1.35 ui-monospace,"SF Mono",Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
.peek .bar{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap}.peek .send{display:flex;gap:.4rem}.peek .send input{flex:1;min-width:10rem}
#msg{min-height:1.2rem;font-size:.85rem}.err{color:var(--bad)}.okmsg{color:var(--ok)}
#termpane{flex:1;min-height:8rem;display:flex;flex-direction:column}#termpane[hidden],#chgpane[hidden]{display:none}@CHGCSS@</style>
@NAV@<main class=peek><div class=bar><h1 style="font-size:1.05rem;margin:0">Peek @HEAD@</h1>
<span class=hint id=stamp>loading&hellip;</span><label class=hint>lines <input id=lines type=number min=1 max=@MAX@ value=@DEF@ style="width:5rem"></label>
<label class=hint><input type=checkbox id=live checked> refresh every 2 s</label>
<a class=btn href="/sessions/@SID@/term?cmd=claude" target=_blank rel=noopener style="text-decoration:none">Open claude &#x2197;</a>
<a class=btn href="/audit/@SID@" style="text-decoration:none">Audit</a>
<a class=btn href="/replay/@SID@" style="text-decoration:none">Replay</a>@KILL@</div>
<div class=tabs role=tablist aria-label="Session views"><button class=btn id=tab-term role=tab aria-selected=true type=button>Terminal</button>
<button class=btn id=tab-chg role=tab aria-selected=false type=button>Changes <span id=chgn></span></button></div>
<div id=termpane><pre id=out aria-label="Terminal output" aria-live=off tabindex=0></pre>
@SENDFORM@</div>@CHGPANEL@<div id=msg role=status></div>
<script>
const SID=@SIDJS@,out=document.getElementById('out'),msg=document.getElementById('msg'),stamp=document.getElementById('stamp');
const say=(t,bad)=>{msg.textContent=t;msg.className=bad?'err':'okmsg'};
let busy=false,blocked=false;
function setBlocked(b,why){blocked=b;const sb=document.getElementById('sendb');if(!sb)return;sb.disabled=b;
  sb.title=b?('Session is blocked: '+(why||'decide the pending request first')):''}
async function refresh(){if(busy||document.hidden)return;busy=true;
  try{const n=Math.max(1,Math.min(@MAX@,parseInt(document.getElementById('lines').value,10)||@DEF@));
    const r=await fetch('/api/fleet/sessions/'+SID+'/peek?lines='+n,{headers:{accept:'application/json'}});const j=await r.json();
    if(!r.ok){say(j.error||('error '+r.status),true);return}
    setBlocked(j.state==='blocked'||j.available===false,j.available===false?'there is no terminal to type into':j.reason);
    const near=out.scrollHeight-out.scrollTop-out.clientHeight<40;out.textContent=j.text;if(near)out.scrollTop=out.scrollHeight;
    stamp.textContent='updated '+new Date().toLocaleTimeString()}
  catch(x){say('peek failed',true)}finally{busy=false}}
const sendf=document.getElementById('sendf');if(sendf)sendf.addEventListener('submit',async ev=>{ev.preventDefault();
  const t=document.getElementById('text'),b=document.getElementById('sendb');if(!t.value.trim()||blocked)return;b.disabled=true;
  try{const r=await fetch('/api/fleet/sessions/'+SID+'/send',{method:'POST',headers:{accept:'application/json'},body:new URLSearchParams({text:t.value})});
    const j=await r.json();if(r.ok){t.value='';say('sent',false);refresh()}else say(j.error||('error '+r.status),true)}
  catch(x){say('send failed',true)}finally{b.disabled=blocked;t.focus()}});
setInterval(()=>{if(document.getElementById('live').checked)refresh()},2000);refresh();const tx=document.getElementById('text');if(tx)tx.focus();
@ARMJS@@CHGSCRIPT@</script></main>"""

SEND_FORM = """<form class=send id=sendf autocomplete=off><input id=text name=text maxlength=@TMAX@ placeholder="Send to the agent, Enter sends" aria-label="Text to send">
<button class="btn primary" id=sendb>Send</button></form>"""
KILL_FORM = """<form method=post action="/api/fleet/sessions/@SID@/kill" style="display:inline"><input type=hidden name=confirm value=1>
<button class="btn danger" id=killb data-arm="Kill session?" title="Kill switch: revoke the ssh key, close egress, stop the session">Kill</button></form>"""


def status_of(msg: str) -> int:
    return 404 if msg.startswith("unknown") else 409 if ("not running" in msg or "blocked" in msg or "not available" in msg) else 400


def make_peek(app: FastAPI, config_path, nav_html, base_css: str, guard=None) -> None:
    def fail(ex: Exception):
        msg = str(ex)
        return JSONResponse({"error": msg}, status_code=ex.status if isinstance(ex, fleet.AccessError) else status_of(msg))

    @app.get("/api/fleet/sessions/{sid}/peek")
    def api_peek(sid: str, lines: str = str(P.LINES_DEFAULT)):
        try:
            cfg = load_config(config_path)
            n = P.clamp_lines(lines)
            try:
                text, available = P.peek(sid, n, user=fleet.acting(), cfg=cfg), True
            except P.Unavailable as ex:        # a stopped or terminal-less session is a normal answer to the poll, not an error
                text, available = redact(f"No terminal to show: {ex}."), False
            row = fleet.collect_one(session.load_state(sid), fleet.acting(), cfg)
            return {"id": sid, "lines": n, "text": text, "state": row.state, "reason": row.reason, "available": available}
        except ConfigError as ex:
            return fail(ex)

    @app.post("/api/fleet/sessions/{sid}/send")
    async def api_send(sid: str, request: Request):
        form = await request.form()
        try:
            P.send(sid, str(form.get("text", "")), fleet.acting(), load_config(config_path))
        except ConfigError as ex:
            return fail(ex)
        return {"ok": True, "id": sid}

    @app.post("/api/fleet/broadcast")
    async def api_broadcast(request: Request):
        """Form fields: text, and the session ids as repeated `ids` (or `ssel`, the name of the table checkboxes). JSON for API
        clients; a browser form post (Accept: text/html) is redirected back with a summary."""
        form = await request.form()
        ids = [str(v) for k in ("ids", "ssel") for v in form.getlist(k)]
        try:
            out = P.broadcast(ids, str(form.get("text", "")), fleet.acting(), load_config(config_path))
            status = 200
        except ConfigError as ex:
            out, status = {"error": str(ex)}, 400
        if "text/html" not in request.headers.get("accept", ""):
            return JSONResponse(out, status_code=status)
        path = urlsplit(request.headers.get("referer", "")).path
        back = "/prod" if path == "/prod" else "/?tab=ec2"
        sep = "&" if "?" in back else "?"
        if status != 200:
            return RedirectResponse(f"{back}{sep}error=" + quote(out["error"]), status_code=303)
        msg = f"sent to {len(out['sent'])} session{'s' if len(out['sent']) != 1 else ''}"
        key = "info"
        if out["skipped"]:
            msg += "; skipped " + ", ".join(f"{s['id']} ({s['reason']})" for s in out["skipped"])
            key = "error" if not out["sent"] else "info"
        return RedirectResponse(f"{back}{sep}{key}=" + quote(msg[:600]), status_code=303)

    make_changes(app, config_path, guard)

    @app.get("/sessions/{sid}/peek", response_class=HTMLResponse)
    def peek_page(sid: str, request: Request):
        go = N.redirect_for_name(request, sid, "/sessions/{id}/peek", load_config(config_path))   # FLT-14
        if go:
            return go
        if not P.SID_RE.match(sid):
            return HTMLResponse("unknown session", status_code=404)
        try:
            st = fleet.require(load_config(config_path), fleet.acting(), "peek", sid)     # hidden: 404, like a missing one
        except fleet.AccessError as ex:
            return HTMLResponse(e(str(ex)) if ex.status == 403 else "unknown session", status_code=ex.status)
        if st.get("status") != "running":
            return HTMLResponse(f"session {e(sid)} is not running", status_code=409)
        cfg, me = load_config(config_path), fleet.acting()
        page = PAGE
        send = SEND_FORM if fleet.can(me, "send", st, cfg) else '<p class=hint id=nosend>You may look at this session, not type into it.</p>'
        kill = KILL_FORM if fleet.can(me, "kill", st, cfg) else ""
        for k, v in (("@CHGCSS@", CHG_CSS), ("@CHGPANEL@", CHG_PANEL), ("@CHGSCRIPT@", CHG_SCRIPT), ("@SENDFORM@", send), ("@KILL@", kill), ("@ARMJS@", ARM_JS if kill else ""), ("@BASE@", base_css), ("@KIT@", KIT_CSS), ("@NAV@", nav_html("ec2")), ("@MAX@", str(P.LINES_MAX)),
                     ("@DEF@", str(P.LINES_DEFAULT)), ("@TMAX@", str(P.TEXT_MAX)), ("@SIDJS@", '"' + sid + '"'), ("@TITLE@", N.title(sid, "Peek")), ("@HEAD@", N.heading(sid)), ("@SID@", e(sid))):
            page = page.replace(k, v)
        return HTMLResponse(page)
