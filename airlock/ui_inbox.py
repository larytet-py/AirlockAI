"""The Needs-you inbox page and API (docs/fleet/FLEET_SRS.md INB-1..4, API-1): GET /inbox, GET /api/fleet/inbox,
POST /api/fleet/inbox/{id}/decide. Same token, Host and Origin middleware as every route; every string that came from a
session or an approval is escaped here (the module already redacted it)."""
from __future__ import annotations

import html
import json
import time
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import inbox as IB
from . import fleet
from .config import ConfigError, load_config
from .ui_kit import KIT_CSS, chip, kit_tail

e = html.escape

CSS = """body{font:14px system-ui;margin:0}.inb td.args pre{margin:.2rem 0 0;font:12px ui-monospace,monospace;white-space:pre-wrap;word-break:break-word;max-height:9rem;overflow:auto}
.inb .acts{display:flex;gap:.4rem;flex-wrap:wrap;align-items:center}.inb form{display:inline}.inb .k{font-size:.78rem;color:var(--muted)}
.inb .empty{padding:1rem;color:var(--muted)}.err{color:#d33}.okmsg{color:#2a9d4a}.err:empty,.okmsg:empty{display:none}"""

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>AirlockAI - Inbox{title_n}</title>
<style>{base_css}{kit_css}{css}</style>{nav}<main class=inb><p class=err>{error}</p><p class=okmsg>{info}</p>
<h1 style="font-size:1.05rem;margin:0 0 .3rem">Needs you <span class=hint id=count>{count} waiting</span></h1>
<p class=hint>Blocked calls, access requests and finished sessions, oldest first. Approve (a network request is allowed for one hour) and Reject act on the existing approval files and access requests; Reject needs two clicks.</p>
{body}{kit}
<script>setInterval(()=>{{if(document.querySelector('button.armed')||document.activeElement&&document.activeElement!==document.body)return;location.reload()}},10000)</script></main>"""


def fmt_age(s: float) -> str:
    s = int(max(0, s))
    return f"{s}s" if s < 90 else f"{s // 60}m" if s < 5400 else f"{s // 3600}h {s % 3600 // 60}m"


def _form(action: str, decision: str, label: str, *, cls: str = "btn", arm: str = "", confirm: bool = False) -> str:
    a = f' data-arm="{e(arm)}"' if arm else ""
    c = '<input type=hidden name=confirm value=1>' if confirm else ""
    return (f'<form method=post action="{e(action)}"><input type=hidden name=decision value="{e(decision)}">{c}'
            f'<button class="{cls}"{a}>{e(label)}</button></form>')


def row_html(i: IB.Item, can_decide: bool = True) -> str:
    action = f"/api/fleet/inbox/{quote(i.id, safe='')}/decide"
    peek = f'<a class=btn href="/sessions/{quote(i.session, safe="")}/peek" style="text-decoration:none">Peek</a>' if i.session else ""
    replay = f' <a class=btn href="/replay/{quote(i.session, safe="")}" style="text-decoration:none">Replay</a>' if i.session else ""
    if i.kind in ("done", "paused"):
        what = (f'<b>Finished</b><div class=k>{e(i.text)}</div>' if i.kind == "done"
                else f'<b>Paused</b><div class=k>{e(i.text)}. Nothing was stopped; resume when you have checked the overlap.</div>')
        acts = (f'<a class=btn href="/sessions/{quote(i.session, safe="")}/peek#changes" style="text-decoration:none">Review changes</a>{replay} '
                + (_form(action, "seen", "Mark seen", cls="btn primary") if i.kind == "done" else _form(action, "resume", "Resume", cls="btn primary")))
        risk = '<span class=hint>&ndash;</span>'
    else:
        args = json.dumps(i.args, indent=1, default=str)
        k = f'reason: {e(i.text) or "(none given)"}' if i.kind == "net" else f'{e(i.kind)}{(" &middot; " + e(i.text)) if i.text else ""}'
        what = f'<b>{e(i.tool)}</b><div class=k>{k}</div><pre>{e(args)}</pre>'
        risk = chip({"read": "c-ok", "question": "c-warn"}.get(i.risk, "c-bad"), i.risk, title="risk of the call")
        acts = (_form(action, "approved", "Approve", cls="btn primary")
                + (_form(action, "session", "Until session stops" if i.kind == "net" else "For this session") if "session" in i.decisions else "")
                + _form(action, "rejected", "Reject", arm="Reject?", confirm=True) + peek + replay) if can_decide else \
            f'<span class=hint>you can see this, not decide it</span> {peek}{replay}'
    return (f'<tr data-kind=inbox data-key="{e(i.id)}"><td class=args>{what}<td>{risk}<td>{e(i.session or "-")}<td>{e(i.owner)}'
            f'<td>{e(i.node or "-")}<td title="{e(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(i.ts)))}">{e(fmt_age(i.age))}'
            f'<td><div class=acts>{acts}</div></tr>')


def make_inbox(app: FastAPI, config_path, nav_html, base_css: str, guard=None) -> None:
    @app.get("/inbox", response_class=HTMLResponse)
    def inbox_page(error: str = "", info: str = ""):
        cfg, me = load_config(config_path), fleet.acting()
        its = IB.items(cfg)

        def may(i) -> bool:      # GOV-1: no buttons for a decision the user may not make (the server refuses it anyway)
            if i.kind == "net":
                return bool(i.decisions)
            if i.kind == "approval":
                return fleet.can(me, "decide", IB.proposal_state(i.session) or {"id": i.session}, cfg)
            return IB.proposal_allowed(cfg, me, "decide", i.session) if i.kind == "proposal" else True
        rows = "".join(row_html(i, may(i)) for i in its)
        body = ('<div class=tablewrap><table aria-label="Needs you" style="min-width:760px"><thead><tr><th>What<th>Risk<th>Session<th>Owner<th>Node'
                f'<th>Waiting<th></tr></thead><tbody>{rows}</tbody></table></div>' if its
                else '<div class=empty>Nothing needs you. Blocked calls, access requests and finished sessions appear here.</div>')
        return HTMLResponse(PAGE.format(base_css=base_css, kit_css=KIT_CSS, css=CSS, nav=nav_html("inbox"), error=e(error), info=e(info),
                                        count=len(its), title_n=f" ({len(its)})" if its else "", body=body, kit=kit_tail()))

    @app.get("/api/fleet/inbox")
    def api_inbox():
        return IB.snapshot(load_config(config_path))

    @app.post("/api/fleet/inbox/{item_id}/decide")
    async def api_decide(item_id: str, request: Request):
        """Form fields: decision (approved | rejected | session | seen), confirm (required for a rejection), note (optional).
        JSON for API clients; a browser form post (Accept: text/html) is redirected back to the page with the outcome."""
        form = await request.form()
        decision = IB.ALIASES.get(str(form.get("decision", "")).strip().lower(), str(form.get("decision", "")))
        html_client = "text/html" in request.headers.get("accept", "")

        def reply(status: int, payload: dict):
            if not html_client:
                return JSONResponse(payload, status_code=status)
            key = "error" if status >= 400 else "info"
            msg = payload.get("error") or f"{payload.get('decision')}: {payload.get('id')}"
            return RedirectResponse(f"/inbox?{key}=" + quote(msg), status_code=303)

        if decision == "rejected" and not form.get("confirm"):
            q = "Reject this item? Send confirm=1 to confirm."
            return reply(409, {"error": q, "confirm_required": True, "question": q})
        try:
            cfg = load_config(config_path)
            out = IB.decide(item_id, decision, fleet.acting(), cfg=cfg, note=str(form.get("note", ""))[:500])
        except fleet.AccessError as ex:                       # 403: the user sees the item but may not decide it
            return reply(ex.status, {"error": str(ex)})
        except ConfigError as ex:
            msg = str(ex)
            return reply(404 if msg.startswith("unknown") else 409 if msg.startswith("already") else 400, {"error": msg})
        return reply(200, out)
