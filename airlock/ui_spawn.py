"""Spawn page and API, kill switch and group edit (docs/fleet/FLEET_SRS.md LIF-1, 2, 4, 5, FLT-11, API-2):

  GET  /spawn                                 template cards, node, count, name, group, task
  POST /api/fleet/spawn                       {"template", "node", "count", "name", "group", "task", ...narrowing fields}
  POST /api/fleet/sessions/{sid}/kill         confirm=1 required (the two-click rule); revokes key, closes egress, stops
  POST /api/fleet/sessions/{sid}/group        group=...; blank clears

Same token, Host and Origin middleware as every route. A session the user may not see answers 404 exactly like a missing one. Every
string from the config or a session is escaped. JSON for API clients; a browser form post (Accept: text/html) is redirected back."""
from __future__ import annotations

import html
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import fleet, session, spawn as SP
from .config import ConfigError, load_config
from .ui_kit import KIT_CSS, kit_tail

e = html.escape

CSS = """body{font:14px system-ui;margin:0}.err{color:var(--bad)}.okmsg{color:var(--ok)}.err:empty,.okmsg:empty{display:none}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(16rem,1fr));gap:.6rem;margin:.5rem 0}
label.card{display:block;border:1px solid var(--line);border-radius:8px;padding:.6rem .8rem;cursor:pointer;min-width:0;overflow-wrap:anywhere}
label.card:hover{background:var(--hover)}label.card:has(input:checked){border-color:var(--accent);box-shadow:0 0 0 2px var(--accent)}
label.card input{margin-right:.4rem}label.card dl{margin:.4rem 0 0;display:grid;grid-template-columns:auto 1fr;gap:.1rem .6rem;font-size:.85rem}
label.card dt{color:var(--muted)}label.card dd{margin:0}
.spawn .fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:.6rem;max-width:60rem}
.spawn .fields label{display:flex;flex-direction:column;gap:.2rem;font-size:.85rem;color:var(--muted)}.spawn .fields input,.spawn .fields select,.spawn .fields textarea{font:inherit;max-width:100%;box-sizing:border-box}
.spawn .wide{grid-column:1/-1}"""

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>AirlockAI - Spawn</title>
<style>{base_css}{kit_css}{css}</style>{nav}<main class=spawn><p class=err id=err>{error}</p><p class=okmsg>{info}</p>
<h1 style="font-size:1.05rem;margin:0 0 .3rem">Spawn sessions</h1>
<p class=hint>Start 1 to {max_count} sessions from a template. A template fixes the image, egress, mounts, budget and idle TTL: a request can only narrow it.
Limits per user and per node apply; the first refused start stops the rest.</p>{body}{kit}</main>"""


def card(name: str, t: dict, checked: bool) -> str:
    mins = lambda s: f"{s // 3600}h" if s % 3600 == 0 else f"{s // 60}m" if s % 60 == 0 else f"{s}s"   # noqa: E731
    rows = [("harness", t["harness"]), ("image", t["image"]), ("egress", t["egress"]),
            ("budget", f"${t['budget_usd']:g}" if t.get("budget_usd") else "none"),
            ("sleeps", f"after {mins(t['idle_sleep_s'])} idle" if t.get("idle_sleep_s") else "never"),
            ("removed", f"{mins(t['remove_after_s'])} after sleeping" if t.get("remove_after_s") else "never"),
            ("mounts", ", ".join(t.get("mounts") or []) or "none"), ("mcp", ", ".join(t.get("mcp") or []) or "none")]
    dl = "".join(f"<dt>{e(k)}<dd>{e(str(v))}" for k, v in rows)
    desc = f'<div class=hint>{e(t["description"])}</div>' if t.get("description") else ""
    return (f'<label class=card data-template="{e(name)}"><input type=radio name=template value="{e(name)}"{" checked" if checked else ""} required>'
            f'<b>{e(name)}</b>{desc}<dl>{dl}</dl></label>')


def make_spawn(app: FastAPI, config_path, nav_html, base_css: str, start_async, guard) -> None:
    def wants_html(request: Request) -> bool:
        return "text/html" in request.headers.get("accept", "")

    def back_path(request: Request, default: str = "/?tab=ec2") -> str:
        p = urlsplit(request.headers.get("referer", "")).path
        return "/prod" if p == "/prod" else default

    def reply(request: Request, status: int, payload: dict, *, ok_to: str, err_to: str):
        if not wants_html(request):
            return JSONResponse(payload, status_code=status)
        sep = "&" if "?" in (err_to if status >= 400 else ok_to) else "?"
        if status >= 400:
            return RedirectResponse(f"{err_to}{sep}error=" + quote(str(payload.get("error", "refused"))[:600]), status_code=303)
        msg = payload.get("message")
        return RedirectResponse(ok_to + (f"{sep}info=" + quote(msg[:600]) if msg else ""), status_code=303)

    def refused(request: Request, ex: HTTPException, to: str):
        return reply(request, ex.status_code, {"error": str(ex.detail)}, ok_to=to, err_to=to)

    # ------------------------------------------------------------------ the Spawn page
    @app.get("/spawn", response_class=HTMLResponse)
    def spawn_page(error: str = "", info: str = "", template: str = ""):
        cfg = load_config(config_path)
        me = fleet.acting()
        if not fleet.can_start(me, cfg):
            body = f'<p class=hint id=noperm>{e(me)} may not start sessions (role viewer).</p>'
        else:
            tpls = SP.templates(cfg)
            if not tpls:
                body = ('<p class=hint id=notemplates>No templates yet. Add a <code>templates:</code> block to the config file '
                        '(see <code>airlock.example.yaml</code>), then reload this page.</p>')
            else:
                from . import envs
                pick = template if template in tpls else next(iter(tpls))
                cards = "".join(card(n, t, n == pick) for n, t in tpls.items())
                nodes = "".join(f'<option value="{e(n.name)}">{e(n.name)}' for n in cfg.nodes)
                envopts = "".join(f'<option value="{e(x.name)}">{e(x.name)}' for x in envs.environments(cfg))
                sel = ((f'<optgroup label="Nodes (sandbox)">{nodes}</optgroup>' if nodes else "")
                       + (f'<optgroup label="Environments (PROD, gateway)">{envopts}</optgroup>' if envopts else ""))
                body = (f'<form method=post action=/api/fleet/spawn id=spawnf><div class=cards role=radiogroup aria-label=Template>{cards}</div>'
                        '<div class=fields>'
                        f'<label>Node<select name=node required aria-label=Node>{sel}</select></label>'
                        f'<label>Count (1 to {SP.MAX_COUNT})<input name=count type=number min=1 max={SP.MAX_COUNT} value=1 required aria-label=Count></label>'
                        '<label>Name (optional, becomes the ssh host; a count above 1 adds -1, -2 ...)'
                        '<input name=name maxlength=60 pattern="[A-Za-z][A-Za-z0-9_.\\-]{0,58}" autocomplete=off aria-label=Name></label>'
                        '<label>Group (optional)<input name=group maxlength=64 pattern="[A-Za-z0-9][A-Za-z0-9_. \\-]{0,63}" autocomplete=off aria-label=Group></label>'
                        f'<label class=wide>Task (optional)<textarea name=task rows=3 maxlength={SP.TASK_MAX} aria-label=Task></textarea></label>'
                        '</div><p><button class="btn primary" id=spawnb>Spawn</button></p></form>')
        return HTMLResponse(PAGE.format(base_css=base_css, kit_css=KIT_CSS, css=CSS, nav=nav_html("spawn"), error=e(error), info=e(info),
                                        max_count=SP.MAX_COUNT, body=body, kit=kit_tail()))

    # ------------------------------------------------------------------ spawn
    @app.post("/api/fleet/spawn")
    async def api_spawn(request: Request):
        """Form fields or a JSON object: template, node, count (1 to 8), name, group, task, and optionally egress, image, budget_usd,
        mounts, mcp, each only to narrow the template. 400 with the reason when the request is refused; 403 for a viewer."""
        cfg = load_config(config_path)
        try:
            me = guard.starter(cfg)
        except HTTPException as ex:
            return refused(request, ex, "/spawn")
        if "json" in request.headers.get("content-type", ""):
            try:
                req = await request.json()
            except ValueError:
                req = None
            if not isinstance(req, dict):
                return JSONResponse({"error": "the body must be a JSON object"}, status_code=400)
        else:
            form = await request.form()
            req = {k: (form.getlist(k) if k in ("mounts", "mcp") else str(form.get(k))) for k in form.keys()}
        try:
            p = SP.plan(cfg, req)            # a refused request fails here, before anything starts, with the reason
        except ConfigError as ex:
            from .audit import Audit
            from .config import redact
            Audit("fleet").log("ui", "fleet.spawn_refused", user=me, template=str(req.get("template", ""))[:64],
                               target=str(req.get("node", ""))[:64], reason=redact(str(ex))[:300])
            return reply(request, 400, {"error": str(ex)}, ok_to="/spawn", err_to="/spawn")
        to = "/prod" if p["kind"] == "environment" else "/?tab=ec2"
        if wants_html(request):
            def job():
                out = SP.spawn(cfg, config_path, req, me)
                if out["error"]:
                    raise ConfigError(f"started {len(out['ids'])} of {out['requested']}; {out['error']}")
            return start_async([(f"{p['template']} on {p['target']}", lambda: _as(me, job))], to)
        out = SP.spawn(cfg, config_path, req, me)
        return JSONResponse(out, status_code=200 if not out["error"] else 409)

    def _as(user: str, fn):
        session.ACTING.set(user)
        return fn()

    # ------------------------------------------------------------------ kill
    @app.post("/api/fleet/sessions/{sid}/kill")
    async def api_kill(sid: str, request: Request):
        """Form field confirm=1 is required (the first click of the two-click button only asks). Needs the `kill` action of `fleet.can`."""
        to = back_path(request)
        try:
            guard.session("kill", sid)                       # hidden or missing: 404, the same answer
        except HTTPException as ex:
            return refused(request, ex, to)
        form = await request.form()
        if not form.get("confirm"):
            q = "Kill this session? Send confirm=1 to confirm."
            return reply(request, 409, {"error": q, "confirm_required": True, "question": q}, ok_to=to, err_to=to)
        try:
            st = session.kill_session(load_config(config_path), sid, fleet.acting())
        except ConfigError as ex:
            return reply(request, 409, {"error": str(ex)}, ok_to=to, err_to=to)
        except RuntimeError as ex:
            return reply(request, 500, {"error": str(ex)}, ok_to=to, err_to=to)
        pending = st.get("needs_cleanup") or []
        if pending:
            msg = "killed, but the key could not be revoked on " + ", ".join(f"{p['node']}: {p['error']}" for p in pending) + " (retry the kill or run airlock sweep)"
            return reply(request, 500, {"error": msg, "id": sid, "status": st["status"], "pending": pending}, ok_to=to, err_to=to)
        if st.get("mode") == "gateway":
            to = "/prod"
        return reply(request, 200, {"ok": True, "id": sid, "status": st["status"], "message": f"session {sid} killed"}, ok_to=to, err_to=to)

    # ------------------------------------------------------------------ wake
    @app.post("/api/fleet/sessions/{sid}/wake")
    async def api_wake(sid: str, request: Request):
        """Start a sleeping session again (same id and workspace) through the normal start path, so the owner's limits apply. Needs the
        `send` action of `fleet.can`. A browser form post starts it in the background and returns to the list."""
        to = back_path(request)
        try:
            st = guard.session("send", sid)                  # hidden or missing: 404, the same answer
        except HTTPException as ex:
            return refused(request, ex, to)
        if st.get("mode") == "gateway":
            to = "/prod"
        if st.get("status") != "stopped" or not st.get("slept_at"):
            return reply(request, 409, {"error": f"session {sid} is not asleep (only a session put to sleep after idling can be woken)"},
                         ok_to=to, err_to=to)
        cfg, me = load_config(config_path), fleet.acting()
        if wants_html(request):
            return start_async([(sid, lambda: _as(me, lambda: session.wake_session(cfg, config_path, sid, me)))], to)
        try:
            new = session.wake_session(cfg, config_path, sid, me)
        except ConfigError as ex:
            return reply(request, 409, {"error": str(ex)}, ok_to=to, err_to=to)
        except RuntimeError as ex:
            return reply(request, 500, {"error": str(ex)}, ok_to=to, err_to=to)
        return reply(request, 200, {"ok": True, "id": sid, "status": new["status"], "message": f"session {sid} woken"}, ok_to=to, err_to=to)

    # ------------------------------------------------------------------ group
    @app.post("/api/fleet/sessions/{sid}/group")
    async def api_group(sid: str, request: Request):
        """Form field group; blank clears it. Needs the `rename` action of `fleet.can`."""
        to = back_path(request)
        try:
            guard.session("rename", sid)
        except HTTPException as ex:
            return refused(request, ex, to)
        form = await request.form()
        group = str(form.get("group", ""))
        try:
            fleet.set_group(sid, group)
        except ConfigError as ex:
            return reply(request, 400, {"error": str(ex)}, ok_to=to, err_to=to)
        from .audit import Audit
        Audit(sid).log("controller", "session.group", user=fleet.acting(), group=group.strip())
        return reply(request, 200, {"ok": True, "id": sid, "group": group.strip()}, ok_to=to, err_to=to)
