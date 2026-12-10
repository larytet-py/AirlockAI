"""The Nodes page and API (docs/fleet/FLEET_SRS.md NOD-1, NOD-2): GET /nodes and GET /api/fleet/nodes. Same token, Host and Origin
middleware as every route. The "▶ start" chip of a stopped instance posts to the existing admin-only POST /nodes/aws/start (the
`admin` action of `fleet.can`), so a user who may not start instances sees the state as text only. Every string is escaped."""
from __future__ import annotations

import html
from urllib.parse import quote

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from . import fleet, nodeview
from .config import load_config
from .ui_kit import KIT_CSS, chip, kit_tail

e = html.escape

CSS = """body{font:14px system-ui;margin:0}.err{color:var(--bad)}.okmsg{color:var(--ok)}.err:empty,.okmsg:empty{display:none}
.hot{color:var(--bad);font-weight:600}.hot b{color:var(--bad)}.tablewrap table.nodes{min-width:900px}
.warn{display:block;color:var(--bad);font-weight:600;font-size:.82rem}td.num{font-variant-numeric:tabular-nums}
.strip{display:flex;flex-wrap:wrap;gap:.4rem 1rem;margin:.4rem 0}"""

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>AirlockAI - Nodes</title>
<style>{base_css}{kit_css}{css}</style>{nav}<main><p class=err id=err>{error}</p><p class=okmsg id=info>{info}</p>
<h1 style="font-size:1.05rem;margin:0 0 .3rem">Nodes</h1>
<div class=hint>Load, memory, disk and session slots of every node, with the state of its EC2 instance. Red text means load above the core count,
a disk at {disk} percent or more, or no free slot. {summary}</div>{ec2err}
<div class=tablewrap><table id=nodes class=nodes aria-label=Nodes><thead><tr><th>Node<th>Status<th>Load (1 5 15 min)<th>Memory<th>Disk<th>Slots<th>Warnings</tr></thead>
<tbody>{rows}</tbody></table></div>{kit}
<script>
// Refresh the table every 30 s without reloading the page: the new rows come from this same page and are swapped in as parsed DOM.
setInterval(async()=>{{if(document.hidden)return;try{{const r=await fetch('/nodes',{{headers:{{accept:'text/html'}}}});if(!r.ok)return;
  const d=new DOMParser().parseFromString(await r.text(),'text/html'),n=d.querySelector('#nodes tbody');
  if(n)document.querySelector('#nodes tbody').replaceChildren(...n.childNodes)}}catch(x){{}}}},30000);
</script></main>"""


def gb(b) -> str:
    if not isinstance(b, (int, float)):
        return "-"
    g = b / 2 ** 30
    return f"{g:.0f}" if g >= 10 else f"{g:.1f}"


def status_cell(r: dict, admin: bool) -> str:
    ec2 = r["ec2_state"]
    if r["state"] == "up":
        return chip("c-ok", "up", title=f"{r['ip'] or 'unresolved'} · {r['host']}")
    if ec2 in nodeview.BUSY_EC2:
        return chip("c-warn pulse", {"pending": "instance starting…", "stopping": "instance stopping…", "rebooting": "rebooting…",
                                     "shutting-down": "instance shutting down…"}[ec2])
    if r["can_start"]:
        if admin:
            return chip("c-idle", "instance stopped", "▶ start", title="Start the EC2 instance",
                        attrs=f'form=act formaction="/nodes/aws/start?back=nodes" name=sel value="{e(r["name"])}"')
        return chip("c-idle", "instance stopped", title="Only an operator can start an instance")
    return chip("c-bad", "unreachable", title=r["error"] or "no answer over ssh")


def row_html(r: dict, admin: bool) -> str:
    up = r["up"]
    dash = '<span class=hint>&ndash;</span>'
    if up and r["load1"] is not None:
        f2 = lambda v: "-" if v is None else f"{v:.2f}"   # noqa: E731
        cores = f" &middot; {int(r['cores'])} cores" if r["cores"] else ""
        mark = f' <span class=hot>&#x26a0; above {int(r["cores"])} cores</span>' if r["load_hot"] else ""
        load = f'<span class="meta{" hot" if r["load_hot"] else ""}"><span><b>{e(f2(r["load1"]))} {e(f2(r["load5"]))} {e(f2(r["load15"]))}</b>{cores}</span></span>{mark}'
    else:
        load = dash
    mem = (f'{gb(r["mem_used"])} / {gb(r["mem_total"])} GB' if up and r["mem_total"] else dash)
    disks = "<br>".join(
        f'<span class="{"hot" if d["hot"] else ""}">{e(d["mount"])} {gb(d["used"])} / {gb(d["size"])} GB <b>{e(d["pct"])}</b>'
        f'{" &#x26a0; full" if d["hot"] else ""}</span>' for d in r["disks"]) if up and r["disks"] else dash
    s = r["slots"]
    slots = (f'<span class="{"hot" if s["full"] else ""}">{s["used"]} / {s["max"]}{" &#x26a0; full" if s["full"] else ""}</span>' if s["max"] is not None
             else f'{s["used"]} <span class=hint>(no limit)</span>')
    warn = "".join(f'<span class=warn>&#x26a0; {e(w)}</span>' for w in r["warnings"]) or dash
    sub = " &middot; ".join(e(x) for x in (r["instance_id"], r["ec2_state"] and f"ec2 {r['ec2_state']}") if x)
    return (f'<tr data-node="{e(r["name"])}" data-state="{e(r["state"])}"><td><b>{e(r["name"])}</b><small class=sub style="display:block">{sub}</small>'
            f'<td data-f=status>{status_cell(r, admin)}<td data-f=load>{load}<td class=num data-f=mem>{mem}<td data-f=disk>{disks}<td class=num data-f=slots>{slots}'
            f'<td data-f=warn>{warn}</tr>')


def make_nodes(app: FastAPI, config_path, nav_html, base_css: str, guard) -> None:
    @app.get("/api/fleet/nodes")
    def api_nodes():
        """Nodes with load, cores, memory, disk, EC2 state and slots (used of max); a node that cannot be reached is `unreachable`."""
        return nodeview.snapshot(load_config(config_path), fleet.acting())

    @app.get("/nodes", response_class=HTMLResponse)
    def nodes_page(error: str = "", info: str = ""):
        cfg = load_config(config_path)
        snap = nodeview.snapshot(cfg, fleet.acting())
        admin = guard.is_admin(cfg)
        rows = "".join(row_html(r, admin) for r in snap["nodes"]) or \
            '<tr><td colspan=7 class=hint style="text-align:center;padding:1rem">No nodes yet. Add one on the EC2 tab.</tr>'
        s = snap["summary"]
        ec2err = f'<p class=hint id=ec2err>EC2 state unavailable: {e(snap["ec2_error"])}</p>' if snap["ec2_error"] else ""
        return HTMLResponse(PAGE.format(base_css=base_css, kit_css=KIT_CSS, css=CSS, nav=nav_html("nodes"), error=e(error), info=e(info),
                                        disk=nodeview.DISK_RED_PCT, rows=rows, kit=kit_tail(), ec2err=ec2err,
                                        summary=e(f"{s['up']} of {s['total']} up, {s['unreachable']} unreachable, {s['stopped']} stopped.")))
