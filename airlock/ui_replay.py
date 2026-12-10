"""Replay page and API (docs/fleet/FLEET_SRS.md OBS-1, MCP-9): GET /replay/{sid} and GET /api/fleet/sessions/{sid}/replay?offset=&limit=&kind=.

Same token, Host and Origin middleware as every route. The page is plain HTML and a little inline JS, no external script or style; every
string from the audit file (actor, kind, payload text) is inserted with textContent only. At most replay.LIMIT_MAX events per request."""
from __future__ import annotations

import html

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import fleet, replay as R
from .config import ConfigError, load_config
from .ui_kit import KIT_CSS
from . import ui_names as N

e = html.escape

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>@TITLE@</title>
<style>@BASE@@KIT@body{font:14px system-ui;margin:0}
.top{display:flex;gap:.7rem;align-items:center;flex-wrap:wrap}.top h1{font-size:1.05rem;margin:0}
#chain{margin:.5rem 0;padding:.4rem .7rem;border:1px solid var(--line);border-radius:8px;font-weight:600}
#chain.ok{border-color:var(--ok)}#chain.broken{border:2px solid var(--bad);color:var(--bad)}
.lanes{display:flex;flex-wrap:wrap;gap:.3rem .9rem;margin:.4rem 0}.lanes label{white-space:nowrap}
.tl{margin:.4rem 0;border:1px solid var(--line);border-radius:8px;padding:.4rem .6rem;overflow:hidden}
.lane{display:flex;align-items:center;gap:.5rem;height:1.5rem}.lane .nm2{flex:none;width:5.2rem;font-size:.78rem;color:var(--muted)}
.lane .track{position:relative;flex:1;height:1.1rem;border-bottom:1px solid var(--line);min-width:0}
.tick{position:absolute;top:.1rem;width:3px;height:.9rem;background:var(--accent);margin-left:-1px}.tick.denied{background:var(--bad);width:5px;border:1px solid CanvasText}
.tick.cur{outline:2px solid CanvasText}.tick.future{opacity:.35}
.scrub{display:flex;gap:.6rem;align-items:center;margin:.4rem 0;flex-wrap:wrap}.scrub input[type=range]{flex:1;min-width:8rem}
#now{min-height:1.3rem;font-size:.85rem}
.ev{width:100%;border-collapse:collapse}.ev th,.ev td{border-bottom:1px solid var(--line);padding:.3rem .45rem;text-align:left;vertical-align:top}
.ev th{font-size:.78rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.ev td.d{font:12px var(--mono);white-space:pre-wrap;word-break:break-word}
.ev tr.future{opacity:.4}.ev tr.cur{outline:2px solid var(--accent);outline-offset:-2px;background:var(--hover)}
.ev tr.denied td{border-left:0}.den{font-weight:800;color:var(--bad);border:1px solid var(--bad);border-radius:4px;padding:0 .3rem;margin-right:.3rem}
.untr{color:var(--warn);font-weight:600}.pager{display:flex;gap:.6rem;align-items:center;margin:.5rem 0;flex-wrap:wrap}
.tablewrap2{overflow-x:auto;border:1px solid var(--line);border-radius:8px;max-width:100%}
.ev{min-width:34rem}.err{color:var(--bad)}
</style>
@NAV@<main><div class=top><h1>Replay @HEAD@</h1><span class=hint id=stamp>loading&hellip;</span>
<button class=btn type=button id=reload>Reload</button>
<a class=lnk href="/audit/@SID@">Audit log</a><a class=lnk href="/sessions/@SID@/peek">Peek</a><a class=lnk href="/?tab=ec2">Back</a></div>
<div id=chain role=status>Checking the hash chain&hellip;</div>
<fieldset class=lanes id=lanes style="border:0;padding:0"><legend class=hint>Show these kinds</legend></fieldset>
<div class=tl id=tl aria-hidden=true></div>
<div class=scrub><label for=pos>Position</label><input type=range id=pos min=0 max=0 value=0 step=1 aria-describedby=now>
<span id=now role=status aria-live=polite>no events</span></div>
<div class=pager><button class=btn type=button id=prev>&laquo; Earlier events</button><button class=btn type=button id=next>Later events &raquo;</button>
<span class=hint id=page></span></div>
<div class=tablewrap2><table class=ev id=ev aria-label="Session events"><thead><tr><th>#<th>Time<th>Kind<th>Actor<th>Detail</tr></thead><tbody id=rows></tbody></table></div>
<div id=msg role=status class=err></div>
<script>
const SID=@SIDJS@,LIMIT=@LIMIT@,LANES=@LANESJS@;
const $=id=>document.getElementById(id);
let data=null,offset=0,vis=[],on=new Set(LANES),firstLoad=true;
const el=(tag,cls,text)=>{const x=document.createElement(tag);if(cls)x.className=cls;if(text!==undefined)x.textContent=text;return x};
function fmt(ts){if(!ts)return '-';const d=new Date(ts*1000);return d.toLocaleDateString()+' '+d.toLocaleTimeString()}
async function load(){
  $('msg').textContent='';
  try{const r=await fetch('/api/fleet/sessions/'+SID+'/replay?offset='+offset+'&limit='+LIMIT,{headers:{accept:'application/json'}});
    const j=await r.json();if(!r.ok){$('msg').textContent=j.error||('error '+r.status);return}
    data=j;draw()}
  catch(x){$('msg').textContent='replay failed to load'}}
function drawChain(){const c=data.chain,b=$('chain');
  if(c.ok){b.className='ok';b.textContent=c.empty?'Hash chain: no events yet':'Hash chain: verified, '+data.total+' events intact'}
  else{b.className='broken';b.textContent='CHAIN BROKEN at event #'+c.first_bad+' ('+c.reason+'). Events from there on cannot be trusted.'}}
function drawLanes(){const f=$('lanes');while(f.children.length>1)f.removeChild(f.lastChild);
  for(const l of LANES){const lab=el('label'),cb=el('input');cb.type='checkbox';cb.checked=on.has(l);cb.value=l;
    cb.addEventListener('change',()=>{cb.checked?on.add(l):on.delete(l);pick(Infinity)});
    lab.appendChild(cb);lab.appendChild(document.createTextNode(' '+l+' ('+(data.lanes[l]||0)+')'));f.appendChild(lab)}
  if(data.denied){const d=el('span','den','DENIED egress: '+data.denied);f.appendChild(d)}}
function pick(i,rebuild){vis=data.events.filter(x=>on.has(x.lane));const p=$('pos');p.max=Math.max(0,vis.length-1);
  p.value=Math.max(0,Math.min(i,vis.length-1));render()}
function render(){const p=+$('pos').value,cur=vis[p];
  const rows=$('rows');rows.textContent='';let curRow=null;
  vis.forEach((x,k)=>{const tr=el('tr',(k>p?'future ':'')+(k===p?'cur ':'')+(x.denied?'denied':''));tr.dataset.lane=x.lane;tr.dataset.i=x.i;
    if(k===p){tr.setAttribute('aria-current','true');curRow=tr}
    tr.appendChild(el('td','',String(x.i)));tr.appendChild(el('td','',x.ts?new Date(x.ts*1000).toLocaleTimeString():'-'));
    const kd=el('td');if(x.denied)kd.appendChild(el('span','den','DENIED'));kd.appendChild(document.createTextNode(x.lane+' / '+x.kind));
    if(x.untrusted)kd.appendChild(el('div','untr','untrusted MCP text'));tr.appendChild(kd);
    tr.appendChild(el('td','',x.actor));tr.appendChild(el('td','d',x.detail));rows.appendChild(tr)});
  const tl=$('tl');tl.textContent='';const n=Math.max(1,vis.length);
  for(const l of LANES){if(!on.has(l))continue;const ln=el('div','lane'),tk=el('div','track');ln.appendChild(el('span','nm2',l));ln.appendChild(tk);
    vis.forEach((x,k)=>{if(x.lane!==l)return;const t=el('span','tick'+(x.denied?' denied':'')+(k>p?' future':'')+(k===p?' cur':''));
      t.style.left=(n>1?100*k/(n-1):0)+'%';t.title=x.kind+(x.denied?' DENIED':'');tk.appendChild(t)});tl.appendChild(ln)}
  $('now').textContent=cur?('event #'+cur.i+' of '+data.total+', '+fmt(cur.ts)+', '+cur.lane+' / '+cur.kind+(cur.denied?', DENIED':'')+' ('+(p+1)+' of '+vis.length+' shown)'):'no events to show';
  const end=data.offset+data.count;$('page').textContent=data.total?('events '+(data.count?data.offset:0)+' to '+Math.max(0,end-1)+' of '+data.total):'';
  $('prev').disabled=data.offset<=0;$('next').disabled=!data.has_more;
  $('stamp').textContent='loaded '+new Date().toLocaleTimeString();
  if(curRow&&!firstLoad)curRow.scrollIntoView({block:'nearest'})}
function draw(){drawChain();drawLanes();pick(Infinity);firstLoad=false}     // starts at the newest event: everything has happened, nothing is dimmed
$('pos').addEventListener('input',()=>render());
$('prev').addEventListener('click',()=>{offset=Math.max(0,offset-LIMIT);load()});
$('next').addEventListener('click',()=>{if(data&&data.next_offset!=null){offset=data.next_offset;load()}});
$('reload').addEventListener('click',()=>{firstLoad=true;load()});
load();
</script></main>"""


def make_replay(app: FastAPI, config_path, nav_html, base_css: str, guard=None) -> None:
    def fail(ex: Exception):
        msg = str(ex)
        code = ex.status if isinstance(ex, fleet.AccessError) else 404 if msg.startswith("unknown") else 400
        return JSONResponse({"error": msg}, status_code=code)

    @app.get("/api/fleet/sessions/{sid}/replay")
    def api_replay(sid: str, offset: str = "0", limit: str = str(R.LIMIT_DEFAULT), kind: str = ""):
        try:
            return R.view(sid, fleet.acting(), load_config(config_path), offset, limit, kind)
        except ConfigError as ex:
            return fail(ex)

    @app.get("/replay/{sid}", response_class=HTMLResponse)
    def replay_page(sid: str, request: Request):
        go = N.redirect_for_name(request, sid, "/replay/{id}", load_config(config_path))   # FLT-14
        if go:
            return go
        try:         # hidden, missing and malformed ids all answer the same 404 (GOV-1)
            R.authorize(sid, fleet.acting(), load_config(config_path))
        except ConfigError:
            return HTMLResponse("unknown session", status_code=404)
        page = PAGE
        for k, v in (("@LANESJS@", str(list(R.LANES)).replace("'", '"')), ("@LIMIT@", str(R.LIMIT_MAX)), ("@BASE@", base_css), ("@KIT@", KIT_CSS),
                     ("@NAV@", nav_html("ec2")), ("@SIDJS@", '"' + sid + '"'), ("@TITLE@", N.title(sid, "Replay")), ("@HEAD@", N.heading(sid)), ("@SID@", e(sid))):
            page = page.replace(k, v)
        return HTMLResponse(page)
