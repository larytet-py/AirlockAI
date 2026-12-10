"""The Changes tab of the session panel (docs/fleet/FLEET_SRS.md CHG-1..3): GET /api/fleet/sessions/{sid}/changes,
POST /api/fleet/sessions/{sid}/pause and POST /api/fleet/sessions/{sid}/gate/run, and the HTML and script the peek page embeds.
Same token, Host and Origin middleware as every route. File names and command output come from the agent: the script inserts them
with textContent only, and changes.py already removed control characters and redacted secrets."""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import changes as CH
from . import fleet
from . import peek as P
from .config import ConfigError, load_config


def status_of(ex: Exception) -> int:
    if isinstance(ex, fleet.AccessError):
        return ex.status
    msg = str(ex)
    return 404 if msg.startswith("unknown") else 409 if ("not running" in msg or "already" in msg) else 400


CSS = """#chgpane{flex:1;min-height:8rem;overflow:auto}.chg table{border-collapse:collapse;width:100%;font-size:.85rem}
.chg td,.chg th{padding:.2rem .5rem;text-align:left;border-bottom:1px solid var(--line)}.chg td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.chg td.f{overflow-wrap:anywhere;font-family:ui-monospace,monospace}.chg .add{color:var(--ok)}.chg .del{color:var(--bad)}
.chg .banner{border:1px solid var(--warn,#c80);border-left-width:.35rem;padding:.4rem .6rem;margin:.4rem 0;border-radius:6px}
.chg .banner li{margin:.2rem 0;overflow-wrap:anywhere}.chg .gate{display:flex;gap:.4rem;flex-wrap:wrap;align-items:center;margin:.4rem 0}
.chg pre{margin:.2rem 0;padding:.4rem;background:#000;color:#ddd;border-radius:6px;white-space:pre-wrap;word-break:break-word;max-height:10rem;overflow:auto;font-size:.78rem}
.tabs{display:flex;gap:.3rem}.tabs button[aria-selected=true]{border-color:var(--accent);font-weight:600}"""

# the panel; filled by the script below
PANEL = """<section id=chgpane class=chg hidden aria-label="Changes"><div id=chgsum class=hint>loading&hellip;</div>
<div id=collide role=status></div><div id=gate class=gate></div><div id=gateout></div><div id=chgrepos></div></section>"""

SCRIPT = r"""
const chgPane=document.getElementById('chgpane'),termPane=document.getElementById('termpane');
const tabT=document.getElementById('tab-term'),tabC=document.getElementById('tab-chg');
let chgLast='',chgBusy=false,chgOpen=false;
const mk=(tag,cls,txt)=>{const x=document.createElement(tag);if(cls)x.className=cls;if(txt!=null)x.textContent=txt;return x};
function showTab(c){chgOpen=c;chgPane.hidden=!c;termPane.hidden=c;tabC.setAttribute('aria-selected',String(c));tabT.setAttribute('aria-selected',String(!c));
  if(c){loadChanges();history.replaceState(null,'','#changes')}else history.replaceState(null,'',location.pathname+location.search)}
tabT.addEventListener('click',()=>showTab(false));tabC.addEventListener('click',()=>showTab(true));
function twoClick(btn,label,armLabel,fn){btn.textContent=label;let t=null;btn.addEventListener('click',()=>{
  if(!btn.classList.contains('armed')){btn.classList.add('armed');btn.textContent=armLabel;t=setTimeout(()=>{btn.classList.remove('armed');btn.textContent=label},3000);return}
  clearTimeout(t);btn.classList.remove('armed');btn.textContent=label;fn()})}
async function post(url,body){const r=await fetch(url,{method:'POST',headers:{accept:'application/json'},body:new URLSearchParams(body||{})});
  let j={};try{j=await r.json()}catch(x){}return [r.ok,j]}
function chip(cls,text,title){const c=mk('span','chip '+cls);c.append(mk('span','dot'),mk('span','t',text));if(title)c.title=title;return c}
const GCLS={pass:'c-ok',fail:'c-bad',timeout:'c-bad','not run':'c-idle'};
function renderChanges(j){
  const tot=j.totals||{files:0,added:0,removed:0,repos:0};
  document.getElementById('chgn').textContent=tot.files?'('+tot.files+')':'';
  const sum=document.getElementById('chgsum');
  sum.textContent=!j.available?(j.reason||'Changes are not available for this session.'):tot.files?
    tot.files+' file'+(tot.files===1?'':'s')+' changed in '+tot.repos+' repositor'+(tot.repos===1?'y':'ies')+', +'+tot.added+' -'+tot.removed+(j.paused?' - PAUSED by a peer (nothing was stopped)':''):'No changes.'+(j.paused?' PAUSED by a peer (nothing was stopped).':'');
  const col=document.getElementById('collide');col.textContent='';
  if((j.collisions||[]).length){const b=mk('div','banner');b.setAttribute('role','alert');
    b.append(mk('b',null,'Collision: another live session changed the same file on the same repository.'));const ul=mk('ul');
    const peers=new Set();
    for(const c of j.collisions){const li=mk('li');li.append(mk('code',null,c.file),document.createTextNode(' is also changed by '),mk('b',null,c.label));ul.append(li);
      if(c.peer&&c.can_pause)peers.add(c.peer)}
    b.append(ul);
    for(const p of peers){const pb=mk('button','btn danger');pb.type='button';pb.dataset.peer=p;pb.className='btn danger pausebtn';
      twoClick(pb,'Pause '+p,'Pause '+p+'?',async()=>{const[ok,r]=await post('/api/fleet/sessions/'+encodeURIComponent(p)+'/pause',{by:SID});
        document.getElementById('msg').textContent=ok?'Asked '+p+' to pause (a flag only; nothing was stopped)':(r.error||'pause failed');document.getElementById('msg').className=ok?'okmsg':'err';reload()});
      b.append(pb,' ')}
    if(peers.size)b.append(mk('div','hint','Pause only sets a flag on the other session and puts it in its owner\'s Inbox. The console never stops or deletes work for a collision.'));
    col.append(b)}
  const g=document.getElementById('gate');g.textContent='';const go=document.getElementById('gateout');go.textContent='';
  const gt=j.gate||{defined:[],results:{}};
  if(gt.defined.length){g.append(mk('b',null,'Gate'));
    for(const k of ['tests','lint','types']){const r=(gt.results||{})[k]||{status:'not run'};
      g.append(chip(GCLS[r.status]||'c-idle',k+': '+r.status,r.exit!=null?'exit '+r.exit+(r.seconds!=null?', '+r.seconds+' s':''):''));}
    if(j.can_send){const rb=mk('button','btn primary','Run gate');rb.type='button';rb.id='rungate';rb.disabled=!!gt.running||!j.available;
      rb.addEventListener('click',async()=>{rb.disabled=true;rb.textContent='Running...';const[ok,r]=await post('/api/fleet/sessions/'+SID+'/gate/run');
        document.getElementById('msg').textContent=ok?'Gate finished':(r.error||'gate failed');document.getElementById('msg').className=ok?'okmsg':'err';reload()});
      g.append(rb)}
    for(const k of ['tests','lint','types']){const r=(gt.results||{})[k];if(r&&r.tail){const d=mk('details');d.append(mk('summary',null,k+' output'),mk('pre',null,r.tail));go.append(d)}}
  }
  const host=document.getElementById('chgrepos');host.textContent='';
  for(const repo of j.repos||[]){if(!repo.files.length&&!repo.error)continue;
    const h=mk('h3',null,repo.path);h.style.cssText='font-size:.9rem;margin:.6rem 0 .2rem';if(repo.origin)h.append(mk('span','hint',' '+repo.origin));host.append(h);
    if(repo.error){host.append(mk('div','err',repo.error));continue}
    const t=mk('table');t.setAttribute('aria-label','Changed files in '+repo.path);const th=mk('thead');const hr=mk('tr');
    for(const x of ['File','Change','Added','Removed'])hr.append(mk('th',null,x));th.append(hr);t.append(th);const tb=mk('tbody');
    for(const f of repo.files){const tr=mk('tr');const fc=mk('td','f',f.path);if(f.old)fc.append(mk('div','hint','renamed from '+f.old));tr.append(fc);
      tr.append(mk('td',null,{M:'modified',R:'renamed','?':'untracked'}[f.status]||f.status));
      tr.append(mk('td','n add',f.binary?'binary':f.added==null?'-':'+'+f.added),mk('td','n del',f.binary?'binary':f.removed==null?'-':'-'+f.removed));tb.append(tr)}
    t.append(tb);host.append(t);if(repo.more)host.append(mk('div','hint','... and '+repo.more+' more files'))}}
async function reload(){chgLast='';while(chgBusy)await new Promise(r=>setTimeout(r,40));await loadChanges()}
async function loadChanges(){if(chgBusy||document.hidden)return;if(document.querySelector('#chgpane button.armed'))return;chgBusy=true;
  try{const r=await fetch('/api/fleet/sessions/'+SID+'/changes',{headers:{accept:'application/json'}});const j=await r.json();
    if(!r.ok){document.getElementById('chgsum').textContent=j.error||('error '+r.status);return}
    const s=JSON.stringify(j);if(s!==chgLast){chgLast=s;renderChanges(j)}}
  catch(x){document.getElementById('chgsum').textContent='changes failed'}finally{chgBusy=false}}
setInterval(()=>{if(chgOpen)loadChanges()},5000);loadChanges();
if(location.hash==='#changes')showTab(true);
"""


def make_changes(app: FastAPI, config_path, guard=None) -> None:
    def fail(ex: Exception):
        return JSONResponse({"error": str(ex)}, status_code=status_of(ex))

    @app.get("/api/fleet/sessions/{sid}/changes")
    def api_changes(sid: str):
        """Changed files per repository (numstat plus untracked), this session's collisions, the gate state. 404 for a hidden session."""
        try:
            return CH.view(sid, fleet.acting(), load_config(config_path))
        except ConfigError as ex:
            return fail(ex)

    @app.post("/api/fleet/sessions/{sid}/pause")
    async def api_pause(sid: str, request: Request):
        """Set the `paused` flag of session `sid` (the peer of a collision). Form field `by` (optional): the caller's own session. Needs
        `send` on `sid`; stops and removes nothing."""
        form = await request.form()
        try:
            return CH.pause(sid, fleet.acting(), load_config(config_path), by=str(form.get("by", "")).strip())
        except ConfigError as ex:
            return fail(ex)

    @app.post("/api/fleet/sessions/{sid}/gate/run")
    def api_gate(sid: str):
        """Run the template's gate commands in the session container; needs `send`."""
        try:
            return CH.gate_run(load_config(config_path), sid, fleet.acting())
        except ConfigError as ex:
            return fail(ex)
