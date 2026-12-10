"""Needs-you inbox (docs/fleet/FLEET_SRS.md INB-1..4): every pending decision of every session in one list.

Kinds of item, each with a stable id that names its kind (ids never collide across kinds):
  approval:<session>:<approval id>   a mutating call blocked in a gateway session (the file inbox/approvals/<id>.json)
  proposal:<proposal id>:<item id>   one item (route, query or enable) of an agent's access proposal, decided by `proposals.decide`
  done:<session>                     a session that finished and its owner has not seen it yet (`fleet.mark_seen`)
  paused:<session>                   a session a peer asked to pause after a file collision (CHG-2); "resume" clears the flag
  net:<session>:<request id>         a sandbox session wants network access to host:port (NET-2); approve (default expiry), "session"
                                     (until the session stops) or reject, through `netaccess.decide`

`items()` returns them oldest first. `decide()` applies a human decision and writes `inbox.decide` to the audit with the acting user.
Everything that came from a session (tool name, arguments, text) passes `redact()` here; the UI escapes it on output."""
from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field

from . import fleet, gwsession, netaccess, session
from . import proposals as PR
from .audit import Audit
from .config import Config, ConfigError, redact
from .gateway import list_approvals
from .patternstore import PatternStore

KINDS = ("approval", "proposal", "done", "paused", "net")
RISKS = ("read", "mutating", "question", "network")
APPROVAL_DECISIONS = ("approved", "rejected", "session")
NET_DECISIONS = ("approved", "session", "rejected")      # session = until the session stops
PROPOSAL_DECISIONS = ("approved", "rejected")
SID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}")
AID_RE = re.compile(r"[0-9a-f]{12}")
IID_RE = re.compile(r"[rqe][0-9]{1,3}")
# the words a client may send, mapped to the canonical decision
ALIASES = {"approve": "approved", "approved": "approved", "reject": "rejected", "rejected": "rejected",
           "session": "session", "seen": "seen", "mark_seen": "seen", "resume": "resume"}


@dataclass
class Item:
    id: str
    kind: str                       # approval | proposal | done
    session: str
    owner: str
    tool: str
    args: object                    # redacted JSON value
    risk: str                       # read | mutating | question ("" for done)
    ts: float                       # when it started waiting
    age: float                      # seconds waiting
    node: str = ""                  # gateway environment (approval, proposal) or the session's node
    text: str = ""                  # a short human line (proposal task, done reason)
    decisions: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return asdict(self)


def approval_id(sid: str, aid: str) -> str:
    return f"approval:{sid}:{aid}"


def proposal_id(pid: str, iid: str) -> str:
    return f"proposal:{pid}:{iid}"


def done_id(sid: str) -> str:
    return f"done:{sid}"


def parse_id(item_id: str) -> tuple[str, str, str]:
    """(kind, a, b) of an item id; refuses anything that is not exactly one of the three shapes."""
    parts = str(item_id).split(":")
    kind = parts[0]
    ok = ((kind == "approval" and len(parts) == 3 and SID_RE.fullmatch(parts[1]) and AID_RE.fullmatch(parts[2]))
          or (kind == "proposal" and len(parts) == 3 and AID_RE.fullmatch(parts[1]) and IID_RE.fullmatch(parts[2]))
          or (kind == "net" and len(parts) == 3 and SID_RE.fullmatch(parts[1]) and AID_RE.fullmatch(parts[2]))
          or (kind in ("done", "paused") and len(parts) == 2 and SID_RE.fullmatch(parts[1])))
    if not ok:
        raise ConfigError("unknown inbox item")
    return kind, parts[1], parts[2] if len(parts) == 3 else ""


def clean(v):
    """A JSON value with every secret masked (NFR-3). Falls back to the masked text when masking breaks the JSON."""
    txt = redact(json.dumps(v, default=str))
    try:
        return json.loads(txt)
    except ValueError:
        return txt


def _risk(r) -> str:
    r = str(r or "")
    return r if r in ("read", "question") else "mutating"


def _owner(st: dict) -> str:
    return redact(str(st.get("owner") or session.current_user()))


def proposal_state(session_id: str) -> dict | None:
    """The state record of the session a proposal came from; None for a proposal without one or whose session is gone."""
    try:
        return session.load_state(session_id) if session_id else None
    except (ConfigError, ValueError, OSError):
        return None


def proposal_allowed(cfg: Config | None, user: str, action: str, session_id: str) -> bool:
    """GOV-1 for an access proposal: it follows the session that made it. One without a session (or whose session is gone) belongs
    to the operators; in single-user mode everyone may."""
    if not fleet.restricted(cfg):
        return True
    st = proposal_state(session_id)
    return fleet.is_operator(user, cfg) if st is None else fleet.can(user, action, st, cfg)


def _approvals(now: float, cfg: Config | None, user: str) -> list[Item]:
    out = []
    for s in gwsession.gateway_sessions():
        if not fleet.can(user, "see", s, cfg):
            continue
        for a in list_approvals(gwsession.inbox(s["id"])):
            ts = a.get("ts") if isinstance(a.get("ts"), (int, float)) else now
            out.append(Item(id=approval_id(s["id"], str(a.get("id", ""))), kind="approval", session=s["id"], owner=_owner(s),
                            tool=redact(str(a.get("tool", "?"))), args=clean(a.get("args") or {}), risk=_risk(a.get("risk")), ts=ts,
                            age=max(0.0, now - ts), node=redact(str(s.get("environment") or "")),
                            decisions=list(APPROVAL_DECISIONS)))
    return out


def _proposals(now: float, store: PatternStore | None, cfg: Config | None, user: str) -> list[Item]:
    out = []
    st = store or PatternStore()
    PR.import_inboxes(st)
    for p in st.proposals("pending"):
        prop = p["proposal"]
        if not proposal_allowed(cfg, user, "see", prop.session or ""):
            continue
        names = {iid: (it.route.key if k == "route" else it.pattern.name if k == "query" else it.pattern) for iid, k, it in prop.items()}
        owner = prop.by
        if prop.session:
            try:
                owner = _owner(session.load_state(prop.session))
            except (ConfigError, ValueError, OSError):
                pass
        for i in p["items"]:
            if i["decision"] != "pending":
                continue
            try:
                body = json.loads(i["body_json"])
            except (ValueError, TypeError):
                body = {}
            out.append(Item(id=proposal_id(p["id"], i["item_id"]), kind="proposal", session=prop.session or "", owner=redact(str(owner)),
                            tool=redact(f"{i['kind']}: {names.get(i['item_id'], '?')}"), args=clean(body), risk="mutating",
                            ts=prop.created_at, age=max(0.0, now - prop.created_at), node=redact(prop.env),
                            text=redact(prop.task), decisions=list(PROPOSAL_DECISIONS)))
    return out


def _done(cfg: Config | None, user: str | None, now: float, cached: bool = False) -> list[Item]:
    out = []
    for r in fleet.collect(cfg, user, cached=cached):
        if r.unseen:
            ts = r.since or now
            out.append(Item(id=done_id(r.id), kind="done", session=r.id, owner=r.owner, tool="", args={}, risk="", ts=ts,
                            age=max(0.0, now - ts), node=", ".join(r.nodes), text=r.task or "finished", decisions=["seen"]))
    return out


def paused_id(sid: str) -> str:
    return f"paused:{sid}"


def _paused(cfg: Config | None, user: str, now: float, cached: bool = False) -> list[Item]:
    """CHG-2: sessions of `user` that a peer asked to pause. Shown to the owner (and only when they may act on it)."""
    out = []
    for r in fleet.collect(cfg, user, cached=cached):
        if not r.paused or r.owner != user:
            continue
        try:
            st = session.load_state(r.id)
        except (ConfigError, ValueError, OSError):
            continue
        if not fleet.can(user, "send", st, cfg):
            continue
        ts = st.get("paused_at") if isinstance(st.get("paused_at"), (int, float)) else now
        by = redact(str(st.get("paused_by") or "someone"))
        why = redact(str(st.get("paused_reason") or "a collision with another session"))
        out.append(Item(id=paused_id(r.id), kind="paused", session=r.id, owner=r.owner, tool="", args={}, risk="", ts=ts,
                        age=max(0.0, now - ts), node=", ".join(r.nodes), text=f"paused by {by}: {why}", decisions=["resume"]))
    return out


def net_id(sid: str, rid: str) -> str:
    return f"net:{sid}:{rid}"


def _net(now: float, cfg: Config | None, user: str) -> list[Item]:
    """NET-2: pending network access requests of the sandbox sessions `user` may see. The reason is the agent's text: redacted here,
    escaped by the page. Files that do not validate are not listed (`netaccess.requests`)."""
    netaccess.sweep(cfg)
    out = []
    for st in session.list_sessions():
        if st.get("mode") == "gateway" or not st.get("egress_file") or not fleet.can(user, "see", st, cfg):
            continue
        for r in netaccess.pending(st["id"], cfg):
            out.append(Item(id=net_id(st["id"], r["id"]), kind="net", session=st["id"], owner=_owner(st), tool=f"wants network: {r['host']}:{r['port']}",
                            args={"host": r["host"], "port": r["port"]}, risk="network", ts=r["asked_at"] or now,
                            age=max(0.0, now - (r["asked_at"] or now)), node=", ".join(st.get("nodes") or []), text=r["reason"],
                            decisions=list(NET_DECISIONS) if fleet.can(user, "net", st, cfg) else []))
    return out


def items(cfg: Config | None = None, user: str | None = None, *, store: PatternStore | None = None, cached: bool = False) -> list[Item]:
    """Everything waiting for a human, oldest first. A source that fails (a damaged store) is skipped, never the whole list."""
    now = time.time()
    user = user or fleet.acting()
    out: list[Item] = []
    for part in (lambda: _approvals(now, cfg, user), lambda: _proposals(now, store, cfg, user), lambda: _done(cfg, user, now, cached), lambda: _paused(cfg, user, now, cached), lambda: _net(now, cfg, user)):
        try:
            out += part()
        except Exception:      # noqa: BLE001 - one broken source must not hide the others
            continue
    return sorted(out, key=lambda i: (i.ts, i.id))


def count(cfg: Config | None = None, user: str | None = None, *, cached: bool = False) -> int:
    """`cached=True` (the nav badge) reuses the 2 s `fleet.collect` result instead of asking docker on every page render."""
    return len(items(cfg, user, cached=cached))


def waiting_count(cfg: Config | None = None, user: str | None = None, *, store: PatternStore | None = None) -> int:
    """Blocked calls plus pending proposal items the user may see (the PROD tab badge): cheap, no docker call."""
    now, user = time.time(), user or fleet.acting()
    return len(_approvals(now, cfg, user)) + len(_proposals(now, store, cfg, user))


def snapshot(cfg: Config | None = None, user: str | None = None) -> dict:
    """What `GET /api/fleet/inbox` and `airlock inbox --json` return."""
    its = items(cfg, user)
    return {"items": [i.to_json() for i in its], "count": len(its),
            "by_kind": {k: sum(i.kind == k for i in its) for k in KINDS}}


def decide(item_id: str, decision: str, user: str, *, cfg: Config | None = None, store: PatternStore | None = None, note: str = "",
           ttl: int | None = None) -> dict:
    """Apply `decision` (approved | rejected | session | seen; `approve` and `reject` are accepted) to one item and audit it with `user`.
    An unknown item, one already decided, or a decision that does not fit the kind raises ConfigError and changes nothing."""
    user = (user or "").strip()
    if not user:
        raise ConfigError("a user is needed to decide")
    dec = ALIASES.get(str(decision).strip().lower())
    if dec is None:
        raise ConfigError("decision is approved, rejected, session or seen")
    kind, a, b = parse_id(item_id)
    tool = ""
    if kind != "proposal":           # GOV-1: the role is checked before anything else is said about the item
        want = "decide" if kind == "approval" else "send" if kind == "paused" else "net" if kind == "net" else "see"
        try:
            fleet.require(cfg, user, want, a)
        except fleet.AccessError as ex:
            if ex.status == 404:
                raise ConfigError("unknown inbox item") from None
            raise
    if kind == "approval":
        if dec not in APPROVAL_DECISIONS:
            raise ConfigError("an approval is approved, rejected or session")
        try:
            session.load_state(a)
        except (ConfigError, ValueError):
            raise ConfigError("unknown inbox item") from None
        rec = next((x for x in list_approvals(gwsession.inbox(a), None) if x.get("id") == b), None)
        if rec is None:
            raise ConfigError("unknown inbox item")
        if rec.get("state") != "pending":
            raise ConfigError(f"already {rec.get('state')}")
        tool = str(rec.get("tool", ""))
        gwsession.decide(a, b, dec)
        audit_sid = a
    elif kind == "proposal":
        if dec not in PROPOSAL_DECISIONS:
            raise ConfigError("a proposal item is approved or rejected")
        if cfg is None:
            raise ConfigError("a proposal needs the configuration")
        st = store or PatternStore()
        PR.import_inboxes(st)               # a proposal still queued in a session inbox is decidable too
        rec = st.proposal(a)
        row = next((i for i in rec["items"] if i["item_id"] == b), None) if rec else None
        if row is None or not proposal_allowed(cfg, user, "see", rec["proposal"].session or ""):
            raise ConfigError("unknown inbox item")
        if not proposal_allowed(cfg, user, "decide", rec["proposal"].session or ""):
            raise fleet.AccessError(f"{user} may not decide this item", 403)
        if row["decision"] != "pending":
            raise ConfigError(f"already {row['decision']}")
        tool = f"{row['kind']}: {b}"
        PR.decide(st, cfg, a, approve=[b] if dec == "approved" else [], reject=[b] if dec == "rejected" else [], note=note, by=user)
        audit_sid = rec["proposal"].session or "approvals"
    elif kind == "net":
        if dec not in NET_DECISIONS:
            raise ConfigError("a network request is approved, rejected or session (until the session stops)")
        req = netaccess.get(a, b, cfg)
        if req is None:
            raise ConfigError("unknown inbox item")
        tool = f"{req['host']}:{req['port']}"
        netaccess.decide(cfg, a, b, "rejected" if dec == "rejected" else "approved", user, ttl=0 if dec == "session" else ttl)
        audit_sid = a
    elif kind == "paused":
        if dec != "resume":
            raise ConfigError("a paused session is resumed")
        if not any(i.id == item_id for i in _paused(cfg, user, time.time())):
            raise ConfigError("unknown inbox item or already resumed")
        fleet.set_paused(a, False, user)
        audit_sid = a
    else:
        if dec != "seen":
            raise ConfigError("a finished session is marked seen")
        if not any(i.id == item_id for i in _done(cfg, user, time.time())):
            raise ConfigError("unknown inbox item or already seen")
        fleet.mark_seen(a, user)
        audit_sid = a
    Audit(audit_sid).log(user, "inbox.decide", user=user, item=item_id, item_kind=kind, decision=dec, tool=tool)
    fleet.invalidate()
    return {"id": item_id, "kind": kind, "decision": dec, "user": user}
