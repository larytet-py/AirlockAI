"""Replay of one session (docs/fleet/FLEET_SRS.md OBS-1, MCP-9, NFR-3, NFR-6): its audit chain classified by kind, denied egress marked, the
hash chain verified.

Reading is bounded. The audit file is streamed line by line (never read whole), a request returns at most MAX_LIMIT events, and the
verification result and the per-kind counts of a file are cached by (size, mtime) so a refresh of an unchanged file re-reads only the
window. Nothing here raises for a damaged file: a broken chain is reported with the index of the first bad record.

Classifier table (first match wins; `kind` is the audit `kind`, `actor` its actor). Event names are the ones the code writes
(`grep -rn "\\.log("`):

| lane     | audit kinds                                                                                                                  |
|----------|------------------------------------------------------------------------------------------------------------------------------|
| mcp      | `mcp.connect`, `mcp.disconnect`, `mcp.revoke`, `mcp.token_*` and any other `mcp.*` (text from a server is labelled untrusted)  |
| egress   | `egress.*` (F11: `egress.request|grant|deny|expired|revoke|denied`), `net.*`, `proxy.*`, `dns.*`                              |
| approval | `approval.requested|approved|rejected|session|...`, `inbox.decide`, `proposal.*`                                              |
| git      | `git.*`, `gitmcp.*`, and `tool.*` written by actor `gitmcp`                                                                  |
| message  | `session.send` (the user typed into the terminal)                                                                            |
| tool     | `tool.intent`, `tool.result`, `tool.rejected` (gateway tools)                                                                |
| system   | everything else: `session.*`, `kube.*`, `gateway.start`, `auth.refused`, `fleet.*`, `node-access` events, ...                |

An egress event is DENIED when its kind ends in `.deny` (a rejected request), `.denied` (a refused connection), `.blocked`, `.refused` or `.rejected`, or its payload has
`decision`/`verdict`/`action`/`result` equal to deny, denied, blocked or refused, or `allowed` false."""
from __future__ import annotations

import hashlib
import json
import re
import threading
from itertools import islice

from . import audit as A
from . import fleet, mcpreg
from .config import ConfigError, redact

LANES = ("tool", "egress", "approval", "git", "message", "mcp", "system")
LIMIT_DEFAULT, LIMIT_MAX = 200, 500
SUMMARY_MAX = 600                                   # characters of a payload shown per event
SID_RE = re.compile(r"^[a-f0-9]{6,32}$")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
DENY_WORDS = {"deny", "denied", "blocked", "refused", "reject", "rejected"}
DENY_SUFFIX = (".deny", ".denied", ".blocked", ".refused", ".rejected")
CACHE_MAX = 64
_cache: dict[str, tuple[int, int, dict]] = {}
_lock = threading.Lock()


def path_of(sid: str):
    return A.HOME / "audit" / f"{sid}.jsonl"


def classify(kind: str, actor: str = "") -> str:
    k = str(kind or "")
    if k.startswith("mcp."):
        return "mcp"
    if k.startswith(("egress.", "net.", "proxy.", "dns.")):
        return "egress"
    if k.startswith(("approval.", "proposal.")) or k == "inbox.decide":
        return "approval"
    if k.startswith(("git.", "gitmcp.")) or (k.startswith("tool.") and actor == "gitmcp"):
        return "git"
    if k == "session.send":
        return "message"
    if k.startswith("tool."):
        return "tool"
    return "system"


def is_denied(lane: str, kind: str, payload) -> bool:
    """Denied egress (OBS-1). Only the egress lane carries the mark."""
    if lane != "egress":
        return False
    k = str(kind)
    if k.endswith(DENY_SUFFIX):
        return True
    p = payload if isinstance(payload, dict) else {}
    if p.get("allowed") is False:
        return True
    return any(str(p.get(f, "")).lower() in DENY_WORDS for f in ("decision", "verdict", "action", "result"))


def _text(x, n: int) -> str:
    return CONTROL.sub("", redact(str(x)))[:n]


def _event(i: int, rec: dict) -> dict:
    payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
    raw_kind, raw_actor = str(rec.get("kind", ""))[:80], str(rec.get("actor", ""))[:80]
    lane = classify(raw_kind, raw_actor)
    server = str(payload.get("server", ""))[:64]
    sep = "\x1f"                                   # one redact() call for all text fields of the event (it is the slow part)
    kind, actor, node, detail, server = (CONTROL.sub("", x) for x in redact(sep.join(
        [raw_kind, raw_actor, str(rec.get("node") or "")[:80], json.dumps(payload, default=str)[:SUMMARY_MAX * 2], server])).split(sep, 4))
    detail = detail[:SUMMARY_MAX]
    untrusted = mcpreg.is_untrusted_kind(raw_kind)
    if untrusted:                                               # MCP-9: what an MCP server said is data, and the replay says so
        detail = mcpreg.label_untrusted(detail, server)
    try:
        ts = float(rec.get("ts") or 0)
    except (TypeError, ValueError):
        ts = 0.0
    return {"i": i, "ts": ts, "actor": actor, "kind": kind, "lane": lane, "denied": is_denied(lane, raw_kind, payload), "untrusted": untrusted,
            "node": node, "detail": detail}


def _scan(path) -> dict:
    """One streaming pass: the number of records, per-lane counts, denied count, first and last ts, and the chain verdict
    (`first_bad` is the 0-based index of the first record that does not fit). Cached by file size and mtime."""
    try:
        stt = path.stat()
    except OSError:
        return {"total": 0, "lanes": {}, "denied": 0, "first_ts": None, "last_ts": None, "chain": {"ok": True, "first_bad": None, "reason": "", "empty": True}}
    key = str(path)
    with _lock:
        hit = _cache.get(key)
    if hit and hit[0] == stt.st_size and hit[1] == stt.st_mtime_ns:
        return hit[2]
    lanes, denied, total, first_ts, last_ts = {}, 0, 0, None, None
    prev, bad, why = "0" * 64, None, ""
    try:
        with path.open("r", errors="replace") as f:
            for i, line in enumerate(f):
                if not line.strip():
                    continue
                total = i + 1
                try:
                    rec = json.loads(line)
                    if not isinstance(rec, dict):
                        raise ValueError("not an object")
                except ValueError:
                    if bad is None:
                        bad, why = i, "line is not valid JSON"
                    continue
                if bad is None:
                    h = rec.pop("hash", None)
                    if rec.get("prev") != prev:
                        bad, why = i, "previous-hash link does not match"
                    elif hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest() != h:
                        bad, why = i, "record hash does not match its content"
                    else:
                        prev = h
                    rec["hash"] = h
                kind, actor = str(rec.get("kind", "")), str(rec.get("actor", ""))
                lane = classify(kind, actor)
                lanes[lane] = lanes.get(lane, 0) + 1
                if is_denied(lane, kind, rec.get("payload")):
                    denied += 1
                ts = rec.get("ts")
                if isinstance(ts, (int, float)):
                    first_ts = ts if first_ts is None else first_ts
                    last_ts = ts
    except OSError as ex:
        bad, why = (bad if bad is not None else total), f"file unreadable: {type(ex).__name__}"
    out = {"total": total, "lanes": lanes, "denied": denied, "first_ts": first_ts, "last_ts": last_ts,
           "chain": {"ok": bad is None, "first_bad": bad, "reason": why, "empty": total == 0}}
    with _lock:
        if len(_cache) >= CACHE_MAX:
            _cache.pop(next(iter(_cache)))
        _cache[key] = (stt.st_size, stt.st_mtime_ns, out)
    return out


def clamp(offset, limit) -> tuple[int, int]:
    """(offset, limit) as numbers: offset at least 0, limit from 1 to LIMIT_MAX. Non-numbers raise ConfigError (the API answers 400)."""
    try:
        o, n = int(offset), int(limit)
    except (TypeError, ValueError):
        raise ConfigError(f"offset and limit must be numbers (limit at most {LIMIT_MAX})")
    return max(0, o), max(1, min(LIMIT_MAX, n))


def kinds_of(kind) -> set[str] | None:
    """`kind` as a set of lanes: None for all, else a comma-separated subset of LANES; an unknown lane raises ConfigError."""
    if not kind:
        return None
    want = {k.strip() for k in str(kind).split(",") if k.strip()}
    bad = sorted(want - set(LANES))
    if bad:
        raise ConfigError(f"kind must be one of {', '.join(LANES)} (not {bad[0]!r})")
    return want or None


def replay(sid: str, offset: int = 0, limit: int = LIMIT_DEFAULT, kinds: set[str] | None = None) -> dict:
    """The replay of one session's audit chain: a window of at most LIMIT_MAX classified events (`offset` counts records, or only the
    matching ones when `kinds` is given; each event keeps its `i`, the index in the file), per-lane counts of the whole file, the number
    of denied egress events, and the chain verdict. Never raises for a missing, empty, damaged or tampered file."""
    try:
        offset, limit = clamp(offset, limit)
    except ConfigError:
        offset, limit = 0, LIMIT_DEFAULT
    path = path_of(sid)
    s = _scan(path)
    events, matched = [], 0
    try:
        with path.open("r", errors="replace") as f:
            if kinds is None:
                matched = s["total"]
                for i, line in islice(enumerate(f), offset, offset + limit):
                    events += _parse(i, line)
            else:
                for i, line in enumerate(f):                     # only the lane is worked out for lines outside the window
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        rec = None
                    lane = classify(rec.get("kind", ""), rec.get("actor", "")) if isinstance(rec, dict) else "system"
                    if lane not in kinds:
                        continue
                    if offset <= matched < offset + limit:
                        events += _parse(i, line)
                    matched += 1
    except OSError:
        pass
    end = offset + len(events)
    return {"id": sid, "offset": offset, "limit": limit, "count": len(events), "total": s["total"], "matched": matched,
            "has_more": end < matched, "next_offset": end if end < matched else None, "lanes": {k: s["lanes"].get(k, 0) for k in LANES},
            "denied": s["denied"], "first_ts": s["first_ts"], "last_ts": s["last_ts"], "chain": s["chain"], "events": events}


def _parse(i: int, line: str) -> list[dict]:
    if not line.strip():
        return []
    try:
        rec = json.loads(line)
    except ValueError:
        return [{"i": i, "ts": 0.0, "actor": "", "kind": "unreadable", "lane": "system", "denied": False, "untrusted": False, "node": "",
                 "detail": "line is not valid JSON"}]
    return [_event(i, rec)] if isinstance(rec, dict) else []


def authorize(sid: str, user: str, cfg) -> None:
    """Raises AccessError 404 "unknown session" when `user` may not replay `sid` or it does not exist (the same answer, GOV-1). The
    `peek` action is enough. A session record is not needed (an old audit file is still readable), except on a shared host where
    the owner decides who sees it. Reads no audit content."""
    if not SID_RE.match(str(sid or "")):
        raise fleet.AccessError(f"unknown session {sid}", 404)
    from . import session
    if session.state_path(sid).exists():
        fleet.require(cfg, user, "peek", sid)
    elif fleet.restricted(cfg) or not path_of(sid).exists():
        raise fleet.AccessError(f"unknown session {sid}", 404)


def view(sid: str, user: str, cfg, offset=0, limit=LIMIT_DEFAULT, kind=None) -> dict:
    """`replay` for a user (see `authorize`); bad offset, limit or kind raise ConfigError."""
    authorize(sid, user, cfg)
    kinds = kinds_of(kind)
    offset, limit = clamp(offset, limit)
    return replay(sid, offset, limit, kinds)
