"""Network access requests (docs/fleet/FLEET_SRS.md NET-1..NET-9).

A sandbox session's egress is default deny. The agent calls the MCP tool `request_access(host, port, reason)` (a host-side server, reached
through the egress container like the git MCP), which only FILES a request: one JSON file `<session dir>/access/<id>.json`. A person
(the owner or an operator) approves or rejects it in the inbox or with `airlock access`. Approval appends exactly `host:port` to
`<session dir>/egress/allow`, the file the egress proxy re-reads on every connection, with an expiry the controller enforces.

Files under `access/` are treated as hostile: the agent's container mounts the session directory read-only, but every read validates
again (`_load`) and every decision validates again (`decide`). The never-grant rules (`validate_target`) are one function, used when a
request is filed, when it is approved, when a file is read and when an operator adds a grant directly.

State of a request: pending -> granted | denied | expired; granted -> expired (expiry or session end: `revoked` is shown as expired).
Audit (the session's chain): `egress.request`, `egress.grant`, `egress.deny`, `egress.expired`, `egress.revoke`, `egress.denied`
(refused connections, from the proxy's bounded log). Everything that came from the agent passes `redact()` and is plain text."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from .audit import Audit
from .config import Config, ConfigError, redact

LOCK = threading.RLock()
SID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
RID_RE = re.compile(r"^[0-9a-f]{12}$")
FILE_RE = re.compile(r"^[0-9a-f]{12}\.json$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
STATES = ("pending", "granted", "denied", "expired", "revoked")
AGENT_STATES = {"pending": "pending", "granted": "granted", "denied": "denied", "expired": "expired", "revoked": "expired"}

REASON_MAX = 300
MAX_PENDING = 5                 # NET-5
DENY_WINDOW_S = 600             # NET-5: a repeat of a denied target within 10 minutes is answered `denied` with no new item
DEFAULT_TTL_S = 3600            # NET-3
MAX_TTL_S = 7 * 86400
DEFAULT_TIMEOUT_S = 900         # NET-3: a request nobody decides becomes `expired`
MAX_FILE = 8192                 # a request file is a few hundred bytes; a bigger one is not ours
MAX_FILES = 200                 # request files read per session
KEEP_FINISHED = 100             # finished request files kept per session
DENIED_READ_MAX = 128 * 1024
DENIED_EVENTS_PER_INGEST = 50
DENIED_INTERVAL_S = 30.0
SWEEP_INTERVAL_S = 1.0

NEVER_NAMES = {"localhost", "metadata", "instance-data", "metadata.google.internal", "metadata.tencentyun.com",
               "metadata.platformequinix.com", "metadata.packet.net", "kubernetes.default.svc"}
NEVER_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".in-addr.arpa", ".ip6.arpa", ".lan", ".intranet",
                  ".corp", ".svc")
NEVER_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
    "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]


class NetError(ConfigError):
    """A request or grant refused by the rules (never-grant list, limits, a state that does not allow the step)."""


# ------------------------------------------------------------------ validation (NET-4)

def control_names(cfg: Config | None) -> set[str]:
    """Names of the control plane that can never be granted: this host's own name and `fleet.control_hosts` of the config."""
    out = {str(x).lower() for x in ((getattr(cfg, "fleet", None) or {}).get("control_hosts") or [])}
    try:
        out.add(socket.gethostname().lower())
    except OSError:
        pass
    return {x for x in out if x}


def _shown(x) -> str:
    return redact(re.sub(r"[^\x20-\x7e]", "?", str(x))[:60])


def validate_host(host, cfg: Config | None = None) -> str:
    """The host as a lower-case DNS name, or NetError. A DNS name only: letters, digits, dots and hyphens, at least two labels, at most 253
    characters; no IP literal (including `127.1`, `0x7f.1`, `2130706433` forms), wildcard, scheme, userinfo, path, port, space or trailing dot;
    and never loopback, link-local, cloud metadata, private-range or control-plane names."""
    if not isinstance(host, str) or not host:
        raise NetError("host must be a DNS name such as api.example.com")
    h = host.lower()
    if len(h) > 253:
        raise NetError("host is longer than 253 characters")
    if "*" in h or "?" in h:
        raise NetError("wildcards are not allowed: name one host")
    if "://" in h or "@" in h or "/" in h or ":" in h or "[" in h:
        raise NetError("host must be a bare DNS name: no scheme, user, path or port in it")
    if not re.fullmatch(r"[a-z0-9.\-]+", h):
        raise NetError(f"host {_shown(host)!r} is not a DNS name (letters, digits, dots and hyphens only)")
    labels = h.split(".")
    if any(not LABEL_RE.match(x) for x in labels):
        raise NetError(f"host {_shown(host)!r} is not a valid DNS name")
    try:
        ipaddress.ip_address(h)
        raise NetError("IP addresses are not allowed: use the DNS name")
    except ValueError:
        pass
    last = labels[-1]
    if last.isdigit() or re.fullmatch(r"0x[0-9a-f]*", last) or all(x.isdigit() for x in labels):
        raise NetError("IP addresses are not allowed: use the DNS name")
    if len(labels) < 2:
        raise NetError("host must be a fully qualified name with a dot, such as api.example.com")
    if h in NEVER_NAMES or h.endswith(NEVER_SUFFIXES) or any(h == c or h.endswith("." + c) for c in control_names(cfg)):
        raise NetError("this host can never be granted (loopback, link-local, cloud metadata, a private or control-plane name)")
    return h


def validate_port(port) -> int:
    if isinstance(port, bool) or not isinstance(port, (int, str)):
        raise NetError("port must be a number from 1 to 65535")
    if isinstance(port, str):
        if not re.fullmatch(r"[0-9]{1,5}", port):
            raise NetError("port must be a number from 1 to 65535")
        port = int(port)
    if not 1 <= port <= 65535:
        raise NetError("port must be a number from 1 to 65535")
    return port


def validate_target(host, port, cfg: Config | None = None) -> tuple[str, int]:
    """(host, port) normalised, or NetError. THE one place the never-grant list lives."""
    return validate_host(host, cfg), validate_port(port)


def clean_reason(text) -> str:
    """NET-4: plain text of at most 300 characters: control and format characters removed (newlines and tabs become spaces), secrets masked."""
    s = "" if text is None else str(text)[:4000]
    s = "".join(" " if c in "\r\n\t" else "" if unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp") else c for c in s)
    return " ".join(redact(s).split())[:REASON_MAX]


def split_target(text: str) -> tuple[str, str]:
    """`host:port` -> (host, port) as text; NetError when there is no single colon."""
    t = str(text or "").strip()
    host, sep, port = t.rpartition(":")
    if not sep or not host:
        raise NetError("give host:port, for example api.example.com:443")
    return host, port


def _blocked(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return True
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return any(a in n for n in NEVER_NETS)


def resolve(host: str) -> list[str] | None:
    """The addresses `host` resolves to (3 s limit); None when it does not resolve or the check is off (AIRLOCK_NET_RESOLVE=off)."""
    if os.environ.get("AIRLOCK_NET_RESOLVE", "").lower() in ("off", "0", "no", "false"):
        return None
    out: list[list[str]] = []

    def work():
        try:
            out.append([i[4][0] for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)])
        except OSError:
            pass
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(3.0)
    return out[0] if out else None


def check_resolution(host: str) -> list[str]:
    """Refuse a name that resolves into a never-grant range (a private address behind a public-looking name). Returns the addresses seen
    ([] when the name does not resolve here: the proxy resolves again on every connection and refuses loopback and link-local itself)."""
    ips = resolve(host) or []
    bad = [ip for ip in ips if _blocked(ip)]
    if bad:
        raise NetError("this host resolves to a loopback, link-local or private address and can never be granted")
    return ips


# ------------------------------------------------------------------ files

def _sdir(sid: str) -> Path:
    from . import session
    if not isinstance(sid, str) or not SID_RE.match(sid):
        raise NetError(f"unknown session {_shown(sid)}")
    return session.SESSIONS / sid


def adir(sid: str) -> Path:
    return _sdir(sid) / "access"


def _num(v, default: float = 0.0) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v in (float("inf"), float("-inf")):
        return default
    return float(v)


def _load(path: Path, cfg: Config | None = None, strict: bool = False) -> dict | None:
    """One request file as a clean dict, or None. The file is untrusted: a plain file named `<12 hex>.json` of at most 8 KB, valid JSON,
    the id equal to the name, a known state, and a host and port that pass `validate_target`. `strict` raises NetError saying what is wrong."""
    def bad(why: str):
        if strict:
            raise NetError(f"request file refused: {why}")
        return None
    try:
        if not FILE_RE.match(path.name):
            return bad("bad file name")
        stt = path.lstat()
        if not path.is_file() or path.is_symlink() or stt.st_size > MAX_FILE:
            return bad("not a plain small file")
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        return bad("unreadable")
    if not isinstance(raw, dict) or raw.get("id") != path.stem or raw.get("state") not in STATES:
        return bad("bad id or state")
    try:
        host, port = validate_target(raw.get("host"), raw.get("port"), cfg)
    except NetError as e:
        return bad(str(e))
    by = raw.get("decided_by")
    return {"id": path.stem, "host": host, "port": port, "reason": clean_reason(raw.get("reason")), "state": raw["state"],
            "asked_at": _num(raw.get("asked_at")), "decided_by": redact(re.sub(r"[^\x20-\x7e]", "", str(by))[:64]) if by else "",
            "decided_at": _num(raw.get("decided_at")), "expires_at": _num(raw.get("expires_at")), "ttl": _num(raw.get("ttl"))}


def _save(sid: str, rec: dict) -> None:
    """Atomic: a temp file in the same directory, then a rename (the agent's reader and the controller never see half a file)."""
    d = adir(sid)
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o755)
    tmp = d / f".{rec['id']}.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(rec, sort_keys=True))
    tmp.chmod(0o644)
    os.replace(tmp, d / f"{rec['id']}.json")


def requests(sid: str, cfg: Config | None = None) -> list[dict]:
    """Every valid request of the session, oldest first. Invalid files are ignored."""
    d = adir(sid)
    try:
        names = sorted(n for n in os.listdir(d) if FILE_RE.match(n))[:MAX_FILES]
    except OSError:
        return []
    out = [r for r in (_load(d / n, cfg) for n in names) if r]
    return sorted(out, key=lambda r: (r["asked_at"], r["id"]))


def get(sid: str, rid: str, cfg: Config | None = None, strict: bool = False) -> dict | None:
    if not isinstance(rid, str) or not RID_RE.match(rid):
        if strict:
            raise NetError("unknown request")
        return None
    r = _load(adir(sid) / f"{rid}.json", cfg, strict=strict)
    return r


def _live(r: dict, now: float) -> bool:
    return r["state"] == "granted" and (r["expires_at"] == 0 or r["expires_at"] > now)


def active_grants(sid: str, now: float | None = None) -> list[str]:
    """`host:port` of every unexpired grant of the session (what the dynamic part of the allow file holds)."""
    now = time.time() if now is None else now
    try:
        return sorted({f"{r['host']}:{r['port']}" for r in requests(sid) if _live(r, now)})
    except NetError:
        return []


def timeout_s(cfg: Config | None) -> float:
    v = (getattr(cfg, "fleet", None) or {}).get("net_request_timeout_s")
    return float(v) if isinstance(v, (int, float)) and v > 0 else float(DEFAULT_TIMEOUT_S)


def default_ttl(cfg: Config | None) -> int:
    v = (getattr(cfg, "fleet", None) or {}).get("net_ttl_s")
    return int(v) if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else DEFAULT_TTL_S


def _state(sid: str) -> dict:
    from . import session
    try:
        return session.load_state(sid)
    except (ConfigError, ValueError, OSError):
        raise NetError(f"unknown session {_shown(sid)}") from None


def _file_lines(sid: str) -> set[str]:
    from . import mcpreg
    try:
        return {ln.strip().lower() for ln in (mcpreg.egress_dir(sid) / "allow").read_text().splitlines() if ln.strip()}
    except OSError:
        return set()


def _already_allowed(sid: str, st: dict, target: str) -> bool:
    return target in {a.lower() for a in (st.get("allow") or [])} or target in _file_lines(sid)


def _rewrite(sid: str) -> None:
    """The allow file = the MCP servers' lines (state `allow` minus `allow_base`) plus the live grants, replaced atomically."""
    from . import mcpreg
    st = _state(sid)
    mcp = sorted(set(st.get("allow") or []) - set(st.get("allow_base") or []))
    mcpreg.write_allow(sid, mcp)


# ------------------------------------------------------------------ the agent's side (NET-1, NET-5)

def file_request(sid: str, host, port, reason, cfg: Config | None = None) -> dict:
    """Records a pending request. Grants nothing. Returns {"id", "status"}; raises NetError when the target is refused, already allowed, or
    the session has too many pending requests. A repeat of a pending request returns that request; a target denied in the last 10 minutes
    is answered `denied` with the earlier id and no new item (NET-5)."""
    host, port = validate_target(host, port, cfg)
    reason = clean_reason(reason)
    st = _state(sid)
    if st.get("mode") == "gateway" or not st.get("egress_file"):
        raise NetError("this session cannot ask for network access (it was started before access requests existed: stop it and start it again)")
    if st.get("status") != "running":
        raise NetError(f"session {sid} is not running")
    now = time.time()
    target = f"{host}:{port}"
    with LOCK:
        reqs = requests(sid, cfg)
        for r in reversed(reqs):
            if (r["host"], r["port"]) != (host, port):
                continue
            if r["state"] == "denied" and now - r["decided_at"] < DENY_WINDOW_S:
                return {"id": r["id"], "status": "denied", "host": host, "port": port}
            if r["state"] == "pending" or _live(r, now):
                return {"id": r["id"], "status": AGENT_STATES[r["state"]], "host": host, "port": port}
        if _already_allowed(sid, st, target):
            raise NetError(f"{target} is already allowed")
        if sum(r["state"] == "pending" for r in reqs) >= MAX_PENDING:
            raise NetError(f"too many requests waiting for a decision ({MAX_PENDING}): wait for an answer before asking for more")
        rec = {"id": secrets.token_hex(6), "host": host, "port": port, "reason": reason, "state": "pending", "asked_at": now,
               "decided_by": "", "decided_at": 0, "expires_at": 0, "ttl": 0}
        _save(sid, rec)
    Audit(sid).log("agent", "egress.request", request=rec["id"], host=host, port=port, reason=reason)
    return {"id": rec["id"], "status": "pending", "host": host, "port": port}


def status(sid: str, rid, cfg: Config | None = None) -> dict:
    """The agent's view of a request: pending, granted, denied or expired (a grant past its expiry reads expired before the sweep runs)."""
    r = get(sid, rid, cfg)
    if r is None:
        raise NetError("unknown request")
    st = AGENT_STATES[r["state"]]
    now = time.time()
    if r["state"] == "pending" and now - r["asked_at"] > timeout_s(cfg):
        st = "expired"
    if r["state"] == "granted" and not _live(r, now):
        st = "expired"
    out = {"id": r["id"], "status": st, "host": r["host"], "port": r["port"]}
    if st == "granted" and r["expires_at"]:
        out["expires_in_s"] = int(r["expires_at"] - now)
    return out


# ------------------------------------------------------------------ the person's side (NET-2, NET-3, NET-5)

def _expire(sid: str, r: dict, now: float, why: str) -> None:
    r["state"] = "expired"
    _save(sid, r)
    Audit(sid).log("controller", "egress.expired", request=r["id"], host=r["host"], port=r["port"], was=why, user="timeout")


def decide(cfg: Config | None, sid: str, rid: str, decision: str, user: str, ttl: int | None = None) -> dict:
    """Approve (`approved`) or reject (`rejected`) a pending request as `user`, who needs the `net` action on the session (owner or operator).
    The target is validated again, and a name that resolves into a private range is refused. Approving appends the target to the allow file
    with the expiry `ttl` seconds (None = the default, 0 = until the session stops); both outcomes are audited with the user."""
    from . import fleet
    user = (user or "").strip()
    if not user:
        raise NetError("a user is needed to decide")
    if decision not in ("approved", "rejected"):
        raise NetError("a network request is approved or rejected")
    st = fleet.require(cfg, user, "net", sid)
    with LOCK:
        r = get(sid, rid, cfg, strict=True)
        if r is None:
            raise NetError("unknown request")
        now = time.time()
        if r["state"] == "pending" and now - r["asked_at"] > timeout_s(cfg):
            _expire(sid, r, now, "pending")
            raise NetError("already expired")
        if r["state"] != "pending":
            raise NetError(f"already {AGENT_STATES[r['state']]}")
        validate_target(r["host"], r["port"], cfg)
        if decision == "rejected":
            r.update(state="denied", decided_by=user, decided_at=now)
            _save(sid, r)
            Audit(sid).log(user, "egress.deny", user=user, request=r["id"], host=r["host"], port=r["port"], reason=r["reason"])
            return {"id": r["id"], "state": "denied", "host": r["host"], "port": r["port"], "user": user}
        if st.get("status") != "running":
            raise NetError(f"session {sid} is not running")
        ttl = default_ttl(cfg) if ttl is None else _ttl(ttl)
        check_resolution(r["host"])
        if _already_allowed(sid, st, f"{r['host']}:{r['port']}"):
            raise NetError(f"{r['host']}:{r['port']} is already allowed")
        before = dict(r)
        r.update(state="granted", decided_by=user, decided_at=now, ttl=ttl, expires_at=(now + ttl) if ttl else 0)
        _save(sid, r)
        try:
            _rewrite(sid)
        except Exception:
            _save(sid, before)
            raise
        Audit(sid).log(user, "egress.grant", user=user, request=r["id"], host=r["host"], port=r["port"], reason=r["reason"], ttl=ttl,
                       expires_at=r["expires_at"] or None)
        return {"id": r["id"], "state": "granted", "host": r["host"], "port": r["port"], "ttl": ttl, "user": user}


def _ttl(v) -> int:
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        raise NetError("ttl must be a number of seconds (0 = until the session stops)")
    try:
        n = int(v)
    except ValueError:
        raise NetError("ttl must be a number of seconds (0 = until the session stops)") from None
    if not 0 <= n <= MAX_TTL_S:
        raise NetError(f"ttl must be from 0 to {MAX_TTL_S} seconds (0 = until the session stops)")
    return n


def add(cfg: Config | None, sid: str, target: str, user: str, ttl: int | None = None) -> dict:
    """NET-9: an operator (or owner) adds a grant without a request: same validation, same audit as an approval."""
    from . import fleet
    host, port = split_target(target)
    host, port = validate_target(host, port, cfg)
    user = (user or "").strip()
    if not user:
        raise NetError("a user is needed to add a grant")
    st = fleet.require(cfg, user, "net", sid)
    if st.get("status") != "running":
        raise NetError(f"session {sid} is not running")
    if not st.get("egress_file"):
        raise NetError("this session was started before access requests existed: stop it and start it again")
    ttl = default_ttl(cfg) if ttl is None else _ttl(ttl)
    check_resolution(host)
    now = time.time()
    with LOCK:
        if _already_allowed(sid, st, f"{host}:{port}"):
            raise NetError(f"{host}:{port} is already allowed")
        rec = {"id": secrets.token_hex(6), "host": host, "port": port, "reason": f"added by {user}", "state": "granted", "asked_at": now,
               "decided_by": user, "decided_at": now, "expires_at": (now + ttl) if ttl else 0, "ttl": ttl}
        _save(sid, rec)
        try:
            _rewrite(sid)
        except Exception:
            (adir(sid) / f"{rec['id']}.json").unlink(missing_ok=True)
            raise
    Audit(sid).log(user, "egress.grant", user=user, request=rec["id"], host=host, port=port, reason=rec["reason"], ttl=ttl,
                   expires_at=rec["expires_at"] or None, direct=True)
    return {"id": rec["id"], "state": "granted", "host": host, "port": port, "ttl": ttl, "user": user}


def pending(sid: str, cfg: Config | None = None) -> list[dict]:
    """Pending requests that have not timed out (what the inbox shows)."""
    now = time.time()
    return [r for r in requests(sid, cfg) if r["state"] == "pending" and now - r["asked_at"] <= timeout_s(cfg)]


def find(cfg: Config | None, user: str, ref: str) -> tuple[str, dict]:
    """(session id, request) for `ref` = `<request id>` or `<session id>/<request id>`, among the sessions `user` may see."""
    from . import fleet, session
    sref, _, rid = str(ref).rpartition("/")
    hits = []
    for st in fleet.visible(cfg, user, session.list_sessions()):
        if sref and st["id"] != sref:
            continue
        r = get(st["id"], rid, cfg)
        if r:
            hits.append((st["id"], r))
    if len(hits) != 1:
        raise NetError("unknown request" if not hits else "that request id is in more than one session: use SESSION/REQUEST")
    return hits[0]


# ------------------------------------------------------------------ revoke and sweep (NET-3, NET-6, NET-7)

def revoke(sid: str, reason: str = "stop", user: str = "") -> list[str]:
    """NET-7: remove the session's grants from the allow file (MCP lines stay: they have their own revoke), mark granted requests revoked
    and pending ones expired. Audited once as `egress.revoke`; a second call finds nothing and audits nothing. Returns the targets dropped."""
    from . import session
    with LOCK:
        try:
            recs = requests(sid)
        except NetError:
            return []
        granted = [r for r in recs if r["state"] == "granted"]
        wait = [r for r in recs if r["state"] == "pending"]
        if not granted and not wait:
            return []
        for r in granted:
            r["state"] = "revoked"
            _save(sid, r)
        for r in wait:
            r["state"] = "expired"
            _save(sid, r)
        try:
            _rewrite(sid)
        except (OSError, NetError):
            pass
    hosts = sorted({f"{r['host']}:{r['port']}" for r in granted})
    Audit(sid).log("controller", "egress.revoke", user=user or session.audit_user(), reason=reason, hosts=hosts, pending_dropped=len(wait))
    return hosts


_last = {"sweep": 0.0}
_denied_at: dict[str, float] = {}
TARGET_RE = re.compile(r"^[a-z0-9._\-\[\]:]{1,100}$")
DENIED_REASONS = {"not-allowed", "resolves-blocked-range"}


def _ingest_denied(sid: str, now: float) -> int:
    """NET-6: turn new counts in the proxy's bounded denied log into `egress.denied` events (folded: one event per target with the number of
    new refusals). The log is data written by a container the agent talks to: size-capped reads, every field validated."""
    f = _sdir(sid) / "egress-log" / "denied"
    try:
        stt = f.lstat()
        if f.is_symlink() or not f.is_file():
            return 0
        with f.open("rb") as fh:
            raw = fh.read(DENIED_READ_MAX).decode("utf-8", "replace")
    except OSError:
        return 0
    del stt
    cur_f = _sdir(sid) / "netaccess.json"
    try:
        seen = json.loads(cur_f.read_text()).get("denied", {})
        seen = seen if isinstance(seen, dict) else {}
    except (OSError, ValueError, AttributeError):
        seen = {}
    rows = {}
    for ln in raw.splitlines()[:1000]:
        try:
            o = json.loads(ln[:600])
            t, c = o["target"], o["count"]
        except (ValueError, KeyError, TypeError):
            continue
        if not isinstance(t, str) or not TARGET_RE.match(t) or isinstance(c, bool) or not isinstance(c, int) or not 1 <= c <= 10**9:
            continue
        rows[t] = {"count": c, "ts": _num(o.get("ts")), "reason": o.get("reason") if o.get("reason") in DENIED_REASONS else "not-allowed"}
    fresh = []
    for t, o in rows.items():
        prev = seen.get(t, 0) if isinstance(seen.get(t, 0), int) else 0
        delta = o["count"] - prev if o["count"] >= prev else o["count"]       # the proxy restarted: its counts began again
        if delta > 0:
            fresh.append((o["ts"], t, delta, o))
    n = 0
    for ts, t, delta, o in sorted(fresh, reverse=True)[:DENIED_EVENTS_PER_INGEST]:
        host, _, port = t.rpartition(":")
        Audit(sid).log("egress", "egress.denied", host=host or t, port=int(port) if port.isdigit() else None, count=delta, total=o["count"],
                       reason=o["reason"], last=ts or None)
        seen[t] = o["count"]
        n += 1
    if n:
        keep = dict(list(seen.items())[-500:])
        tmp = cur_f.with_name("netaccess.json.tmp")
        tmp.write_text(json.dumps({"denied": keep}))
        os.replace(tmp, cur_f)
    return n


def sweep(cfg: Config | None = None, *, force: bool = False, only: str | None = None) -> dict:
    """Run on inbox and fleet collection and on `airlock access list`: expire requests nobody decided, expire grants past their time (the
    allow file is rewritten, the proxy needs no restart), turn the proxy's denied log into audit events, prune old request files.
    Throttled to once a second unless `force`. Never raises."""
    from . import session
    now = time.time()
    out = {"expired_pending": 0, "expired_grants": 0, "denied_events": 0}
    if not force and now - _last["sweep"] < SWEEP_INTERVAL_S:
        return out
    _last["sweep"] = now
    try:
        names = [only] if only else sorted(os.listdir(session.SESSIONS))
    except OSError:
        return out
    to = timeout_s(cfg)
    for sid in names:
        try:
            if not SID_RE.match(sid):
                continue
            d = session.SESSIONS / sid
            if not (d / "access").is_dir() and not (d / "egress-log" / "denied").exists():
                continue
            with LOCK:
                changed = False
                recs = requests(sid, cfg)
                for r in recs:
                    if r["state"] == "pending" and now - r["asked_at"] > to:
                        _expire(sid, r, now, "pending")
                        out["expired_pending"] += 1
                    elif r["state"] == "granted" and r["expires_at"] and now >= r["expires_at"]:
                        _expire(sid, r, now, "granted")
                        out["expired_grants"] += 1
                        changed = True
                if changed:
                    try:
                        _rewrite(sid)
                    except (OSError, NetError):
                        pass
                done = [r for r in requests(sid, cfg) if r["state"] in ("denied", "expired", "revoked")]
                for r in done[:-KEEP_FINISHED]:
                    (adir(sid) / f"{r['id']}.json").unlink(missing_ok=True)
                if force or now - _denied_at.get(sid, 0.0) >= DENIED_INTERVAL_S:
                    _denied_at[sid] = now
                    out["denied_events"] += _ingest_denied(sid, now)
        except Exception:      # noqa: BLE001 - one damaged session must not stop the rest
            continue
    return out


# ------------------------------------------------------------------ for the inbox and the CLI

def instructions() -> str:
    return ("\n## Network access\n\nOutbound connections are denied unless the host is on a list. A refused connection answers 403 and names "
            "`request_access`. To ask for a host, call the MCP tool `request_access` {host, port, reason}: it only files a request and returns "
            "an id at once. A person decides; poll `access_status` {id} (pending, granted, denied or expired) and retry the connection when it "
            "says granted. Give one DNS name and a port, no IP address, wildcard or URL, and a short plain-text reason without secrets. "
            "Hosts on private or local networks are never granted.\n")


def snapshot(cfg: Config | None, user: str, sid: str | None = None) -> list[dict]:
    """Requests of the sessions `user` may see (`sid` narrows to one), newest last, for `airlock access list`. Runs the sweep first."""
    from . import fleet, session
    sweep(cfg, force=True)
    now = time.time()
    out = []
    for st in fleet.visible(cfg, user, session.list_sessions()):
        if sid and st["id"] != sid:
            continue
        for r in requests(st["id"], cfg):
            state = AGENT_STATES[r["state"]]
            if r["state"] == "granted" and not _live(r, now):
                state = "expired"
            out.append({"session": st["id"], "owner": redact(str(st.get("owner") or "")), **{k: r[k] for k in (
                "id", "host", "port", "reason", "asked_at", "decided_by", "decided_at", "expires_at")}, "state": state,
                "can_decide": fleet.can(user, "net", st, cfg)})
    return out


# ------------------------------------------------------------------ the MCP tools (host process, no credentials)

SCHEMAS = {
    "request_access": {"type": "object", "additionalProperties": False, "required": ["host", "port", "reason"], "properties": {
        "host": {"type": "string", "description": "One DNS name such as api.example.com (no IP address, wildcard, scheme or path)."},
        "port": {"type": "integer", "description": "TCP port, 1 to 65535 (443 for https)."},
        "reason": {"type": "string", "description": "Why the session needs it: plain text, at most 300 characters, no secrets."}}},
    "access_status": {"type": "object", "additionalProperties": False, "required": ["id"], "properties": {
        "id": {"type": "string", "description": "The id request_access returned."}}},
}


@dataclass
class Tool:
    name: str
    description: str
    schema: dict


class NetTool:
    """The `request_access` and `access_status` tools of one session. Holds no credential and grants nothing: it writes request files and
    reads their state."""

    def __init__(self, sid: str, audit, cfg: Config | None = None):
        self.sid, self.audit, self.cfg = sid, audit, cfg

    def list_tools(self) -> list[Tool]:
        return [Tool("request_access", "Ask a person to allow this session to connect to one host and port. Only files a request: nothing "
                     "is allowed until the owner or an operator approves it. Returns the request id and status pending at once.",
                     SCHEMAS["request_access"]),
                Tool("access_status", "The state of a request: pending, granted, denied or expired.", SCHEMAS["access_status"])]

    def call(self, name: str, args: dict | None = None) -> dict:
        args = args or {}
        try:
            if name not in SCHEMAS:
                raise NetError(f"unknown tool {name}")
            bad = set(args) - set(SCHEMAS[name]["properties"])
            if bad:
                raise NetError(f"unknown argument(s): {', '.join(sorted(_shown(b) for b in bad))}")
            missing = [k for k in SCHEMAS[name]["required"] if k not in args]
            if missing:
                raise NetError(f"missing argument(s): {', '.join(missing)}")
            out = (file_request(self.sid, args["host"], args["port"], args["reason"], self.cfg) if name == "request_access"
                   else status(self.sid, args["id"], self.cfg))
        except ConfigError as e:
            return {"ok": False, "error": redact(str(e))}
        if name == "request_access":
            out["message"] = {"pending": "Filed. Nothing is allowed yet: a person must approve it. Poll access_status with this id.",
                              "denied": "Refused recently: not filed again.", "granted": "Already granted."}.get(out["status"], "")
        return {"ok": True, "result": json.dumps(out)}


class Tools:
    """Several tool providers behind one MCP server (the git tool and the access tools)."""

    def __init__(self, parts: list, audit):
        self.parts, self.audit = parts, audit

    def list_tools(self):
        return [t for p in self.parts for t in p.list_tools()]

    def call(self, name: str, args: dict | None = None) -> dict:
        for p in self.parts:
            if any(t.name == name for t in p.list_tools()):
                return p.call(name, args)
        return {"ok": False, "error": f"unknown tool {name}"}
