"""Fleet state model (docs/fleet/FLEET_SRS.md FLT-1..7, 11, LIF-11): one place that says what state each session is in, and why.

State derivation order (first match wins):
  1. status stopped / error / needs_cleanup / stopping, or the agent container is gone  -> `stopped`
  2. a fresh hook state file `<session dir>/agent-state.json`                        -> working | idle | blocked, source `hook`
  3. pending approvals in the session's gateway inbox                                -> `blocked`, source `gateway`
  4. heuristic from container CPU and the last audit event                           -> working | idle, source `heuristic`
`done` is a transition, not a source: a session that was `working` and is now `idle` is `done` until `mark_seen(user)`.

`collect()` works from the state files plus one `docker inspect` and one `docker stats` call (`session.session_stats`), so a
restarted controller finds every session again (LIF-11). It writes one small file per session (`fleet-state.json`) only when
the state changed, to remember the previous state across restarts."""
from __future__ import annotations

import contextvars
import json
import re
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from . import audit as audit_mod
from . import session
from .config import FLEET_VISIBILITIES, USER_RE, Config, ConfigError, redact
from .gateway import list_approvals

STATES = ("blocked", "working", "done", "idle", "stopped")
HOOK_FILE = "agent-state.json"
FLEET_FILE = "fleet-state.json"
HOOK_MAX_AGE_S = 600           # an older hook report is ignored (the agent may have died without writing "idle")
STUCK_AFTER_S = 900            # default for fleet.stuck_after_s
HEURISTIC_CPU = 5.0            # percent of one core; at or above it the agent is taken to be working
HEURISTIC_ACTIVE_S = 30        # a last audit event younger than this counts as working
START_STALE_S = 600            # a session "starting" for longer than this never finished starting
GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\- ]{0,63}$")
DEAD_STATUS = ("stopped", "error", "needs_cleanup", "stopping")


@dataclass
class SessionRow:
    id: str
    mode: str                      # sandbox | gateway
    status: str                    # the raw status of the session record
    state: str                     # one of STATES
    state_source: str              # hook | gateway | heuristic | status
    reason: str                    # human-readable why
    since: float | None = None     # when the underlying state last changed
    unseen: bool = False           # done and not yet seen by the asking user
    flags: list[str] = field(default_factory=list)    # stuck, detached, error
    owner: str = ""
    group: str = ""
    template: str = ""
    parent: str | None = None
    name: str = ""
    nodes: list[str] = field(default_factory=list)    # sandbox: nodes; gateway: the environment
    task: str = ""
    harness: str = "claude"
    mcp: list[str] = field(default_factory=list)
    budget: float | None = None
    spend: float | None = None     # None means n/a (the harness reports no cost)
    ctx: float | None = None       # context used, percent; None means n/a
    visibility: str = ""           # private | team | everyone (the session's own, else fleet.default_visibility)
    paused: bool = False           # a peer asked this session to pause after a collision (CHG-2); a flag only, nothing is stopped
    overlaps: list[dict] = field(default_factory=list)   # CHG-2: [{"file", "repo", "peer", "label"}]; `peer` is "" when the user may not see it

    def to_json(self) -> dict:
        return asdict(self)


# ------------------------------------------------------------------ pure derivation

def heuristic(cpu: float | None, last_event_age: float | None) -> tuple[str, str]:
    """working or idle from container CPU (percent) and the age (s) of the last audit event. Never `blocked` (FLT-4)."""
    if cpu is not None and cpu >= HEURISTIC_CPU:
        return "working", f"container CPU {cpu:.0f}%"
    if last_event_age is not None and last_event_age < HEURISTIC_ACTIVE_S:
        return "working", f"audit event {last_event_age:.0f}s ago"
    return "idle", "no CPU use and no recent audit event"


def read_hook(d: Path, now: float) -> dict | None:
    """The hook-reported state, or None when the file is missing, corrupt, malformed or older than 10 minutes."""
    try:
        h = json.loads((d / HOOK_FILE).read_text())
        ts = h["ts"]
        if h["state"] not in ("working", "idle", "blocked") or isinstance(ts, bool) or not isinstance(ts, (int, float)):
            return None
        if now - ts > HOOK_MAX_AGE_S:
            return None
        return {"state": h["state"], "ts": float(ts), "detail": str(h.get("detail") or "")[:200]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def last_audit_ts(sid: str) -> float | None:
    """Time of the newest audit record of the session (reads only the end of the file)."""
    p = audit_mod.HOME / "audit" / f"{sid}.jsonl"
    try:
        with p.open("rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 8192))
            lines = f.read().decode(errors="replace").splitlines()
        for ln in reversed(lines):
            try:
                return float(json.loads(ln)["ts"])
            except (ValueError, KeyError, TypeError):
                continue                      # a cut first line or a damaged one
        return p.stat().st_mtime
    except OSError:
        return None


def _cpu(s: str | None) -> float | None:
    try:
        return float(str(s).strip().rstrip("%"))
    except ValueError:
        return None


def stuck_after_s(cfg: Config | None) -> float:
    v = ((getattr(cfg, "fleet", None) or {}).get("stuck_after_s"))
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else float(STUCK_AFTER_S)


def tmux_clients(sid: str) -> int | None:
    """Number of clients attached to the session's tmux terminal (`tmux list-clients -t main`); None when that cannot be told
    (no tmux in the image, no terminal started yet, docker failed)."""
    try:
        p = session.docker("exec", f"air-agent-{sid}", "tmux", "list-clients", "-t", session.TMUX_SESSION, check=False, timeout=15.0)
    except Exception:                         # noqa: BLE001 - docker missing: unknown, not detached
        return None
    if p.returncode:
        return None
    return sum(1 for ln in (p.stdout or "").splitlines() if ln.strip())


def detached(sid: str) -> bool:
    """FLT-7: a live agent container whose tmux terminal has no attached client. It keeps running and can be reattached.
    Unknown (no tmux) is not detached. One `docker exec` per call: ask only for the sessions shown."""
    return tmux_clients(sid) == 0


# ------------------------------------------------------------------ users, roles, visibility (GOV-1, GOV-2)
#
# Matrix (docs/fleet/FLEET_SRS.md GOV-1; SPEC.md "Roles and visibility"). Roles are per session:
#   owner     the user who started the session          every action on it
#   operator  listed in fleet.users as operator         every action on every session
#   viewer    listed in fleet.users as viewer           see and peek a session whose visibility is team or everyone
#   stranger  anyone else                               see and peek a session whose visibility is everyone
# `private` sessions are visible to the owner and the operators only. Actions: see peek send stop kill decide rename mcp net admin
# (`mcp`: connect or disconnect an MCP server of a running session, owner and operators like `stop`; `net`: approve or reject a network
# access request of a session (NET-5), owner and operators only, a viewer sees the request but not the buttons).
# `admin` is not about one session: it is the right to edit nodes, environments, source folders and other shared settings. Operators
# only (an owner of a session is not an admin); `row` is ignored for it.
# Without a `fleet.users`, `fleet.user_header` or `fleet.default_visibility` the console is single-user and everything is allowed.

CFG: contextvars.ContextVar = contextvars.ContextVar("airlock_request_config", default=None)   # the Config of the web request, if any
ACTIONS = ("see", "peek", "send", "stop", "kill", "decide", "rename", "mcp", "net", "admin")
ANONYMOUS = "?"                 # a header value that is not a user name: acts as a stranger, never as the controller's own user
START_LOCK = threading.Lock()   # makes "check the limits, then record the new session" one step (parallel starts in the UI)


class AccessError(ConfigError):
    """A refused action. `status` is 404 when the user may not even see the session (never says it exists), else 403."""

    def __init__(self, msg: str, status: int):
        super().__init__(msg)
        self.status = status


def acting() -> str:
    """The user of the current web request (set by the UI middleware), else the controller's own user ($AIRLOCK_USER or the OS user)."""
    return session.ACTING.get() or session.current_user()


def acting_user(request, cfg: Config | None = None) -> str:
    """GOV-2: the user behind a request. The header named by `fleet.user_header` is trusted ONLY when that key is configured (it
    must come from a reverse proxy that sets it and strips it from clients); a missing header falls back to the controller's own
    user, a malformed one acts as a stranger (ANONYMOUS). Without the key every header is ignored. `request` may be None (CLI)."""
    name = (getattr(cfg, "fleet", None) or {}).get("user_header")
    if name and request is not None:
        v = (request.headers.get(name) or "").strip()
        if v:
            return v if USER_RE.match(v) else ANONYMOUS
    return session.current_user()


def _policy(cfg) -> dict:
    return getattr(cfg, "fleet", None) or {}


def restricted(cfg) -> bool:
    """True once the config asks for roles, visibility or a trusted user header. Otherwise single-user: everything is allowed."""
    p = _policy(cfg)
    return bool(p.get("users") or p.get("user_header") or "default_visibility" in p)


def default_visibility(cfg) -> str:
    return _policy(cfg).get("default_visibility") or "private"


def role_of(cfg, user: str, owner: str) -> str:
    """owner | operator | viewer | stranger, for `user` on a session owned by `owner`."""
    if user == owner:
        return "owner"
    return _policy(cfg).get("users", {}).get(user, "stranger")


def _field(row, key: str) -> str:
    v = row.get(key) if isinstance(row, dict) else getattr(row, key, "")
    return str(v or "")


def can(user: str, action: str, row, cfg: Config | None = None) -> bool:
    """May `user` do `action` on the session `row` (a SessionRow or a session state dict)? See the matrix above."""
    if action not in ACTIONS:
        raise ValueError(f"unknown action {action!r}")
    if not restricted(cfg):
        return True
    if action == "admin":
        return is_operator(user, cfg)
    role = role_of(cfg, user, _field(row, "owner") or session.current_user())
    if role in ("owner", "operator"):
        return True
    vis = _field(row, "visibility")
    vis = vis if vis in FLEET_VISIBILITIES else default_visibility(cfg)
    sees = vis == "everyone" or (vis == "team" and role == "viewer")
    return sees and action in ("see", "peek")


def can_start(user: str, cfg: Config | None = None) -> bool:
    """Viewers (and a malformed proxy header) may not start sessions; everyone else may and then owns what they start."""
    if not restricted(cfg):
        return True
    return user != ANONYMOUS and _policy(cfg).get("users", {}).get(user) != "viewer"


def is_operator(user: str, cfg: Config | None = None) -> bool:
    return not restricted(cfg) or _policy(cfg).get("users", {}).get(user) == "operator"


def require(cfg: Config | None, user: str, action: str, sid_or_state) -> dict:
    """The state dict of the session if `user` may `action` it. Else AccessError: 404 "unknown session" when the user may not see it
    (or it does not exist: the same answer, so nothing is revealed), 403 with the role and the action otherwise."""
    st = sid_or_state
    if not isinstance(st, dict):
        sid = str(st)
        try:
            st = session.load_state(sid) if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}", sid) else None
        except (ConfigError, ValueError, OSError):
            st = None
        if st is None:
            raise AccessError(f"unknown session {sid}", 404)
    sid = st.get("id", "?")
    if not can(user, "see", st, cfg):
        raise AccessError(f"unknown session {sid}", 404)
    if not can(user, action, st, cfg):
        role = role_of(cfg, user, str(st.get("owner") or session.current_user()))
        raise AccessError(f"{user} ({role}) may not {action} session {sid}", 403)
    return st


def visible(cfg: Config | None, user: str, states: list[dict]) -> list[dict]:
    """The session state dicts `user` may see."""
    return [s for s in states if can(user, "see", s, cfg)]


# ------------------------------------------------------------------ limits (LIF-7, NOD-4)

def _owner(st: dict) -> str:
    return str(st.get("owner") or session.current_user())


def _targets(st: dict) -> list[str]:
    return list(st.get("nodes") or []) or ([st["environment"]] if st.get("environment") else [])


def _holding(now: float) -> list[dict]:
    """Sessions that use a slot: running, or starting and not stale."""
    return [s for s in session.list_sessions() if s.get("status") == "running"
            or (s.get("status") == "starting" and now - s.get("started_at", now) <= START_STALE_S)]


def user_limit(cfg: Config | None, user: str) -> tuple[int | None, str]:
    p = _policy(cfg)
    if user in (p.get("quotas") or {}):
        return p["quotas"][user], f"fleet.quotas.{user}"
    if p.get("max_sessions_per_user"):
        return p["max_sessions_per_user"], "fleet.max_sessions_per_user"
    return None, ""


def _holders(cfg, user: str, held: list[dict]) -> str:
    """"id (owner)" per session the user may see; the others are only counted (a hidden session is never named)."""
    seen = [s for s in held if can(user, "see", s, cfg)]
    parts = [f"{s['id']} ({_owner(s)})" for s in seen]
    hidden = len(held) - len(seen)
    if hidden:
        parts.append(f"{hidden} session{'s' if hidden != 1 else ''} of other users")
    return ", ".join(parts)


def check_start(cfg: Config | None, user: str, targets: list[str]) -> None:
    """LIF-7: refuse a start when `user` is at their concurrent limit or a target node (or gateway environment) has no free slot.
    Counts running and starting sessions. The message names the limit and the holders (session id and owner). Call it holding
    START_LOCK and record the new session before releasing it."""
    if not can_start(user, cfg):
        raise ConfigError(f"{user} may not start sessions (role viewer)")
    held = _holding(time.time())
    limit, source = user_limit(cfg, user)
    mine = [s for s in held if _owner(s) == user]
    if limit is not None and len(mine) >= limit:
        raise ConfigError(f"limit reached: {user} may have {limit} session{'s' if limit != 1 else ''} at once ({source}); "
                          f"held by {_holders(cfg, user, mine)}. Stop one first")
    slots = _policy(cfg).get("node_slots") or {}
    for t in targets:
        used = [s for s in held if t in _targets(s)]
        if t in slots and len(used) >= slots[t]:
            raise ConfigError(f"limit reached: {t} has {slots[t]} slot{'s' if slots[t] != 1 else ''} (fleet.node_slots.{t}), "
                              f"all taken; held by {_holders(cfg, user, used)}")


# ------------------------------------------------------------------ per-session files

def _fs_path(sid: str) -> Path:
    return session.SESSIONS / sid / FLEET_FILE


def _load_fs(sid: str) -> dict:
    try:
        v = json.loads(_fs_path(sid).read_text())
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_fs(sid: str, v: dict) -> None:
    try:
        _fs_path(sid).write_text(json.dumps(v))
    except OSError:
        pass                                 # the record is an optimisation of the view, never a reason to fail


def mark_seen(sid: str, user: str) -> None:
    """FLT-5: `user` has seen the session, so a `done` state shows as `idle` for that user (per-user, kept in session.json)."""
    user = (user or "").strip()
    if not user:
        raise ConfigError("a user is needed to mark a session seen")
    st = session.load_state(sid)
    st.setdefault("seen", {})[user] = time.time()
    session.save_state(st)


def set_paused(sid: str, paused: bool, user: str, by: str = "", reason: str = "") -> None:
    """CHG-2: set (or clear) the `paused` flag of a session. It is advice shown on the row and in the owner's inbox; nothing is stopped,
    removed or typed into the session."""
    st = session.load_state(sid)
    if paused:
        st.update(paused=True, paused_by=user, paused_at=time.time(), paused_for=by, paused_reason=redact(reason)[:300])
    else:
        for k in ("paused", "paused_by", "paused_at", "paused_for", "paused_reason"):
            st.pop(k, None)
    session.save_state(st)


def set_group(sid: str, group: str) -> None:
    """FLT-11: a group is created by naming it; blank clears it."""
    group = (group or "").strip()
    if group and not GROUP_RE.match(group):
        raise ConfigError("group: 1 to 64 letters, digits, space, dot, dash or underscore")
    st = session.load_state(sid)
    if group:
        st["group"] = group
    else:
        st.pop("group", None)
    session.save_state(st)


# ------------------------------------------------------------------ collection

def _row(st: dict, *, now: float, user: str, stats: dict | None, stuck_after: float, check_detached: bool = False, nonblocking: bool = False) -> SessionRow:
    sid, status, mode = st["id"], st.get("status", ""), st.get("mode", "sandbox")
    d = session.SESSIONS / sid
    s = (stats or {}).get(sid)
    hook = None
    raw, source, reason = "", "status", ""
    if status in DEAD_STATUS:
        raw, reason = "stopped", {"needs_cleanup": "cleanup pending on a node", "stopping": "stopping"}.get(status, status)
    elif status == "starting":
        if now - st.get("started_at", now) > START_STALE_S:
            raw, reason = "stopped", "start did not finish"
        else:
            raw, source, reason = "working", "status", "starting"
    elif stats is not None and not (s or {}).get("running"):
        raw, reason = "stopped", "agent container is gone"
    if raw == "stopped" and st.get("slept_at"):
        reason = "asleep after idling; the workspace is kept"
    if not raw:
        hook = read_hook(d, now)
        approvals = list_approvals(d / "inbox")
        if hook:
            raw, source, reason = hook["state"], "hook", hook["detail"] or f"reported by the agent hook ({hook['state']})"
        elif approvals:
            more = f" (+{len(approvals) - 1} more)" if len(approvals) > 1 else ""
            raw, source, reason = "blocked", "gateway", f"waiting for approval: {approvals[0].get('tool', '?')}{more}"
        else:
            ev = last_audit_ts(sid)
            raw, reason = heuristic(_cpu((s or {}).get("cpu")), None if ev is None else now - ev)
            source = "heuristic"
    prev = _load_fs(sid)
    since = prev.get("since") if prev.get("raw") == raw else None
    if since is None:
        since = st.get("ended_at") if raw == "stopped" and st.get("ended_at") else now
    done_at = prev.get("done_at")
    if raw != "idle":
        done_at = None
    elif prev.get("raw") == "working" and prev.get("source") != "status":
        done_at = now                        # working -> idle is "done" until someone looks; "starting" is not work (source "status")
    if (prev.get("raw"), prev.get("since"), prev.get("done_at"), prev.get("source")) != (raw, since, done_at, source):
        _save_fs(sid, {"raw": raw, "since": since, "done_at": done_at, "source": source})
    state, unseen = raw, False
    if raw == "idle" and done_at and (st.get("seen") or {}).get(user, 0) < done_at:
        state, unseen, reason = "done", True, "finished and not seen yet"
    flags = []
    if raw == "working" and status == "running":
        last = max([t for t in ((hook or {}).get("ts"), last_audit_ts(sid)) if t] or [st.get("started_at") or now])
        if now - last > stuck_after:
            flags.append("stuck")
            reason += f"; stuck: no output or audit event for {int(now - last)}s"
    if check_detached and status == "running" and raw != "stopped" and (s or {}).get("running") \
            and (detached_cached(sid) if nonblocking else detached(sid)):
        flags.append("detached")
    if st.get("paused"):
        flags.append("paused")
    nodes = list(st.get("nodes") or []) or ([st["environment"]] if st.get("environment") else [])
    num = lambda v: float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None   # noqa: E731
    return SessionRow(
        id=sid, mode=mode, status=status, state=state, state_source=source, reason=redact(reason), since=since, unseen=unseen,
        flags=flags, owner=redact(str(st.get("owner") or session.current_user())), group=redact(str(st.get("group") or "")),
        template=redact(str(st.get("template") or "")), parent=st.get("parent") or None, name=redact(str(st.get("name") or "")),
        nodes=[redact(str(n)) for n in nodes], task=redact(str(st.get("task") or "")), harness=redact(str(st.get("harness") or "claude")),
        mcp=[redact(str(m)) for m in (st.get("mcp") or [])], budget=num(st.get("budget_usd")), spend=num(st.get("spend_usd")),
        ctx=num(st.get("ctx")), visibility=st.get("visibility") if st.get("visibility") in FLEET_VISIBILITIES else "",
        paused=bool(st.get("paused")))


CACHE_TTL = 2.0                 # NFR-6: the whole `collect` result is reused for 2 s by pages and the nav badge (cached=True)
_cache: dict[tuple, tuple[float, list]] = {}
_cache_lock = threading.Lock()


def invalidate() -> None:
    """Drop every cached `collect` result. Called by every state-changing action (start, stop, kill, wake, decide, send, seen, group)."""
    with _cache_lock:
        _cache.clear()
    session.invalidate_stats()


def _cache_key(cfg, user: str, detached: bool, mode: str | None, overlaps: bool = False) -> tuple:
    return (user, bool(detached), mode or "", bool(overlaps), str(session.SESSIONS), json.dumps(getattr(cfg, "fleet", None) or {}, sort_keys=True, default=str))


_bg: dict[tuple, tuple[float, object]] = {}
_bg_inflight: set[tuple] = set()
_bg_threads: list[threading.Thread] = []
BG_TTL = 8.0                    # a background sample (detached, changes) is reused this long, then refreshed behind the request


def swr(key: tuple, compute, ttl: float = BG_TTL):
    """Stale-while-revalidate for per-session docker work that a page render must never wait for: returns the last sample at once
    (None when there is none yet) and, when it is older than `ttl`, refreshes it in a daemon thread (one at a time per key)."""
    with _cache_lock:
        hit = _bg.get(key)
        fresh = hit is not None and time.time() - hit[0] < ttl
        start = not fresh and key not in _bg_inflight
        if start:
            _bg_inflight.add(key)

    def run():
        val = hit[1] if hit else None
        try:
            val = compute()
        except Exception:                     # noqa: BLE001 - keep the old sample, try again after the ttl
            pass
        finally:
            with _cache_lock:
                _bg[key] = (time.time(), val)
                _bg_inflight.discard(key)
    if start:
        t = threading.Thread(target=run, daemon=True, name="fleet-swr")
        with _cache_lock:
            _bg_threads[:] = [x for x in _bg_threads if x.is_alive()] + [t]
        t.start()
    return hit[1] if hit else None


def bg_wait(timeout: float = 10.0) -> None:
    """Wait for running background refreshes (tests)."""
    for t in list(_bg_threads):
        t.join(timeout)


def bg_clear() -> None:
    bg_wait()
    with _cache_lock:
        _bg.clear()


def detached_cached(sid: str) -> bool:
    """`detached(sid)` from the last background sample: False until one exists (the refresh is started, the next render has it)."""
    return bool(swr(("detached", sid), lambda: detached(sid)))


def collect(cfg: Config | None = None, user: str | None = None, *, detached: bool = False, mode: str | None = None,
            cached: bool = False, overlaps: bool = False, nonblocking: bool | None = None) -> list[SessionRow]:
    """With `cached=True` (pages, the nav badge) a result younger than CACHE_TTL for the same user, mode and policy is reused (copies of
    the rows); the default is the uncached path, which tests that count docker calls rely on.

    Every session (of one `mode` when given). One `docker inspect` and one `docker stats` for all of them. A failing docker call
    or a session that cannot be read degrades that row (flag `error`), never the whole list.

    `detached=True` also asks each live session's tmux for its client count (one `docker exec` each, so only pages and the API
    that show the rows ask for it); without it the `detached` flag is never set.

    `overlaps=True` also flags sessions that changed the same file of the same repository (CHG-2, `changes.annotate`): it reads the
    changed files of every live sandbox session (cached 5 s each, no docker call when fewer than two are live), so only the pages and
    the API that show the flag ask for it.

    `nonblocking=True` (the default with `cached=True`) never waits for those per-session `docker exec` calls: `detached` and the
    overlaps come from the last background sample (empty on the very first call; the refresh is started and the next render or poll
    has it). `False` computes them synchronously (CLI, tests that count docker calls)."""
    user = user or acting()
    nb = cached if nonblocking is None else nonblocking
    key = _cache_key(cfg, user, detached, mode, overlaps) if cached else None
    if key is not None:
        with _cache_lock:
            hit = _cache.get(key)
        if hit and time.time() - hit[0] < CACHE_TTL:
            return [replace(r) for r in hit[1]]
    rows = _collect(cfg, user, detached=detached, mode=mode, cached=cached, nonblocking=nb)
    if overlaps:
        from . import changes                 # lazy: changes.py imports this module
        changes.annotate(rows, cfg, user, nonblocking=nb)
    if key is not None:
        with _cache_lock:
            _cache[key] = (time.time(), [replace(r) for r in rows])
    return rows


STATS_MAX_AGE = 5.0             # pages and the nav badge reuse a docker stats sample this old (refreshed in the background)


def _collect(cfg: Config | None, user: str, *, detached: bool, mode: str | None, cached: bool = False, nonblocking: bool = False) -> list[SessionRow]:
    now = time.time()
    stuck = stuck_after_s(cfg)
    try:
        from . import netaccess            # NET-3, NET-6: expire requests and grants, turn the proxy's denied log into audit events
        netaccess.sweep(cfg)
    except Exception:                         # noqa: BLE001 - never at the cost of the list
        pass
    try:
        stats: dict | None = session.session_stats(sizes=False, max_age=STATS_MAX_AGE if cached else None)
    except Exception:                         # noqa: BLE001 - docker missing or broken: container facts are unknown, not "gone"
        stats = None
    rows = []
    for st in session.list_sessions():
        if mode and st.get("mode", "sandbox") != mode:
            continue
        if not can(user, "see", st, cfg):         # GOV-1, NFR-10: a row the user may not see is absent, not masked
            continue
        try:
            rows.append(_row(st, now=now, user=user, stats=stats, stuck_after=stuck, check_detached=detached, nonblocking=nonblocking))
            rows[-1].visibility = rows[-1].visibility or default_visibility(cfg)
        except Exception as e:                # noqa: BLE001 - one bad session must not take the list down
            rows.append(SessionRow(id=str(st.get("id", "?")), mode=st.get("mode", "sandbox"), status=str(st.get("status", "")),
                                   state="stopped", state_source="status", reason=redact(f"state unavailable: {e}"[:200]),
                                   flags=["error"], owner=redact(str(st.get("owner") or ""))))
    return rows


def collect_one(st: dict, user: str | None = None, cfg: Config | None = None) -> SessionRow:
    """The row of one session record without any docker call (container facts unknown): for rendering a single row."""
    r = _row(st, now=time.time(), user=user or acting(), stats=None, stuck_after=stuck_after_s(cfg))
    r.visibility = r.visibility or default_visibility(cfg)
    return r


def summary(rows: list[SessionRow]) -> dict:
    """Counts per state (all five always present), stuck, detached and unseen."""
    by_state = {s: 0 for s in STATES}
    for r in rows:
        by_state[r.state] = by_state.get(r.state, 0) + 1
    return {"total": len(rows), "by_state": by_state, "stuck": sum("stuck" in r.flags for r in rows),
            "detached": sum("detached" in r.flags for r in rows), "unseen": sum(r.unseen for r in rows),
            "overlapping": sum("overlap" in r.flags for r in rows),
            "groups": sorted({r.group for r in rows if r.group})}


def slot_use(cfg: Config | None, user: str) -> dict:
    """Session slots per target (node or gateway environment) that has a `fleet.node_slots` limit: {name: {"used", "max"}}. `used`
    counts only the sessions `user` may see (running or starting), so a hidden session never shows in a count; `max` is capacity."""
    slots = _policy(cfg).get("node_slots") or {}
    held = [s for s in _holding(time.time()) if can(user, "see", s, cfg)]
    return {t: {"used": sum(t in _targets(s) for s in held), "max": n} for t, n in slots.items()}


def strip(cfg: Config | None, user: str, rows: list[SessionRow]) -> dict:
    """The summary strip above the session list (FLT-9): `summary(rows)` (which counts `overlapping`: rows with the `overlap` flag, so
    pass rows from `collect(..., overlaps=True)`), `spend_today` (None = n/a until a cost source exists) and the slot totals over the nodes that have a limit (None when
    no limit is set)."""
    out = summary(rows)
    use = slot_use(cfg, user)
    out.update(spend_today=None,
               slots={"used": sum(v["used"] for v in use.values()), "max": sum(v["max"] for v in use.values())} if use else None)
    return out


def snapshot(cfg: Config | None = None, user: str | None = None, *, detached: bool = False, who: str = "all", group: str = "",
             overlaps: bool = True, nonblocking: bool = False) -> dict:
    """What `GET /api/fleet` and `airlock fleet --json` return: the rows the user may see (GOV-1). `who="mine"` keeps the user's own
    sessions (FLT-8); `group="owner"` adds `by_owner`, the session ids per owner."""
    user = user or acting()
    rows = collect(cfg, user, detached=detached, overlaps=overlaps, nonblocking=nonblocking)
    if who == "mine":
        rows = [r for r in rows if r.owner == user]
    out = {"rows": [r.to_json() for r in rows], "summary": summary(rows)}
    if group == "owner":
        by: dict[str, list[str]] = {}
        for r in sorted(rows, key=lambda r: (r.owner.lower(), r.id)):
            by.setdefault(r.owner, []).append(r.id)
        out["by_owner"] = by
    return out
