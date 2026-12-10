"""Changes, collisions and the quality gate of a session (docs/fleet/FLEET_SRS.md CHG-1, CHG-2, CHG-3).

Everything here runs INSIDE the session's agent container through `docker exec air-agent-<sid> ...` with every value as its own argv
element: git on the workspace (the workspace is agent-writable, so its hooks, config and filters are hostile and are never run on
the host) and the template's gate commands (`sh -c <command>` as one argv element). No path that git prints is opened on the host.
Text that comes back (file names, command output) is data: control characters and escape sequences are removed, secrets are redacted,
lengths are capped, and the UI escapes it again on output.

  changes(sid)        the changed files per repository: `git diff --numstat -M HEAD` (renames, binary files as `-` counts) and the
                      untracked files; cached for 5 s
  find_collisions()   two live sessions with a changed file in common on the same repository (same origin URL or same source folder)
  annotate(rows)      flags both rows (`overlap`) and names the file and the peer; a peer the user may not see is "another session"
  gate_run()          the template's `gate` commands, with a timeout, recorded in the session state as pass, fail, timeout or not run
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import fleet, session
from . import peek as P
from .audit import Audit
from .config import GATE_KEYS, GATE_TIMEOUT_DEFAULT, ConfigError, redact

CACHE_TTL = 5.0                     # seconds a session's changes are reused (NFR-6: a page render must not run git per row per request)
MAX_REPOS = 12
MAX_FILES = 500                     # per repository; the rest is counted in `more`
PATH_MAX = 300
GIT_TIMEOUT = 20.0
TAIL_MAX = 2000                     # characters of gate output kept per command
WORKSPACE = "/workspace"
SAFE_REPO = re.compile(r"^/(workspace|src)(/[^/\x00-\x1f\x7f]+)*$")
CTRL = re.compile(r"[\x00-\x1f\x7f]")
# git on a workspace the agent controls: no hooks, no fsmonitor, no external diff or textconv programs, no system config
GIT = ("git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false",
       "-c", "safe.directory=*", "-c", "protocol.ext.allow=never")
GIT_ENV = ("-e", "GIT_CONFIG_NOSYSTEM=1", "-e", "GIT_OPTIONAL_LOCKS=0", "-e", "GIT_TERMINAL_PROMPT=0", "-e", "GIT_EXTERNAL_DIFF=")

_cache: dict[str, tuple[float, dict]] = {}
_cache_lock = threading.Lock()
_gate_running: set[str] = set()
_gate_lock = threading.Lock()


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


# ------------------------------------------------------------------ parsing

def safe_text(s, n: int = PATH_MAX) -> str:
    """Text from the container for display: escape sequences and control characters removed (a newline in a file name cannot fake
    a second row), secrets redacted, cut to `n` characters."""
    t = P.ANSI.sub("", str(s))
    t = CTRL.sub("?", t.replace("\x1b", ""))
    return redact(t)[:n]


def _expand_rename(p: str) -> tuple[str, str] | None:
    """`dir/{a => b}/f` or `a => b` (the text form of numstat) -> (old, new); None when `p` is not a rename."""
    m = re.match(r"^(.*)\{(.*) => (.*)\}(.*)$", p)
    if m:
        pre, a, b, post = m.groups()
        join = lambda mid: re.sub(r"/{2,}", "/", pre + mid + post).lstrip("/")   # noqa: E731 - an empty side leaves `//` or a leading `/`
        return join(a), join(b)
    if " => " in p:
        a, b = p.split(" => ", 1)
        return a, b
    return None


def parse_numstat(text: str) -> list[dict]:
    """`git diff --numstat` output (NUL terminated with -z, else one file per line) -> [{"path", "old", "added", "removed", "binary"}].
    A rename has `old` set (-z: `a\\tr\\t\\0old\\0new\\0`; text: `a\\tr\\told => new` or `dir/{old => new}/f`); a binary file has `-\\t-`, so
    both counts are None and `binary` is true. An empty or non-git output gives []."""
    out: list[dict] = []

    def add(a: str, r: str, path: str, old: str | None) -> None:
        binary = a == "-" and r == "-"
        try:
            na = None if binary else int(a)
            nr = None if binary else int(r)
        except ValueError:
            return                                 # not a numstat line: skipped, never an error
        out.append({"path": path, "old": old, "added": na, "removed": nr, "binary": binary})

    if "\0" in text:
        toks = text.split("\0")
        i = 0
        while i < len(toks):
            parts = toks[i].split("\t", 2)
            if len(parts) < 3:
                i += 1
                continue
            a, r, p = parts
            if p == "":                            # a rename: the next two tokens are the old and the new path
                if i + 2 >= len(toks):
                    break
                add(a, r, toks[i + 2], toks[i + 1])
                i += 3
            else:
                add(a, r, p, None)
                i += 1
        return out
    for ln in text.splitlines():
        parts = ln.split("\t", 2)
        if len(parts) < 3:
            continue
        a, r, p = parts
        ren = _expand_rename(p)
        add(a, r, ren[1] if ren else p, ren[0] if ren else None)
    return out


def normalize_origin(url: str) -> str:
    """A repository URL without credentials, a trailing `.git` or slash, lower case: https://u:pw@Host/x/Y.git -> https://host/x/y."""
    u = safe_text(url.strip(), 300)
    u = re.sub(r"^([a-z][a-z0-9+.\-]*://)[^/@]*@", r"\1", u, flags=re.I)
    u = re.sub(r"(\.git)?/*$", "", u)
    return u.lower()


def _src_key(host: str, rel: str = "") -> str:
    return "src:" + hashlib.sha256((host + "|" + rel).encode()).hexdigest()[:12]      # the host path is not shown to anyone


# ------------------------------------------------------------------ changes (CHG-1)

def _exec(sid: str, *argv: str, timeout: float = GIT_TIMEOUT):
    """`docker exec` in the session's agent container, never anywhere else."""
    return session.docker("exec", *GIT_ENV, f"air-agent-{sid}", *argv, check=False, timeout=timeout)


def _git(sid: str, path: str, *args: str):
    return _exec(sid, *GIT, "-C", path, *args)


def _repo_paths(sid: str, st: dict) -> list[str]:
    """Repository roots in the container: the source folders of the session, and every `.git` under /workspace and /src (3 levels)."""
    known = [str(m.get("container", "")) for m in st.get("sources") or [] if not m.get("extra")]
    p = _exec(sid, "find", WORKSPACE, "/src", "-maxdepth", "3", "-name", ".git", "-prune", "-print0")
    err = (p.stderr or "")
    if not p.stdout and re.search(r"No such container|is not running|Error response|timed out", err):
        raise P.Unavailable(f"cannot read the session container: {safe_text(err.strip().splitlines()[0] if err.strip() else err, 160)}")
    found = [t[:-5] for t in (p.stdout or "").split("\0") if t.endswith("/.git")]
    out: list[str] = []
    for r in known + found:
        r = r.rstrip("/") or "/"
        if SAFE_REPO.match(r) and ".." not in r.split("/") and r not in out:
            out.append(r)
    return sorted(out)[:MAX_REPOS]


def _origin(sid: str, path: str) -> str:
    p = _git(sid, path, "config", "--get", "remote.origin.url")
    return normalize_origin(p.stdout.strip().splitlines()[0]) if p.returncode == 0 and p.stdout.strip() else ""


def _repo(sid: str, st: dict, path: str) -> dict | None:
    d = _git(sid, path, "diff", "--numstat", "-z", "-M", "--no-ext-diff", "--no-textconv", "HEAD", "--")
    if d.returncode:                               # a repository without a first commit has no HEAD: compare with the index
        d2 = _git(sid, path, "diff", "--numstat", "-z", "-M", "--no-ext-diff", "--no-textconv", "--")
        if d2.returncode:
            if "not a git repository" in ((d.stderr or "") + (d2.stderr or "")):
                return None                         # a source folder that is not a repository has no changes to show
            msg = safe_text((d.stderr or d2.stderr or "git failed").strip().splitlines()[0] if (d.stderr or d2.stderr or "").strip() else "git failed", 160)
            return {"path": path, "name": path.rsplit("/", 1)[-1], "origin": "", "keys": [], "files": [], "more": 0, "error": msg}
        d = d2
    u = _git(sid, path, "ls-files", "--others", "--exclude-standard", "-z")
    files = []
    for f in parse_numstat(d.stdout or ""):
        files.append({"path": safe_text(f["path"]), "old": safe_text(f["old"]) if f["old"] else None,
                      "status": "R" if f["old"] else "M", "added": f["added"], "removed": f["removed"], "binary": f["binary"]})
    if u.returncode == 0:
        known = {f["path"] for f in files}
        for name in (u.stdout or "").split("\0"):
            if name and safe_text(name) not in known:
                files.append({"path": safe_text(name), "old": None, "status": "?", "added": None, "removed": None, "binary": False})
    files.sort(key=lambda f: f["path"])
    more = max(0, len(files) - MAX_FILES)
    files = files[:MAX_FILES]
    origin = _origin(sid, path) if files else ""
    keys = [f"origin:{origin}"] if origin else []
    for m in st.get("sources") or []:                # the same source folder mounted in two sessions
        c = str(m.get("container", "")).rstrip("/")
        if c and not m.get("extra") and (path == c or path.startswith(c + "/")):
            keys.append(_src_key(str(m.get("host", "")), path[len(c):]))
            break
    return {"path": path, "name": safe_text(path.rsplit("/", 1)[-1] or path, 80), "origin": origin, "keys": keys, "files": files,
            "more": more, "error": ""}


def _totals(repos: list[dict]) -> dict:
    fs = [f for r in repos for f in r["files"]]
    return {"files": len(fs), "added": sum(f["added"] or 0 for f in fs), "removed": sum(f["removed"] or 0 for f in fs),
            "repos": sum(1 for r in repos if r["files"])}


def changes(sid: str, *, user: str | None = None, cfg=None, cached: bool = True) -> dict:
    """The changed files of a running session, per repository. With `cfg` and `user` the role is checked first (`peek`: a hidden session
    is "unknown", like a missing one). Raises P.Unavailable for a session that is not running. `cached=False` skips the 5 s cache."""
    st = P._live(sid, user, cfg, "peek")
    now = time.time()
    if cached:
        with _cache_lock:
            hit = _cache.get(sid)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
    repos = [r for r in (_repo(sid, st, p) for p in _repo_paths(sid, st)) if r is not None]
    out = {"id": sid, "repos": repos, "totals": _totals(repos), "ts": now}
    with _cache_lock:
        _cache[sid] = (now, out)
    return out


# ------------------------------------------------------------------ collisions (CHG-2)

def find_collisions(results: dict[str, dict]) -> dict[str, list[dict]]:
    """`results` maps a live session id to its `changes()` result. Returns, per session, the files it shares with another session on the
    same repository (an origin URL or a source folder in common): [{"file", "repo", "peer"}], sorted. Different repositories, disjoint
    files and sessions missing from `results` (stopped ones) give nothing."""
    owners: dict[tuple[str, str], set[str]] = {}
    for sid, res in results.items():
        for repo in res.get("repos", []):
            for key in repo.get("keys", []):
                for f in repo["files"]:
                    for p in (f["path"], f.get("old")):
                        if p:
                            owners.setdefault((key, p), set()).add(sid)
    out: dict[str, list[dict]] = {}
    for (key, path), sids in owners.items():
        if len(sids) < 2:
            continue
        for sid in sids:
            repo = next((r["path"] for r in results[sid]["repos"] if key in r.get("keys", [])), "")
            for peer in sids - {sid}:
                row = {"file": path, "repo": repo, "peer": peer}
                if row not in out.setdefault(sid, []):
                    out[sid].append(row)
    return {sid: sorted(v, key=lambda x: (x["file"], x["peer"])) for sid, v in out.items()}


def live_sandbox(rows=None) -> list[dict]:
    """State records of the running sandbox sessions (every owner: a hidden session still collides). A session whose row says
    `stopped` (its container is gone) is not live."""
    dead = {r.id for r in rows or [] if r.state == "stopped"}
    return [s for s in session.list_sessions() if s.get("status") == "running" and s.get("mode", "sandbox") == "sandbox" and s["id"] not in dead]


def _results(ids: list[str], nonblocking: bool = False) -> dict[str, dict]:
    if nonblocking:                                  # last background sample per session; never waits for docker
        got = {sid: fleet.swr(("changes", sid), lambda sid=sid: changes(sid)) for sid in ids}
        return {sid: r for sid, r in got.items() if r is not None}
    def one(sid: str):
        try:
            return sid, changes(sid)
        except Exception:                           # noqa: BLE001 - one unreadable session must not hide the others
            return sid, None
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(ids)))) as ex:
        return {sid: r for sid, r in ex.map(one, ids) if r is not None}


def collisions_for(user: str, cfg, rows=None, nonblocking: bool = False) -> dict[str, list[dict]]:
    """Per live session: its collisions, each {"file", "repo", "peer", "label", "can_pause"}. A peer the user may not see has `peer` "" and
    the label "another session": its id and owner are never given away. Fewer than two live sessions: no docker call at all."""
    live = live_sandbox(rows)
    if len(live) < 2:
        return {}
    by_id = {s["id"]: s for s in live}
    found = find_collisions(_results(list(by_id), nonblocking))
    out: dict[str, list[dict]] = {}
    for sid, lst in found.items():
        shown = []
        for c in lst:
            peer = by_id[c["peer"]]
            vis = fleet.can(user, "see", peer, cfg)
            shown.append({"file": c["file"], "repo": c["repo"], "peer": peer["id"] if vis else "",
                          "label": peer["id"] if vis else "another session", "can_pause": bool(vis and fleet.can(user, "send", peer, cfg))})
        out[sid] = shown
    return out


def collisions(rows, cfg=None, user: str | None = None, nonblocking: bool = False) -> dict[str, list[dict]]:
    """CHG-2 for the fleet rows: {session id: [collision, ...]} for the rows given (see `collisions_for`)."""
    user = user or fleet.acting()
    allc = collisions_for(user, cfg, rows, nonblocking)
    ids = {r.id for r in rows}
    return {sid: v for sid, v in allc.items() if sid in ids}


def annotate(rows, cfg=None, user: str | None = None, nonblocking: bool = False) -> None:
    """Flag the rows: `overlap` and `row.overlaps` on both sessions of a collision. `nonblocking`: use the last background sample of
    each session's changes (none yet: no flag, the refresh runs behind the request) instead of running git now."""
    for sid, lst in collisions(rows, cfg, user, nonblocking).items():
        for r in rows:
            if r.id == sid and r.state != "stopped":
                r.overlaps = [{"file": c["file"], "repo": c["repo"], "peer": c["peer"], "label": c["label"]} for c in lst]
                if "overlap" not in r.flags:
                    r.flags.append("overlap")


def pause(sid: str, user: str, cfg=None, by: str = "") -> dict:
    """CHG-2: ask the session `sid` (the peer) to pause: only sets its `paused` flag (row tag and an inbox item for its owner). Needs the
    `send` action on `sid`; a session the user may not see is "unknown". Nothing is stopped, removed or typed. Audited with the user."""
    user = (user or "").strip()
    if not user:
        raise ConfigError("a user is needed to pause")
    st = P._live(sid, user, cfg, "send")
    if st.get("paused"):
        return {"ok": True, "id": sid, "paused": True, "already": True}
    by = by if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}", by or "") else ""
    why = ""
    if by:                                          # name the files in the note, only when the caller's own session really overlaps
        try:
            files = [c["file"] for c in collisions_for(user, cfg).get(by, []) if c["peer"] == sid][:3]
            why = ("changed the same file as another session: " + ", ".join(files)) if files else ""
        except Exception:                           # noqa: BLE001
            why = ""
    fleet.set_paused(sid, True, user, by=by, reason=why)
    Audit(sid).log(user, "session.pause", user=user, by=by, reason=why, **session._audit_nodes(st))
    fleet.invalidate()
    return {"ok": True, "id": sid, "paused": True}


# ------------------------------------------------------------------ gate (CHG-3)

def gate_of(cfg, st: dict) -> dict:
    t = (getattr(cfg, "templates", None) or {}).get(str(st.get("template") or ""), {})
    return dict(t.get("gate") or {})


def gate_state(cfg, st: dict) -> dict:
    """What the Changes tab shows: the commands defined by the template (names only), and the last run of the session."""
    g = gate_of(cfg, st)
    last = st.get("gate") or {}
    res = last.get("results") or {}
    return {"defined": [k for k in GATE_KEYS if k in g], "ts": last.get("ts"), "by": last.get("by", ""),
            "running": st.get("id") in _gate_running,
            "results": {k: res.get(k) or {"status": "not run"} for k in GATE_KEYS} if g else {}}


def gate_run(cfg, sid: str, user: str) -> dict:
    """Run each command of the session's template `gate` inside the container, one after the other: `docker exec [-w <repo>] air-agent-<sid>
    timeout -k 10 <n> sh -c <command>` (the command is ONE argv element; it never touches a host shell). Records pass, fail (with the exit
    code), timeout or not run for tests, lint and types in the session state with a redacted tail of the output. Needs `send`; audited.
    A run already going on for the session is refused."""
    user = (user or "").strip()
    if not user:
        raise ConfigError("a user is needed to run the gate")
    st = P._live(sid, user, cfg, "send")
    g = gate_of(cfg, st)
    if not any(k in g for k in GATE_KEYS):
        raise ConfigError(f"no gate is defined for session {sid}: its template has no `gate` (tests, lint, types)")
    tmo = int(g.get("timeout_s") or GATE_TIMEOUT_DEFAULT)
    with _gate_lock:
        if sid in _gate_running:
            raise ConfigError(f"a gate run is already in progress for session {sid}")
        _gate_running.add(sid)
    try:
        wd = WORKSPACE
        try:
            repos = changes(sid)["repos"]
            wd = next((r["path"] for r in repos if r["files"]), repos[0]["path"] if repos else WORKSPACE)
        except Exception:                           # noqa: BLE001 - no changes view: run in the workspace
            pass
        results: dict[str, dict] = {}
        for name in GATE_KEYS:
            if name not in g:
                results[name] = {"status": "not run", "reason": "no command in the template"}
                continue
            t0 = time.time()
            p = session.docker("exec", "-w", wd, f"air-agent-{sid}", "timeout", "-k", "10", str(tmo), "sh", "-c", g[name],
                               check=False, timeout=tmo + 30)
            rc = p.returncode
            out = redact(P.clean((p.stdout or "") + (p.stderr or "")))[-TAIL_MAX:]       # keeps newlines and tabs, drops escapes
            status = "pass" if rc == 0 else "timeout" if rc in (124, 137) else "fail"
            results[name] = {"status": status, "exit": rc, "seconds": round(time.time() - t0, 1), "tail": out}
        cur = session.load_state(sid)
        cur["gate"] = {"ts": time.time(), "by": user, "results": results}
        session.save_state(cur)
        Audit(sid).log(user, "session.gate", user=user, results={k: v["status"] for k, v in results.items()}, workdir=wd,
                       **session._audit_nodes(cur))
        fleet.invalidate()
        return {"id": sid, **gate_state(cfg, cur)}
    finally:
        with _gate_lock:
            _gate_running.discard(sid)


# ------------------------------------------------------------------ the answer of the API and the CLI

def view(sid: str, user: str, cfg) -> dict:
    """GET /api/fleet/sessions/<sid>/changes and `airlock changes --json`: changes, this session's collisions, gate state, what the user may do.
    A session that is not running answers `available: false` with the reason. A hidden one raises fleet.AccessError (404)."""
    st = fleet.require(cfg, user, "peek", sid)
    base = {"id": sid, "available": False, "reason": "", "repos": [], "totals": _totals([]), "collisions": [], "paused": bool(st.get("paused")),
            "gate": gate_state(cfg, st), "can_send": fleet.can(user, "send", st, cfg), "ts": time.time()}
    try:
        res = changes(sid, user=user, cfg=cfg)
    except P.Unavailable as ex:
        return {**base, "reason": safe_text(str(ex), 200)}
    cols = collisions_for(user, cfg).get(sid, [])
    return {**base, "available": True, "repos": [{k: v for k, v in r.items() if k != "keys"} for r in res["repos"]],
            "totals": res["totals"], "collisions": cols, "ts": res["ts"]}
