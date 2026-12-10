"""Peek, send and broadcast (docs/fleet/FLEET_SRS.md INT-2, INT-3, INT-4): read a session's terminal without attaching and type into it.

The harness runs in a tmux session `main` inside the agent container (session.CLAUDE_CMD). Everything here goes through
`docker exec air-agent-<sid> tmux ...` with every value as its own argv element (never a shell), the output passes through
`redact()` and has ANSI escapes and control characters removed, lines of MCP tool use are labelled untrusted (MCP-9), and every send is audited as `session.send` with the user."""
from __future__ import annotations

import re

from . import fleet, mcpreg, session
from .audit import Audit
from .config import ConfigError, redact

SID_RE = re.compile(r"^[a-f0-9]{6,32}$")
LINES_DEFAULT, LINES_MAX = 200, 2000
TEXT_MAX = 8000                     # characters of one send
OUTPUT_CAP = 64_000                 # characters of one peek; the newest are kept
BROADCAST_MAX = 50
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\x9b[0-?]*[ -/]*[@-~]")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1a\x1c-\x1f\x7f]")      # keeps \n and \t (and \x1b is handled by ANSI first)


class Unavailable(ConfigError):
    """The session has no terminal to show (not running, or no tmux in its image): not an error of the request."""


DOCKER_TIMEOUT = 15.0   # seconds: a hung docker exec must not hang the web request

def clean(text: str) -> str:
    """Terminal text for display: no escape sequences, no control characters, carriage returns as newlines."""
    text = ANSI.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    return CONTROL.sub("", text.replace("\x1b", ""))


def clamp_lines(lines) -> int:
    try:
        n = int(lines)
    except (TypeError, ValueError):
        raise ConfigError(f"lines must be a number from 1 to {LINES_MAX}")
    if not 1 <= n <= LINES_MAX:
        raise ConfigError(f"lines must be from 1 to {LINES_MAX}")
    return n


def _live(sid: str, user: str | None = None, cfg=None, action: str = "peek") -> dict:
    """The state of a running session. With `cfg` and `user` the role is checked FIRST (GOV-1): a session the user may not see
    is "unknown" (404), exactly like one that does not exist, whatever its status."""
    if not SID_RE.match(sid or ""):
        raise ConfigError(f"unknown session {sid}")
    try:
        st = session.load_state(sid)
    except Exception:                                     # noqa: BLE001 - no such session file
        raise ConfigError(f"unknown session {sid}")
    if cfg is not None and user:
        fleet.require(cfg, user, action, st)
    if st.get("status") != "running":
        raise Unavailable(f"session {sid} is not running")
    return st


def _tmux(sid: str, *args: str):
    return session.docker("exec", f"air-agent-{sid}", "tmux", *args, check=False, timeout=DOCKER_TIMEOUT)


def _unavailable(p) -> Unavailable:
    err = (p.stderr or "").strip()
    why = redact(err.splitlines()[0][:160]) if err else f"exit {p.returncode}"
    if p.returncode == 127 or "executable file not found" in err or "tmux: not found" in err or "tmux: command not found" in err:
        return Unavailable(f"not available for this session: its image has no tmux. Rebuild it with `airlock image` and start a new "
                           f"session ({why})")
    return Unavailable(f"no agent is running under tmux in this session yet. Start it with \"Open claude\" (or `airlock session attach`); "
                       f"a claude you started by hand in the shell cannot be peeked ({why})")


def peek(sid: str, lines: int = LINES_DEFAULT, *, user: str | None = None, cfg=None) -> str:
    """The last `lines` lines of the session's terminal. Redacted, escape sequences removed, the newest OUTPUT_CAP characters kept."""
    _live(sid, user, cfg, "peek")
    n = clamp_lines(lines)
    p = _tmux(sid, "capture-pane", "-p", "-t", session.TMUX_SESSION, "-S", f"-{n}")
    if p.returncode:
        raise _unavailable(p)
    text = redact(clean(p.stdout or "")).rstrip("\n")
    if len(text) > OUTPUT_CAP:
        text = f"[... truncated: showing the last {OUTPUT_CAP} characters ...]\n" + text[-OUTPUT_CAP:]
    return mcpreg.label_pane(text)[0]          # MCP-9: lines that show MCP tool calls or results get an "untrusted" label


def send(sid: str, text: str, user: str, cfg=None) -> None:
    """Type `text` into the session's terminal and press Enter. Refused when the session is blocked on a human decision, not
    running, or has no tmux terminal. Audited as `session.send` with the user and the redacted text."""
    user = (user or "").strip()
    if not user:
        raise ConfigError("a user is needed to send")
    if cfg is not None:
        _live(sid, user, cfg, "send")                     # the role first: a hidden session answers like a missing one
    text = (text or "").replace("\x00", "")
    if not text.strip():
        raise ConfigError("nothing to send")
    if len(text) > TEXT_MAX:
        raise ConfigError(f"text is too long ({len(text)} characters, at most {TEXT_MAX})")
    st = _live(sid)
    row = fleet.collect_one(st, user, cfg)
    if row.state == "blocked":
        raise ConfigError(f"session {sid} is blocked: {row.reason}. Decide the pending request first.")
    p = _tmux(sid, "send-keys", "-t", session.TMUX_SESSION, "-l", "--", text)    # one argv element, literal keys
    if p.returncode:
        raise _unavailable(p)
    p = _tmux(sid, "send-keys", "-t", session.TMUX_SESSION, "Enter")
    if p.returncode:
        raise _unavailable(p)
    Audit(sid).log(user, "session.send", user=user, text=redact(text), **session._audit_nodes(st))
    fleet.invalidate()


def broadcast(ids: list[str], text: str, user: str, cfg=None) -> dict:
    """One `send` per id (so one audit row each). A session is skipped unless `fleet.can(user, "send", ...)`: a hidden one is
    reported as unknown (like a missing id), a visible one the user may not write to as "not yours (owner ...)".
    Returns {"sent": [ids], "skipped": [{"id", "reason"}]}: nothing is dropped silently."""
    ids = list(dict.fromkeys(str(i) for i in ids if str(i).strip()))
    if not ids:
        raise ConfigError("select at least one session")
    if len(ids) > BROADCAST_MAX:
        raise ConfigError(f"at most {BROADCAST_MAX} sessions per broadcast")
    if not (text or "").strip():
        raise ConfigError("nothing to send")
    if len(text) > TEXT_MAX:
        raise ConfigError(f"text is too long ({len(text)} characters, at most {TEXT_MAX})")
    sent, skipped = [], []
    for sid in ids:
        try:
            st = _live(sid, user, cfg, "see")
            owner = str(st.get("owner") or session.current_user())
            if not fleet.can(user, "send", st, cfg):
                skipped.append({"id": sid, "reason": f"not yours (owner {owner})"})
                continue
            send(sid, text, user, cfg)
            sent.append(sid)
        except ConfigError as ex:
            skipped.append({"id": sid, "reason": str(ex) if not isinstance(ex, fleet.AccessError) else f"unknown session {sid}"})
        except Exception as ex:                           # noqa: BLE001 - one failing session must not stop the others
            skipped.append({"id": sid, "reason": redact(f"failed: {ex}"[:200])})
    return {"sent": sent, "skipped": skipped}
