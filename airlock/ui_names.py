"""Session names in page headings, tab titles and URLs (docs/fleet/FLEET_SRS.md FLT-13, FLT-14).

`display_name(sid)` is the ONE place that reads the name of a session for a page; `resolve(text, user, cfg)` is the ONE resolver
from a name to an id, used by the four GET page routes (peek, term, replay, audit) through `redirect_for_name`. Names are user text:
every function that returns HTML escapes them, and the Location header carries only the resolved id (hex), never the name."""
from __future__ import annotations

import html
import re

from fastapi.responses import RedirectResponse

from . import fleet, session

ID_RE = re.compile(r"^[a-f0-9]{6,32}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,62}$")
e = html.escape


def display_name(sid: str) -> str:
    """The name of the session `sid`, or "" when it has none or no record. The caller has already authorized `sid`."""
    try:
        n = session.load_state(sid).get("name")
    except Exception:
        return ""
    return n.strip() if isinstance(n, str) else ""


def heading(sid: str) -> str:
    """HTML for an h1: `name <code>id</code>`, or `<code>id</code>` for an unnamed session. Escaped."""
    n = display_name(sid)
    return (e(n) + " " if n else "") + f"<code>{e(sid)}</code>"


def title(sid: str, what: str, prefix: str = "AirlockAI - ") -> str:
    """Escaped text for <title>: `name - what` for a named session, else `AirlockAI - what id` as before."""
    n = display_name(sid)
    return f"{e(n)} - {e(what)}" if n else f"{e(prefix)}{e(what)} {e(sid)}"


def resolve(text: str, user: str, cfg) -> str | None:
    """The id of the single session visible to `user` whose name is exactly `text`; None when `text` is itself a session id, is
    unknown, ambiguous, or names only sessions the user may not see (all alike: the caller answers its normal 404)."""
    if not NAME_RE.match(text or ""):
        return None
    if ID_RE.match(text) and session.state_path(text).exists():
        return None
    hits = [s for s in fleet.visible(cfg, user, session.list_sessions()) if s.get("name") == text and ID_RE.match(str(s.get("id", "")))]
    return hits[0]["id"] if len(hits) == 1 else None


def redirect_for_name(request, text: str, template: str, cfg):
    """303 to `template.format(id=<id>)` (+ the query string) when `text` resolves, else None. GET page routes only."""
    sid = resolve(text, fleet.acting(), cfg)
    if sid is None:
        return None
    q = request.url.query
    return RedirectResponse(template.format(id=sid) + (f"?{q}" if q else ""), status_code=303)
