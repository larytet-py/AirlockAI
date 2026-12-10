"""Role checks for the web UI (docs/fleet/FLEET_SRS.md GOV-1, GOV-2, NFR-10): one place that turns `fleet.can` into HTTP answers.

A session the user may not see is a 404 "unknown session", exactly the answer for a session that does not exist (never a 403, which
would say it is there); a session the user sees but may not act on is a 403 with the role and the action. A bulk request is checked
as a whole before anything is done."""
from __future__ import annotations

import re

from fastapi import HTTPException

from . import fleet
from .config import Config, load_config

SID = re.compile(r"^[a-f0-9]{6,32}$")


class Guard:
    def __init__(self, config_path):
        self.config_path = config_path

    def cfg(self) -> Config:
        return load_config(self.config_path)

    def user(self) -> str:
        return fleet.acting()

    def session(self, action: str, sid: str, cfg: Config | None = None) -> dict:
        """The state of the session if the acting user may `action` it, else HTTPException 404 or 403."""
        if not SID.match(str(sid)):
            raise HTTPException(404, f"unknown session {sid}")
        try:
            return fleet.require(cfg or self.cfg(), self.user(), action, sid)
        except fleet.AccessError as ex:
            raise HTTPException(ex.status, str(ex)) from None

    def sessions(self, action: str, ids: list[str]) -> list[dict]:
        cfg = self.cfg()
        return [self.session(action, i, cfg) for i in ids]

    def starter(self, cfg: Config | None = None) -> str:
        """The acting user, who may start sessions (not a viewer); else 403."""
        u = self.user()
        if not fleet.can_start(u, cfg or self.cfg()):
            raise HTTPException(403, f"{u} may not start sessions (role viewer)")
        return u

    def admin(self, cfg: Config | None = None) -> str:
        """The acting user, who may edit shared settings (nodes, environments, source folders): the `admin` action of `fleet.can`
        (operators; everyone in single-user mode); else 403."""
        u = self.user()
        if not fleet.can(u, "admin", None, cfg or self.cfg()):
            raise HTTPException(403, f"{u} may not change shared settings (admin action: operators only)")
        return u

    def is_admin(self, cfg: Config | None = None) -> bool:
        return fleet.can(self.user(), "admin", None, cfg or self.cfg())

    def operator(self, cfg: Config | None = None) -> str:
        u = self.user()
        if not fleet.is_operator(u, cfg or self.cfg()):
            raise HTTPException(403, f"{u} is not an operator")
        return u

    def stoppable(self, ids: list[str], cfg: Config | None = None) -> list[str]:
        """Of `ids`, those the acting user may stop (used where a request names no session: prune, node delete)."""
        cfg = cfg or self.cfg()
        u = self.user()
        out = []
        for i in ids:
            try:
                if fleet.can(u, "stop", fleet.session.load_state(i), cfg):
                    out.append(i)
            except Exception:                         # noqa: BLE001 - a record that cannot be read is not ours to remove
                continue
        return out


# ------------------------------------------------------------------ mine / all and group by owner (FLT-8), kept in the URL

def norm_who(v: str) -> str:
    return v if v in ("mine", "all") else "all"


def norm_group(v: str) -> str:
    return "owner" if v == "owner" else ""


def owner_of(st: dict) -> str:
    return str(st.get("owner") or fleet.session.current_user())


def arrange(states: list[dict], who: str, group: str, user: str) -> list[tuple[str | None, dict]]:
    """Apply the filter and the grouping: [(group header or None, state)]. A header is given once, before the first row of its owner."""
    rows = [s for s in states if who != "mine" or owner_of(s) == user]
    if group != "owner":
        return [(None, s) for s in rows]
    rows.sort(key=lambda s: (owner_of(s).lower(), s["id"]))
    out, last = [], None
    for s in rows:
        o = owner_of(s)
        out.append((o if o != last else None, s))
        last = o
    return out


def header_row(owner: str, cols: int = 7) -> str:
    import html
    return (f'<tr class=grouphead><td colspan={cols} style="background:#8881;font-weight:600">owner: {html.escape(owner)}</tr>')


STRIP_FILTERS = (*fleet.STATES, "stuck", "overlapping")


def norm_state(v: str) -> str:
    """The `?state=` filter of the session lists: a fleet state, `stuck`, or nothing."""
    return v if v in STRIP_FILTERS else ""


def matches_state(row, state: str) -> bool:
    """Does the fleet row `row` belong to the `state` filter ("" keeps everything; `stuck` is the flag, the rest are states)?"""
    if not state:
        return True
    if row is None:
        return False
    if state in ("stuck", "overlapping"):
        return ("stuck" if state == "stuck" else "overlap") in row.flags
    return row.state == state


def filter_bar(base: str, who: str, group: str, state: str = "") -> str:
    """Links (so the state is in the URL and survives reloads): mine | all, and group by owner | no grouping. `state` (the strip's
    filter) is kept in every link."""
    import html
    from urllib.parse import urlencode
    sep = "&" if "?" in base else "?"

    def link(label: str, w: str, g: str, on: bool) -> str:
        q = urlencode({k: v for k, v in (("who", w), ("group", g), ("state", state)) if v and not (k == "who" and v == "all")})
        href = html.escape(base + (sep + q if q else ""))
        return f'<b>{label}</b>' if on else f'<a class=lnk href="{href}">{label}</a>'
    return ('<div class=hint style="margin:.2rem 0">Show: ' + link("mine", "mine", group, who == "mine") + " | " + link("all", "all", group, who == "all")
            + " &middot; Group: " + link("by owner", who, "owner", group == "owner") + " | " + link("none", who, "", group != "owner") + "</div>")


# ------------------------------------------------------------------ Settings: quotas and the shared-host notice (NOD-4, NOD-5)

SHARED_HOST_NOTICE = (
    "Shared host: everyone who uses this controller shares one operating-system account, one Docker daemon and the same nodes. "
    "The console enforces, for the people it knows: one user cannot fill every slot (the per-user and per-node limits below), "
    "cannot see or act on another user's private session (roles and visibility), and cannot reuse another user's token "
    "(each gateway session has its own token, shown to that session only, and a session is acted on only by its owner or an operator). "
    "It does not enforce anything inside the host: anyone who can log in to this machine as the same OS user, or reach the Docker "
    "socket, can read every session's files and containers. Use separate hosts or OS accounts for people who must not see each other's work.")


def quotas_html(cfg: Config, me: str) -> str:
    """The small quotas table of the Settings page; operators (and the single user) get the edit forms."""
    import html
    e = html.escape
    p = cfg.fleet
    quotas, slots = p.get("quotas") or {}, p.get("node_slots") or {}
    default = p.get("max_sessions_per_user")
    op = fleet.is_operator(me, cfg)
    held = fleet._holding(__import__("time").time())
    by_user: dict[str, int] = {}
    by_target: dict[str, int] = {}
    for s in held:
        by_user[owner_of(s)] = by_user.get(owner_of(s), 0) + 1
        for t in fleet._targets(s):
            by_target[t] = by_target.get(t, 0) + 1
    users = sorted(set(quotas) | set(by_user)) if op else [me]
    urows = "".join(f"<tr><td>{e(u)}<td>{by_user.get(u, 0)}<td>{e(str(quotas[u]) if u in quotas else (f'{default} (default)' if default else 'no limit'))}</tr>"
                    for u in users) or "<tr><td colspan=3 class=hint>No sessions.</tr>"
    nodes = sorted(set(slots) | set(by_target))
    nrows = "".join(f"<tr><td>{e(n)}<td>{by_target.get(n, 0)}<td>{e(str(slots[n]) if n in slots else 'no limit')}</tr>" for n in nodes) \
        or "<tr><td colspan=3 class=hint>No sessions.</tr>"

    def form(kind: str, ph: str) -> str:
        who = "" if kind == "default" else f'<input name=name placeholder="{ph}" required size=18 aria-label="{ph}">'
        return (f'<form method=post action=/settings/quotas class="add inline"><input type=hidden name=kind value={kind}>{who}'
                '<input name=limit type=number min=1 placeholder="limit (empty removes)" style="width:11rem" aria-label=Limit> '
                '<button class="btn primary">Set</button></form>')
    forms = (f'<div>{form("user", "user")}{form("node", "node or environment")}{form("default", "")}'
             '<span class=hint>The last form sets the default limit per user; an empty limit removes the entry. Written to the config file.</span></div>'
             if op else '<p class=hint>Only operators can change limits.</p>')
    return (f'<h2>Quotas <span class=hint>concurrent sessions (running or starting)</span></h2>'
            f'<div class=tablewrap><table aria-label="Limits per user" style="min-width:420px"><thead><tr><th>User<th>Sessions<th>Limit</tr></thead><tbody>{urows}</tbody></table></div>'
            f'<div class=tablewrap><table aria-label="Slots per node" style="min-width:420px"><thead><tr><th>Node or environment<th>In use<th>Slots</tr></thead><tbody>{nrows}</tbody></table></div>'
            f'{forms}')


# ------------------------------------------------------------------ the summary strip (FLT-9)

def strip_html(base: str, who: str, group: str, state: str, data: dict) -> str:
    """The strip above a session list: a count per state, stuck, overlapping, spend today and slots. A count is a link that filters the
    list (`?state=...`, kept in the URL next to who and group); the active filter is shown as text with a "clear" link. `data` is
    `fleet.strip(...)`, so the numbers are `fleet.summary()` of the same rows."""
    import html
    from urllib.parse import urlencode
    e = html.escape
    sep = "&" if "?" in base else "?"

    def href(st: str) -> str:
        q = urlencode({k: v for k, v in (("who", who), ("group", group), ("state", st)) if v and not (k == "who" and v == "all")})
        return e(base + (sep + q if q else ""))

    def item(label: str, n, st: str) -> str:
        on = state == st
        body = f'{e(label)} <b>{n}</b>'
        if n is None:
            return f'<span class=sc title="not available yet">{e(label)} <b>n/a</b></span>'
        if on:
            return f'<span class="sc on" aria-current=true>{body} <a class=lnk href="{href("")}">clear</a></span>'
        return f'<a class=sc href="{href(st)}" title="Show only: {e(label)}">{body}</a>'
    by = data["by_state"]
    parts = [item(s, by.get(s, 0), s) for s in fleet.STATES] + [item("stuck", data["stuck"], "stuck"), item("overlapping", data.get("overlapping"), "overlapping")]
    sl = data.get("slots")
    parts.append(f'<a class=sc href="/nodes" title="Session slots in use on the nodes that have a limit">slots <b>{sl["used"]}/{sl["max"]}</b></a>' if sl
                 else '<span class=sc title="no node_slots limit is set">slots <b>no limit</b></span>')
    parts.append('<span class=sc title="no cost source yet">spend today <b>n/a</b></span>')
    return ('<style>.strip{display:flex;flex-wrap:wrap;gap:.35rem .5rem;margin:.4rem 0}.sc{padding:.15rem .6rem;border:1px solid var(--line);'
            'border-radius:999px;font-size:.85rem;color:CanvasText;text-decoration:none;white-space:nowrap}a.sc:hover{border-color:var(--accent)}'
            '.sc.on{border-color:var(--accent);background:var(--hover)}.sc b{font-variant-numeric:tabular-nums}</style>'
            f'<div class=strip role=group aria-label="Fleet summary">{"".join(parts)}</div>')
