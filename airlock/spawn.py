"""Spawn sessions from a template (docs/fleet/FLEET_SRS.md LIF-1, LIF-2, FLT-11, NFR-2).

A template (config `templates:`) fixes the harness, image, egress profile, source-folder mounts, budget, TTLs and MCP list of a
session. A spawn request may only narrow it: a wider egress profile, a bigger budget, a mount or MCP server the template does not list,
or a different image is refused with a message that names the template and the setting; a request field this module does not know is
refused too, never ignored. Sessions are started one after the other through `session.start_session` (sandbox node) or
`gwsession.start_gateway_session` (PROD environment), so the F4 limits and the acting user apply exactly as for a start from the
tables, and the first refused start stops the rest and is reported with how many had started."""
from __future__ import annotations

import re

from . import fleet, gwsession, session, sshaccess, sources
from .audit import Audit
from .config import EGRESS_PROFILES, Config, ConfigError, redact

MAX_COUNT = 8
TASK_MAX = 2000
REQUEST_KEYS = {"template", "node", "count", "name", "group", "task", "egress", "image", "budget_usd", "mounts", "mcp"}
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class SpawnError(ConfigError):
    """A refused spawn request: the message says what was asked and what the template allows."""


def templates(cfg: Config) -> dict[str, dict]:
    return dict(getattr(cfg, "templates", None) or {})


def get_template(cfg: Config, name: str) -> dict:
    t = templates(cfg).get(name)
    if t is None:
        raise SpawnError(f"unknown template {name!r}; known: {', '.join(templates(cfg)) or 'none (define templates: in the config)'}")
    return t


def target_kind(cfg: Config, name: str) -> str:
    """`node` (a sandbox session on that node) or `environment` (a PROD gateway session). A name that is both is refused."""
    from . import envs
    is_node = any(n.name == name for n in cfg.nodes)
    is_env = any(x.name == name for x in envs.environments(cfg))
    if is_node and is_env:
        raise SpawnError(f"{name!r} is both a node and an environment; rename one of them")
    if is_node:
        return "node"
    if is_env:
        return "environment"
    raise SpawnError(f"unknown node {name!r}")


def _count(v) -> int:
    if isinstance(v, bool):
        raise SpawnError(f"count must be a whole number from 1 to {MAX_COUNT}")
    try:
        n = int(str(v).strip()) if not isinstance(v, int) else v
    except ValueError:
        raise SpawnError(f"count must be a whole number from 1 to {MAX_COUNT}") from None
    if not 1 <= n <= MAX_COUNT:
        raise SpawnError(f"count {n} is out of range: spawn 1 to {MAX_COUNT} sessions at once")
    return n


def _names(v, field: str, allowed: list[str], tname: str) -> list[str]:
    if isinstance(v, str):
        v = [x for x in re.split(r"[,\s]+", v) if x]
    if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
        raise SpawnError(f"{field} must be a list of names")
    extra = [x for x in dict.fromkeys(v) if x not in allowed]
    if extra:
        raise SpawnError(f"{field} {', '.join(extra)} not allowed: template {tname} allows {', '.join(allowed) or 'none'}. "
                         "A spawn can only narrow a template")
    return list(dict.fromkeys(v))


def plan(cfg: Config, req: dict) -> dict:
    """Validate a spawn request against its template and return what to start. Raises SpawnError (nothing has been started yet)."""
    if not isinstance(req, dict):
        raise SpawnError("the request must be an object")
    unknown = sorted(set(req) - REQUEST_KEYS)
    if unknown:
        raise SpawnError(f"unknown field(s) {', '.join(map(str, unknown))}: a spawn request may set only {', '.join(sorted(REQUEST_KEYS))}")
    tname = str(req.get("template") or "").strip()
    if not tname:
        raise SpawnError("choose a template")
    t = get_template(cfg, tname)
    node = str(req.get("node") or "").strip()
    if not node:
        raise SpawnError("choose a node")
    kind = target_kind(cfg, node)
    count = _count(req.get("count", 1) if req.get("count") not in (None, "") else 1)
    # --- the template cannot be loosened
    egress = req.get("egress") or t["egress"]
    if egress not in EGRESS_PROFILES:
        raise SpawnError(f"egress must be one of {', '.join(EGRESS_PROFILES)}")
    if EGRESS_PROFILES.index(egress) > EGRESS_PROFILES.index(t["egress"]):
        raise SpawnError(f"egress {egress!r} is wider than template {tname} allows ({t['egress']!r})")
    if kind == "environment" and egress != "model":
        raise SpawnError(f"template {tname}: a PROD (gateway) session reaches the model API only; use a template with egress: model")
    image = req.get("image") or t["image"]
    if image != t["image"]:
        raise SpawnError(f"image {image!r} is not template {tname}'s image ({t['image']!r}); a spawn cannot change the image")
    tb = t.get("budget_usd")
    budget = req.get("budget_usd")
    if budget in (None, ""):
        budget = tb
    else:
        try:
            budget = float(budget)
        except (TypeError, ValueError):
            raise SpawnError("budget_usd must be a number") from None
        if isinstance(req.get("budget_usd"), bool) or budget <= 0:
            raise SpawnError("budget_usd must be a positive number")
        if tb is not None and budget > tb:
            raise SpawnError(f"budget ${budget:g} is more than template {tname} allows (${tb:g})")
    allowed_mounts = list(t.get("mounts") or [])
    mounts = _names(req["mounts"], "mounts", allowed_mounts, tname) if req.get("mounts") not in (None, "") else allowed_mounts
    allowed_mcp = list(t.get("mcp") or [])
    mcp = _names(req["mcp"], "mcp", allowed_mcp, tname) if req.get("mcp") not in (None, "") else allowed_mcp
    # --- the free-text fields
    group = str(req.get("group") or "").strip()
    if group and not fleet.GROUP_RE.match(group):
        raise SpawnError("group: 1 to 64 letters, digits, space, dot, dash or underscore")
    task = CONTROL.sub(" ", str(req.get("task") or "")).strip()
    if len(task) > TASK_MAX:
        raise SpawnError(f"task is too long ({len(task)} characters, at most {TASK_MAX})")
    base = str(req.get("name") or "").strip()
    names = [""] * count
    if base:
        names = [base] if count == 1 else [f"{base}-{i}" for i in range(1, count + 1)]
        taken = session.list_sessions()
        for i, n in enumerate(names):
            try:
                sshaccess.check_name(n, f"new{i}", taken + [{"id": f"new{j}", "name": m} for j, m in enumerate(names) if j != i])
            except ConfigError as ex:
                raise SpawnError(str(ex)) from None
    ttl = {k: t[k] for k in ("idle_sleep_s", "remove_after_s") if k in t}
    ttl = {"idle_sleep_s": ttl.get("idle_sleep_s"), "remove_s": ttl.get("remove_after_s")} if ttl else None
    # mounts that are not enabled source folders on the target fail now, before the first start
    if mounts:
        have = sources.mounts(sandbox=kind == "node", nodes=[node] if kind == "node" else None)
        try:
            session.pick_mounts(have, mounts)
        except ConfigError as ex:
            raise SpawnError(f"template {tname}: {ex}") from None
    return {"template": tname, "kind": kind, "target": node, "count": count, "names": names, "group": group, "task": redact(task),
            "egress": egress, "image": image, "budget_usd": budget, "mounts": mounts, "mcp": mcp, "ttl": ttl, "harness": t["harness"]}


def spawn(cfg: Config, config_path, req: dict, user: str) -> dict:
    """Validate, then start `count` sessions one after the other as `user`. Returns
    {"ids": [...], "requested": n, "error": "" | message}: `error` is set when a start was refused or failed (a limit, a missing node
    login, docker), the sessions started before it keep running and are listed. A refused request raises SpawnError before anything starts."""
    audit = Audit("fleet")
    try:
        p = plan(cfg, req)
    except SpawnError as ex:
        audit.log("ui", "fleet.spawn_refused", user=user, template=str((req or {}).get("template", ""))[:64],
                  target=str((req or {}).get("node", ""))[:64], reason=redact(str(ex))[:300])
        raise
    tok = session.ACTING.set(user)
    ids: list[str] = []
    error = ""
    try:
        for i in range(p["count"]):
            fl = {"owner": user, "group": p["group"], "template": p["template"], "mcp": p["mcp"], "budget_usd": p["budget_usd"],
                  "ttl": p["ttl"], "task": p["task"], "name": p["names"][i], "harness": p["harness"], "egress": p["egress"]}
            try:
                if p["kind"] == "node":
                    st = session.start_session(cfg, [p["target"]], image=p["image"], mirrors=p["egress"] == "mirrors", fleet=fl,
                                               mount_names=p["mounts"])
                else:
                    st = gwsession.start_gateway_session(cfg, config_path, p["target"], image=p["image"], fleet=fl, mount_names=p["mounts"])
            except Exception as ex:          # noqa: BLE001 - a limit, a missing login, docker: stop here and say how far it got
                error = redact(str(ex))
                break
            ids.append(st["id"])
            Audit(st["id"]).log("controller", "session.spawn", user=user, template=p["template"], target=p["target"], index=i + 1,
                                count=p["count"], group=p["group"], task=p["task"], budget_usd=p["budget_usd"], egress=p["egress"],
                                image=p["image"], mounts=p["mounts"], mcp=p["mcp"])
    finally:
        session.ACTING.reset(tok)
        audit.log("ui", "fleet.spawn", user=user, template=p["template"], target=p["target"], requested=p["count"], started=ids,
                  error=error)
    return {"ids": ids, "requested": p["count"], "error": error}
