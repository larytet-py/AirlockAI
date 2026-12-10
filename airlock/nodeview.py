"""The Nodes view (docs/fleet/FLEET_SRS.md NOD-1, NOD-2): one row per node joining the live ssh status (`nodestats`: load, cores,
memory, disk), the EC2 instance state (`awsimport`) and the session slots in use against `fleet.node_slots`.

A node that cannot be probed is `unreachable` and the rest of the page is unaffected; an AWS failure only removes the EC2 state of the
rows (NFR-7). Red thresholds are decided here, once, and carry a text marker so colour is never the only signal (NFR-9):
load above the core count, disk at or above 85 percent. Text that comes from a node is already reduced to plain values by
`nodestats.parse`; it is still escaped wherever it is rendered."""
from __future__ import annotations

import time

from . import awsimport, fleet, nodestats
from .config import Config, redact

DISK_RED_PCT = 85
BUSY_EC2 = ("pending", "stopping", "rebooting", "shutting-down")


def _pct(v: str | None) -> int | None:
    try:
        return int(str(v).rstrip("%"))
    except ValueError:
        return None


def _probe(cfg: Config) -> dict[str, dict]:
    try:
        return nodestats.collect(cfg.nodes)
    except Exception:   # noqa: BLE001 - one probe that blows up must not take the others down
        out = {}
        for n in cfg.nodes:
            try:
                out.update(nodestats.collect([n]))
            except Exception as ex:   # noqa: BLE001
                out[n.name] = {"up": False, "error": redact(f"probe failed: {ex}")[:200]}
        return out


def _ec2(cfg: Config) -> tuple[dict[str, str], str]:
    """({node: state}, error text). An AWS failure is an empty map and a short reason: the rows then show ssh status only."""
    try:
        return awsimport.instance_states(cfg, cfg.nodes), ""
    except Exception as ex:   # noqa: BLE001 - AWS is optional here
        return {}, redact(str(ex))[:200]


def node_row(node, st: dict, ec2: str, used: int, limit: int | None) -> dict:
    """One node: the probe result `st`, its EC2 state, and `used` visible sessions against `limit` slots (None: no limit)."""
    up = bool(st.get("up"))
    load1, cores = st.get("load1"), st.get("cores")
    warnings: list[str] = []
    load_hot = bool(up and load1 is not None and cores and load1 > cores)
    if load_hot:
        warnings.append(f"load {load1:.2f} above {cores} cores")
    disks = []
    for d in st.get("disks") or []:
        pct = _pct(d.get("pct"))
        hot = pct is not None and pct >= DISK_RED_PCT
        if hot:
            warnings.append(f"disk {d['mount']} {pct}% full")
        disks.append({"mount": d["mount"], "used": d["used"], "size": d["size"], "pct": d["pct"], "hot": hot})
    full = limit is not None and used >= limit
    if full:
        warnings.append(f"all {limit} slots taken")
    state = "up" if up else ("starting" if ec2 in BUSY_EC2 else "stopped" if ec2 == "stopped" else "unreachable")
    return {"name": node.name, "host": st.get("host") or node.host, "ip": st.get("ip"), "instance_id": node.resolved_instance_id() or None,
            "state": state, "up": up, "ec2_state": ec2 or None, "error": None if up else redact(str(st.get("error") or ""))[:200] or None,
            "load1": load1, "load5": st.get("load5"), "load15": st.get("load15"), "cores": cores, "tasks": st.get("tasks"),
            "mem_total": st.get("mem_total"), "mem_used": st.get("mem_used"), "disks": disks,
            "load_hot": load_hot, "disk_hot": any(d["hot"] for d in disks),
            "slots": {"used": used, "max": limit, "full": full}, "warnings": warnings,
            "can_start": ec2 == "stopped"}


def snapshot(cfg: Config, user: str | None = None) -> dict:
    """What `GET /api/fleet/nodes` and `airlock nodes --json` return. Slot use counts only the sessions `user` may see (a hidden
    session never shows in a count); the limits are capacity and are shown to everyone."""
    user = user or fleet.acting()
    stats = _probe(cfg)
    ec2, ec2_err = _ec2(cfg)
    slots = (getattr(cfg, "fleet", None) or {}).get("node_slots") or {}
    held = [s for s in fleet._holding(time.time()) if fleet.can(user, "see", s, cfg)]
    rows = [node_row(n, stats.get(n.name) or {"up": False, "error": "no status"}, ec2.get(n.name, ""),
                     sum(n.name in fleet._targets(s) for s in held), slots.get(n.name)) for n in cfg.nodes]
    return {"nodes": rows, "ec2_error": ec2_err or None,
            "summary": {"total": len(rows), "up": sum(r["state"] == "up" for r in rows), "stopped": sum(r["state"] == "stopped" for r in rows),
                        "unreachable": sum(r["state"] == "unreachable" for r in rows), "warnings": sum(bool(r["warnings"]) for r in rows)}}
