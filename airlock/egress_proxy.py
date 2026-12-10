"""Egress gateway: HTTP CONNECT proxy that tunnels only to an exact host:port allowlist.

Runs in its own container with two networks (agent-internal and outbound). Stdlib only, so it
runs in a plain python image. ALLOW="api.anthropic.com:443,10.0.1.11:22"

ALLOW_FILE=/egress/allow adds a file of `host:port` lines (an MCP registry server per line) that is read on every connection, so the
controller can add or remove a server of a running session by replacing the file. A missing or unreadable file adds nothing.

DENIED_LOG=/egress-log/denied: a bounded record of refused CONNECTs (NET-6). At most DENIED_MAX targets, one JSON line each
({"ts", "target", "count", "reason"}, repeats of a target are folded into its count), written as a whole to a temporary file and renamed,
so the file never grows past about DENIED_MAX * 250 bytes whatever the agent does. The controller reads it and writes the audit events.
A refused CONNECT answers 403 with a short text that names the MCP tool `request_access` (NET-8).
"""
import asyncio
import ipaddress
import json
import os
import re
import socket
import sys
import time

ALLOW = {a.strip().lower() for a in os.environ.get("ALLOW", "").split(",") if a.strip()}
ALLOW_FILE = os.environ.get("ALLOW_FILE", "")
DENIED_LOG = os.environ.get("DENIED_LOG", "")
DENIED_MAX = 200
DENIED_FLUSH_S = 2.0
_denied: dict = {}              # target -> [count, first ts, last ts, reason]
_dirty = False
BAD_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10")]


def allowed(target):
    if target in ALLOW:
        return True
    if not ALLOW_FILE:
        return False
    try:
        with open(ALLOW_FILE) as f:
            return target in {ln.strip().lower() for ln in f if ln.strip()}
    except OSError:
        return False


def log(*a):
    print(*a, flush=True)


def clean_target(target):
    """The CONNECT target as text that is safe to log and to show: lower-case, printable ASCII only, at most 100 characters."""
    return re.sub(r"[^a-z0-9._\-\[\]:]", "?", str(target).lower())[:100]


def note_denied(target, reason):
    """Count one refused CONNECT. Bounded: at most DENIED_MAX targets are kept (the least recently refused one makes room)."""
    global _dirty
    if not DENIED_LOG:
        return
    t, now = clean_target(target), time.time()
    e = _denied.get(t)
    if e:
        e[0] += 1
        e[2], e[3] = now, reason
    else:
        if len(_denied) >= DENIED_MAX:
            del _denied[min(_denied, key=lambda k: _denied[k][2])]
        _denied[t] = [1, now, now, reason]
    _dirty = True


def flush_denied():
    """Write the whole table (temp file, then rename). Returns True when something was written."""
    global _dirty
    if not DENIED_LOG or not _dirty:
        return False
    _dirty = False
    tmp = DENIED_LOG + ".tmp"
    try:
        with open(tmp, "w") as f:
            for t, (c, _first, last, why) in sorted(_denied.items(), key=lambda kv: kv[1][2]):
                f.write(json.dumps({"ts": round(last, 3), "target": t, "count": c, "reason": why}) + "\n")
        os.replace(tmp, DENIED_LOG)
    except OSError as e:
        _dirty = True
        log("denied log not written:", e)
        return False
    return True


def forbidden(target):
    body = (f"airlock: the connection to {clean_target(target)} is not allowed from this session. "
            "To ask for access, call the MCP tool request_access with host, port and reason; a person decides.\n").encode()
    return (b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n" + body)


async def flusher():
    while True:
        await asyncio.sleep(DENIED_FLUSH_S)
        flush_denied()


def literal_ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def handle(cr, cw):
    peer = cw.get_extra_info("peername")
    try:
        head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), 15)
        first = head.split(b"\r\n", 1)[0].decode(errors="replace")
        parts = first.split()
        if len(parts) != 3 or parts[0].upper() != "CONNECT":
            log("DENY non-connect", peer, first[:80])
            cw.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        target = parts[1].lower()
        host, _, port = target.rpartition(":")
        host = host.strip("[]")
        if not allowed(target):
            log("DENY", peer, clean_target(target))
            note_denied(target, "not-allowed")
            cw.write(forbidden(target))
            return
        if literal_ip(host) is None:  # a hostname must not resolve into loopback / metadata ranges
            infos = await asyncio.get_running_loop().getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
            if any(any(ipaddress.ip_address(i[4][0]) in n for n in BAD_NETS) for i in infos):
                log("DENY resolves-to-blocked-range", peer, clean_target(target))
                note_denied(target, "resolves-blocked-range")
                cw.write(forbidden(target))
                return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(host, int(port)), 15)
        except Exception as e:
            log("FAIL", peer, target, e)
            cw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            return
        log("ALLOW", peer, target)
        cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await cw.drain()
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
    except Exception as e:
        log("ERR", peer, repr(e))
    finally:
        try:
            cw.close()
        except Exception:
            pass


def relays():
    """RELAY="8766=172.20.0.1:41234": plain TCP forward of one listening port to one fixed address (the host's git MCP)."""
    out = {}
    for item in filter(None, os.environ.get("RELAY", "").split(",")):
        lp, _, target = item.partition("=")
        host, _, port = target.rpartition(":")
        out[int(lp)] = (host, int(port))
    return out


def relay_handler(host, port):
    async def h(cr, cw):
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port), 15)
        except Exception as e:
            log("RELAY FAIL", host, port, e)
            cw.close()
            return
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
    return h


async def main():
    srv = await asyncio.start_server(handle, "0.0.0.0", 3128)
    rel = [await asyncio.start_server(relay_handler(h, p), "0.0.0.0", lp) for lp, (h, p) in relays().items()]
    log("egress proxy up; allow =", sorted(ALLOW), "relay =", relays())
    async with srv:
        await asyncio.gather(srv.serve_forever(), flusher(), *(r.serve_forever() for r in rel))


if __name__ == "__main__":
    if not ALLOW:
        sys.exit("ALLOW is empty")
    asyncio.run(main())
