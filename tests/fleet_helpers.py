"""Shared fakes for the fleet console tests (docs/fleet/FLEET_TESTPLAN.md section 2)."""
import json
import secrets
import time
from types import SimpleNamespace

SECRET = "sk-planted-0123456789"      # register_secret() it, then assert it is absent from every output


def fake_session(tmp, sid, mode, status="running", **kw):
    """A session state file under tmp/sessions/<sid>; extra fields (owner, group, template, mcp, ...) go into session.json."""
    d = tmp / "sessions" / sid
    d.mkdir(parents=True)
    st = {"id": sid, "status": status, "mode": mode, "nodes": [] if mode == "gateway" else ["JohnTestApi"], "workspace": str(tmp / "ws" / sid), **kw}
    (d / "session.json").write_text(json.dumps(st))
    (d / "inbox").mkdir()
    return st


class FakeDocker:
    """Stands in for session.docker: records argv, returns scripted stdout for the first script whose key is a prefix of argv.

    FakeDocker({("inspect",): "[]", ("exec", "c1", "tmux", "capture-pane"): "text"})

    A value may also be (returncode, stdout, stderr), e.g. (127, "", "executable file not found") for a container without tmux."""

    def __init__(self, script=None):
        self.script = {tuple(k): v for k, v in (script or {}).items()}
        self.calls: list[tuple] = []
        self.envs: list[dict | None] = []       # the `env=` of each call, parallel to `calls` (where a container's secret values may appear)
        self.inputs: list[str | None] = []      # the `input=` (stdin) of each call

    def __call__(self, *args, check=True, input=None, env=None, timeout=None):
        self.calls.append(args)
        self.envs.append(env)
        self.inputs.append(input)
        out = next((v for k, v in self.script.items() if args[:len(k)] == k), "")
        rc, out, err = out if isinstance(out, tuple) else (0, out, "")
        return SimpleNamespace(returncode=rc, stdout=out, stderr=err)

    def count(self, *prefix) -> int:
        return sum(1 for c in self.calls if c[:len(prefix)] == prefix)


class FakeClock:
    """Patches time.time; use `with FakeClock(...)` or pass pytest's monkeypatch."""

    def __init__(self, now=1_700_000_000.0):
        self.now = now
        self._orig = time.time

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def __enter__(self):
        time.time = self
        return self

    def __exit__(self, *exc):
        time.time = self._orig


def write_hook_state(session_dir, state, ts=None, detail=""):
    """Writes <session dir>/agent-state.json ({"state", "ts", "detail"})."""
    f = session_dir / "agent-state.json"
    f.write_text(json.dumps({"state": state, "ts": time.time() if ts is None else ts, "detail": detail}))
    return f


def fake_approval(inbox, tool="kubectl_get", risk="read", args=None, state="pending"):
    """Writes inbox/approvals/<id>.json in the ApprovalQueue record format; returns the record."""
    d = inbox / "approvals"
    d.mkdir(parents=True, exist_ok=True)
    rec = {"id": secrets.token_hex(6), "tool": tool, "args": args or {}, "risk": risk, "state": state, "ts": time.time()}
    (d / f"{rec['id']}.json").write_text(json.dumps(rec))
    return rec
