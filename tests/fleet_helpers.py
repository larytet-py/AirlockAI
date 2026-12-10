"""Shared fakes for the fleet console tests (docs/fleet/FLEET_TESTPLAN.md section 2)."""
import hashlib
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


class GitDocker(FakeDocker):
    """A FakeDocker that answers the `docker exec air-agent-<sid> ...` calls of changes and gate (F8), ignoring `-e K=V` and `-w DIR` options
    and the `git -c k=v` options so a test describes only what is asked.

        repos = {sid: {"/src/app": {"numstat": "1\\t2\\tf.py\\0", "untracked": "new.py\\0", "origin": "https://x.test/a/b.git"}}}
        gate  = {sid: {"pytest -q": (0, "3 passed\\n", "")}}       # the command text -> (returncode, stdout, stderr)
    `self.execs` records (sid, norm argv, workdir) of every exec; `self.gate_calls` the argv of `sh -c` runs; `self.stopped` any stop/rm/kill."""

    def __init__(self, repos=None, gate=None, script=None):
        super().__init__(script)
        self.repos, self.gate = repos or {}, gate or {}
        self.execs: list[tuple] = []
        self.gate_calls: list[tuple] = []
        self.stopped: list[tuple] = []
        self.fail: dict[tuple, tuple] = {}      # (sid, "diff"|"find"|...) -> (rc, out, err)
        self.hang: set[str] = set()             # commands that "time out" (rc 124)
        self.down: set[str] = set()             # session ids whose agent container is "gone" (every other one asked about is up)

    @staticmethod
    def strip(args):
        out, i = [], 0
        while i < len(args):
            if args[i] in ("-e", "-w") and out[:1] == ["exec"] and not any(x.startswith("air-agent-") for x in out):
                i += 2
                continue
            out.append(args[i])
            i += 1
        return tuple(out)

    def __call__(self, *args, check=True, input=None, env=None, timeout=None):
        from types import SimpleNamespace
        if args[:1] in (("stop",), ("rm",), ("kill",)):
            self.stopped.append(args)
        if args[:1] == ("inspect",) and ("inspect",) not in self.script:
            names = [a for a in args if a.startswith("air-agent-") and a[len("air-agent-"):] not in self.down]
            self.calls.append(args)
            return SimpleNamespace(returncode=0, stdout="".join(f"/{n} true\n" for n in names), stderr="")
        if args[:1] == ("stats",) and ("stats",) not in self.script:
            self.calls.append(args)
            return SimpleNamespace(returncode=0, stdout="".join(f"{a}|1%|10MiB / 1GiB\n" for a in args if a.startswith("air-agent-")), stderr="")
        if args[:1] != ("exec",) or len(args) < 3:
            return super().__call__(*args, check=check, input=input, env=env, timeout=timeout)
        self.calls.append(args)
        self.envs.append(env)
        self.inputs.append(input)
        wd = args[args.index("-w") + 1] if "-w" in args else ""
        norm = self.strip(args)
        sid = norm[1].removeprefix("air-agent-")
        cmd = norm[2:]
        self.execs.append((sid, cmd, wd))
        R = lambda rc=0, out="", err="": SimpleNamespace(returncode=rc, stdout=out, stderr=err)   # noqa: E731
        if cmd[:1] == ("find",):
            if (sid, "find") in self.fail:
                return R(*self.fail[(sid, "find")])
            return R(0, "".join(p + "/.git\0" for p in (self.repos.get(sid) or {})))
        if cmd[:1] == ("git",):
            i, rest = 1, []
            while i < len(cmd):
                if cmd[i] == "-c":
                    i += 2
                    continue
                rest.append(cmd[i])
                i += 1
            assert rest[0] == "-C"
            path, sub = rest[1], rest[2:]
            repo = (self.repos.get(sid) or {}).get(path)
            if repo is None or repo.get("notgit"):
                return R(128, "", "fatal: not a git repository (or any of the parent directories): .git")
            if sub[0] == "diff":
                if (sid, "diff") in self.fail:
                    return R(*self.fail[(sid, "diff")])
                if "HEAD" in sub and repo.get("nohead"):
                    return R(128, "", "fatal: bad revision 'HEAD'")
                return R(0, repo.get("numstat", ""))
            if sub[0] == "ls-files":
                return R(0, repo.get("untracked", ""))
            if sub[0] == "config":
                return R(0, repo["origin"] + "\n") if repo.get("origin") else R(1)
            return R()
        if cmd[:1] == ("timeout",):                      # timeout -k 10 N sh -c CMD
            self.gate_calls.append(cmd)
            c = cmd[-1]
            if c in self.hang:
                return R(124, "", "")
            rc, out, err = (self.gate.get(sid) or {}).get(c, (0, "", ""))
            return R(rc, out, err)
        return super().__call__(*args, check=check, input=input, env=env, timeout=timeout) if False else R()


def write_chain(home, sid, events, ts0=1_700_000_000.0):
    """A hash-chained audit file `<home>/audit/<sid>.jsonl` written directly (Audit.log re-reads the file per record, so 20,000 events
    through it is quadratic). `events` are (actor, kind, payload) tuples; the record format is exactly Audit.log's."""
    p = home / "audit" / f"{sid}.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    prev, out = "0" * 64, []
    for n, (actor, kind, payload) in enumerate(events):
        body = {"ts": ts0 + n, "actor": actor, "kind": kind, "payload": payload, "prev": prev}
        body["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        prev = body["hash"]
        out.append(json.dumps(body))
    p.write_text("\n".join(out) + "\n")
    return p
