"""T-F11-14: network access with a real docker: refused, ask, granted, revoked (docs/fleet/FLEET_TESTPLAN.md).

Run:  uv run pytest -m integration tests/test_netaccess_docker.py     (skips without a docker daemon or the python:3.12-slim image)
The agent side is a client container on an internal network that speaks CONNECT to `egress:3128`, like the agent's HTTPS_PROXY; the target
is a throw-away http.server container on the outbound network with the name target.example.test. The request is filed through the same
function the MCP tool calls; the transport of the tool (relay and bearer token) is covered by the unit tests of gwserver and gitmcp."""
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from airlock import audit, mcpreg, netaccess, session
from fleet_helpers import fake_session

pytestmark = pytest.mark.integration
IMAGE = "python:3.12-slim"
ROOT = Path(__file__).resolve().parent.parent
CLIENT = ("import socket,sys;s=socket.create_connection(('egress',3128),5);t='target.example.test:8080';"
          "s.sendall(('CONNECT '+t+' HTTP/1.1\\r\\nHost: '+t+'\\r\\n\\r\\n').encode());d=b''\n"
          "while b'\\r\\n\\r\\n' not in d:\n    c=s.recv(4096)\n    if not c: break\n    d+=c\n"
          "print(d.decode(errors='replace'))")


def docker(*a, check=True):
    return subprocess.run(["docker", *a], capture_output=True, text=True, check=check, timeout=120)


@pytest.fixture
def stack(tmp_path, monkeypatch):
    if not shutil.which("docker") or subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"needs docker and the image {IMAGE}")
    monkeypatch.setattr(session, "SESSIONS", tmp_path / "sessions")
    monkeypatch.setattr(audit, "HOME", tmp_path / "home")
    monkeypatch.setenv("AIRLOCK_NET_RESOLVE", "off")
    monkeypatch.setenv("AIRLOCK_USER", "alice")
    (tmp_path / "sessions").mkdir()
    tag = uuid.uuid4().hex[:8]
    sid = "ee" + tag[:6]
    fake_session(tmp_path, sid, "sandbox", owner="alice", egress_file=True, allow_base=["api.anthropic.com:443"], allow=["api.anthropic.com:443"],
                 started_at=time.time())
    out, internal, eg, tgt = f"airt-out-{tag}", f"airt-in-{tag}", f"airt-egress-{tag}", f"airt-target-{tag}"
    made = []
    try:
        docker("network", "create", out)
        made.append(("network", out))
        docker("network", "create", "--internal", internal)
        made.append(("network", internal))
        docker("run", "-d", "--name", tgt, "--network", out, "--network-alias", "target.example.test", IMAGE, "python", "-m", "http.server", "8080")
        made.append(("container", tgt))
        docker("run", "-d", "--name", eg, "--network", out, "--user", "65534:65534", "--read-only", "--cap-drop", "ALL", "--security-opt",
               "no-new-privileges", "-e", "ALLOW=api.anthropic.com:443", *mcpreg.egress_args(sid), "-v", f"{ROOT / 'airlock' / 'egress_proxy.py'}:/egress_proxy.py:ro",
               IMAGE, "python", "/egress_proxy.py")
        made.append(("container", eg))
        docker("network", "connect", "--alias", "egress", internal, eg)
        time.sleep(2)

        def connect() -> str:
            return docker("run", "--rm", "--network", internal, IMAGE, "python", "-c", CLIENT).stdout

        yield type("Stack", (), {"sid": sid, "eg": eg, "connect": staticmethod(connect), "tmp": tmp_path})
    finally:
        for kind, name in reversed(made):
            docker("rm", "-f", name, check=False) if kind == "container" else docker("network", "rm", name, check=False)


@pytest.mark.req("NET-1")
@pytest.mark.req("NET-3")
@pytest.mark.req("NET-7")
def test_refused_then_asked_then_granted_then_revoked(stack):
    sid = stack.sid
    first = stack.connect()
    assert " 403 " in first.splitlines()[0]                                              # default deny
    assert not docker("exec", stack.eg, "sh", "-c", "echo x >> /egress/allow", check=False).returncode == 0     # the allow file is read-only there
    r = netaccess.file_request(sid, "target.example.test", 8080, "integration test")
    assert r["status"] == "pending" and stack.connect().splitlines()[0].find(" 403 ") > 0   # filing grants nothing
    netaccess.decide(None, sid, r["id"], "approved", "alice")
    assert " 200 " in stack.connect().splitlines()[0]                                    # the grant is used on the next connection, no restart
    netaccess.revoke(sid, "test", "alice")
    assert " 403 " in stack.connect().splitlines()[0]                                    # revoked: closed again
    time.sleep(3)                                                                        # the proxy writes its denied log every 2 s
    netaccess.sweep(None, force=True)
    denied = [e for e in audit.Audit(sid).path.read_text().splitlines() if '"egress.denied"' in e]
    assert denied and "target.example.test" in denied[0]
