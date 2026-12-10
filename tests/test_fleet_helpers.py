"""The fleet test helpers work as documented."""
import json
import time

import pytest
from fleet_helpers import SECRET, FakeClock, FakeDocker, fake_approval, fake_session, write_hook_state

from airlock import gateway

pytestmark = pytest.mark.req("NFR-11")


def test_fake_session_writes_state_with_extra_fields(tmp_path):
    st = fake_session(tmp_path, "aaaaaa11", "sandbox", owner="alice", group="g1")
    on_disk = json.loads((tmp_path / "sessions" / "aaaaaa11" / "session.json").read_text())
    assert on_disk == st and st["owner"] == "alice" and st["status"] == "running"


def test_fake_docker_records_and_scripts_by_prefix():
    d = FakeDocker({("inspect",): "INSPECT", ("exec", "c1", "git"): "DIFF"})
    assert d("inspect", "c1").stdout == "INSPECT"
    assert d("exec", "c1", "git", "diff").stdout == "DIFF"
    assert d("stats").stdout == ""
    assert d.count("inspect") == 1 and len(d.calls) == 3


def test_fake_clock_patches_and_restores_time():
    real = time.time
    with FakeClock(100.0) as clock:
        assert time.time() == 100.0
        clock.advance(5)
        assert time.time() == 105.0
    assert time.time is real


def test_write_hook_state(tmp_path):
    f = write_hook_state(tmp_path, "working", ts=12.5, detail="x")
    assert json.loads(f.read_text()) == {"state": "working", "ts": 12.5, "detail": "x"}


def test_fake_approval_is_readable_by_the_real_queue(tmp_path):
    rec = fake_approval(tmp_path, "kubectl_get", "read")
    listed = gateway.list_approvals(tmp_path)
    assert [a["id"] for a in listed] == [rec["id"]] and listed[0]["tool"] == "kubectl_get"


def test_secret_constant():
    assert SECRET == "sk-planted-0123456789"
