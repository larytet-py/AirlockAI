"""The terminal page in a real browser: text can be selected and copied, and box lines are not drawn as '_'."""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

from conftest import ROOT, SERVER, TOKEN, chromium_path
from fakes import RUNNING

pytestmark = pytest.mark.ui

LINE = "The quick brown fox jumps over the lazy dog 0123456789"


def drag_over_text(page):
    """Drag across the first text row with the real mouse and return (selection, clipboard)."""
    page.wait_for_function("term.buffer.active.length > 0 && term.buffer.active.getLine(0).translateToString(true).includes('quick')")
    box = page.locator("#t").bounding_box()
    w, h = page.evaluate("(()=>{const d=term._core._renderService.dimensions.css;return [d.cell.width,d.cell.height]})()")
    row = page.evaluate("(()=>{const b=term.buffer.active;for(let i=0;i<term.rows;i++){const l=b.getLine(b.viewportY+i);if(l&&l.translateToString(true).includes('quick'))return i}return 0})()")
    y = box["y"] + h * (row + 0.5)
    page.mouse.move(box["x"] + 5, y)
    page.mouse.down()
    page.mouse.move(box["x"] + w * 30, y, steps=8)
    page.mouse.up()
    page.wait_for_timeout(300)
    return page.evaluate("term.getSelection()"), page.evaluate("navigator.clipboard.readText().catch(()=>'')")


def term_page(browser, base, path, token=TOKEN):
    c = browser.new_context(viewport={"width": 1100, "height": 700}, permissions=["clipboard-read", "clipboard-write"])
    c.add_cookies([{"name": "airlock_ui", "value": token, "url": base}])
    return c, c.new_page()


@pytest.mark.parametrize("tracking", [False, True], ids=["app-not-reporting-the-mouse", "app-reporting-the-mouse"])
@pytest.mark.req("NFR-12")
def test_a_drag_selects_text_and_it_can_be_copied(app, browser, tracking):
    """tmux hides the mouse from the page (reporting off): a drag must still select. With reporting on (a TUI) the page still selects."""
    c, page = term_page(browser, app.url, "")
    data = ("\x1b[?1000h\x1b[?1006h" if tracking else "") + LINE + "\r\n"
    page.route_web_socket("**/sessions/*/ws*", lambda ws: ws.send(data.encode()))
    page.goto(f"{app.url}/sessions/{RUNNING}/term?cmd=shell", wait_until="networkidle")
    sel, clip = drag_over_text(page)
    assert "quick brown" in sel, repr(sel)
    assert "quick brown" in clip, repr(clip)
    c.close()


@pytest.mark.req("NFR-12")
def test_box_lines_are_not_underscores_in_the_page(app, browser):
    c, page = term_page(browser, app.url, "")
    data = "┌──────┐\r\n│ box  │\r\n└──────┘\r\n" + LINE + "\r\n"
    page.route_web_socket("**/sessions/*/ws*", lambda ws: ws.send(data.encode()))
    page.goto(f"{app.url}/sessions/{RUNNING}/term?cmd=shell", wait_until="networkidle")
    page.wait_for_function("term.buffer.active.getLine(0).translateToString(true).includes('┌')")
    assert "_" not in page.evaluate("term.buffer.active.getLine(0).translateToString(true)")
    c.close()


def _docker_image() -> bool:
    return bool(shutil.which("docker")) and subprocess.run(["docker", "image", "inspect", "airlock-agent:latest"], capture_output=True).returncode == 0


@pytest.fixture
def real_term(browser):
    """The real app, the real docker and a throwaway agent container, and the page opened with ?cmd=<mode>."""
    if not _docker_image():
        pytest.skip("no docker or no airlock-agent image (run `airlock image`)")
    sid = "ee11dd22"
    tmp = Path(tempfile.mkdtemp())
    home = tmp / "home"
    (home / "sessions" / sid / "inbox").mkdir(parents=True)
    (home / "sessions" / sid / "session.json").write_text(json.dumps({"id": sid, "status": "running", "mode": "sandbox", "nodes": ["N"], "workspace": str(tmp / "ws"), "started_at": time.time()}))
    cfg = tmp / "airlock.yaml"
    cfg.write_text("version: 1\nnodes:\n  - {name: N, host: 10.0.0.1}\n")
    name = f"air-agent-{sid}"
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--name", name, "--entrypoint", "sleep", "airlock-agent:latest", "infinity"], check=True, capture_output=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = dict(os.environ, AIRLOCK_HOME=str(home), AIRLOCK_CONFIG=str(cfg), AIRLOCK_USER="alice")
    proc = subprocess.Popen([sys.executable, "-c", SERVER, str(port), str(cfg), TOKEN], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(150):
            try:
                urllib.request.urlopen(base + "/", timeout=1)
            except urllib.error.HTTPError:
                break
            except OSError:
                time.sleep(0.2)
        c, page = term_page(browser, base, "")
        yield page, base, sid, name
        c.close()
    finally:
        proc.terminate()
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


@pytest.mark.req("NFR-12")
def test_real_tmux_shell_selects_copies_and_draws_lines(real_term):
    page, base, sid, name = real_term
    page.goto(f"{base}/sessions/{sid}/term?cmd=shell", wait_until="networkidle")
    page.wait_for_timeout(2500)
    page.keyboard.type(f"clear; echo '{LINE}'\n")
    sel, clip = drag_over_text(page)
    assert "quick brown" in sel and "quick brown" in clip, (sel, clip)


@pytest.mark.req("NFR-12")
def test_real_claude_command_runs_tmux_in_utf8_so_box_lines_are_not_underscores(real_term):
    """?cmd=claude starts tmux; the client must be UTF-8 (a POSIX locale makes tmux draw box lines as '_'), and a drag must still select."""
    page, base, sid, name = real_term
    page.goto(f"{base}/sessions/{sid}/term?cmd=claude", wait_until="networkidle")
    page.wait_for_timeout(5000)
    out = subprocess.run(["docker", "exec", name, "tmux", "list-clients", "-F", "#{client_utf8}"], capture_output=True, text=True).stdout.strip()
    assert out == "1", f"tmux client not UTF-8: {out!r}"
    rows = page.evaluate("(()=>{const b=term.buffer.active;const o=[];for(let i=0;i<b.length;i++)o.push(b.getLine(i).translateToString(true));return o})()")
    assert not any(set(r.strip()) == {"_"} and len(r.strip()) > 20 for r in rows), "a long run of '_' (box lines drawn as underscores)"
