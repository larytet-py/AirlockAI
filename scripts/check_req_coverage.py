#!/usr/bin/env python3
"""Report phase 1 requirements of docs/fleet/FLEET_SRS.md that no test marks with @pytest.mark.req("ID").

Exits 1 when a phase 1 requirement is uncovered and not waived (test plan section 5, release exit criterion). WAIVED lists IDs that
cannot be tested yet and why; they are printed as waived and never counted as covered."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WAIVED: dict[str, str] = {
    "API-4": "hook installation for Claude Code is not built: the session directory is mounted read-only into the agent container, so a hook "
             "cannot write agent-state.json there; needs a design decision (writable state path) and is reported, not guessed",
}


def phase1_ids(srs: Path) -> list[str]:
    ids = []
    for line in srs.read_text().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 5 and re.fullmatch(r"[A-Z]+-\d+", cells[0]) and cells[3] == "1":
            ids.append(cells[0])
    return ids


def marked_ids(tests: Path) -> set[str]:
    found = set()
    for f in tests.rglob("*.py"):
        for m in re.finditer(r"""req\(\s*((?:["'][A-Z]+-\d+["']\s*,?\s*)+)\)""", f.read_text()):
            found.update(re.findall(r"[A-Z]+-\d+", m.group(1)))
    return found


def main() -> int:
    want = phase1_ids(ROOT / "docs" / "fleet" / "FLEET_SRS.md")
    have = marked_ids(ROOT / "tests")
    missing = [i for i in want if i not in have and i not in WAIVED]
    waived = [i for i in want if i not in have and i in WAIVED]
    for i in missing:
        print(i)
    for i in waived:
        print(f"{i} (waived: {WAIVED[i]})")
    covered = sum(i in have for i in want)
    print(f"{covered} of {len(want)} phase 1 requirements covered, {len(missing)} uncovered, {len(waived)} waived")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
