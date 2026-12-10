#!/usr/bin/env python3
"""Report phase 1 requirements of docs/fleet/FLEET_SRS.md that no test marks with @pytest.mark.req("ID").

Report only for now: always exits 0."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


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
    missing = [i for i in want if i not in have]
    for i in missing:
        print(i)
    print(f"{len(want) - len(missing)} of {len(want)} phase 1 requirements covered, {len(missing)} uncovered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
