"""Check docs/security/asvs.md, and write its summary table.

Every ASVS 5.0 Level 1 and 2 requirement must appear once, under its chapter, with
one of four statuses; every linked file must exist; the summary must match the
rows. `dev.py asvs` writes the summary, `dev.py lint` runs this with --check.
"""

import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "security" / "asvs.md"
# Level 1 and 2 requirements in ASVS 5.0.0, by chapter: a requirement left out, or
# one added that the standard does not have, changes a count.
EXPECTED = {
    1: 27, 2: 11, 3: 19, 4: 10, 5: 9, 6: 35, 7: 18, 8: 7, 9: 7,
    10: 29, 11: 14, 12: 9, 13: 13, 14: 9, 15: 13, 16: 16, 17: 7,
}  # fmt: skip
STATUSES = ("Met", "Partial", "Gap", "N/A")
ROW = re.compile(r"^\| (\d+)\.(\d+)\.(\d+) \| ([12]) \| ([^|]+) \| (Met|Partial|Gap|N/A) \| (.+) \|$")
MARK = "<!-- summary:"


def main() -> None:
    check = "--check" in sys.argv
    text = DOC.read_text(encoding="utf-8")
    problems, seen = [], set()
    counts: dict[int, Counter] = {}
    names: dict[int, str] = {}
    chapter = 0
    for n, line in enumerate(text.splitlines(), 1):
        if heading := re.match(r"^## V(\d+) (.+)$", line):
            chapter = int(heading[1])
            names[chapter] = heading[2]
            counts[chapter] = Counter()
            continue
        if not re.match(r"^\| \d", line):
            continue
        row = ROW.match(line)
        if not row:
            problems.append(f"line {n}: not a requirement row: {line[:60]}")
            continue
        rid = ".".join(row.group(1, 2, 3))
        if int(row[1]) != chapter:
            problems.append(f"line {n}: {rid} is under V{chapter}")
        if rid in seen:
            problems.append(f"line {n}: {rid} appears twice")
        seen.add(rid)
        if len(row[7].strip()) < 3:
            problems.append(f"line {n}: {rid} has no evidence or gap")
        counts[chapter][row[6]] += 1
    for number, expected in EXPECTED.items():
        found = sum(counts.get(number, Counter()).values())
        if found != expected:
            problems.append(f"V{number}: {found} requirements, the standard has {expected} at Levels 1 and 2")
    for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", text):
        if not target.startswith(("http://", "https://")) and not (DOC.parent / target).exists():
            problems.append(f"link to a missing file: {target}")

    rows = [
        f"| V{c} {names[c]} | " + " | ".join(str(counts[c][s]) for s in STATUSES) + " |"
        for c in sorted(counts)
    ]
    total = Counter()
    for c in counts.values():
        total.update(c)
    rows.append("| **All** | " + " | ".join(f"**{total[s]}**" for s in STATUSES) + " |")
    start = text.index(MARK)
    end = text.index("\n\n", start)
    head = text[:start]
    for _ in range(3):  # the marker, the header row, the separator row
        head = text[: text.index("\n", len(head)) + 1]
    written = head + "\n".join(rows) + text[end:]
    if check:
        if written != text:
            problems.append("the summary table is out of date: run `dev.py asvs`")
        if problems:
            sys.exit("asvs.md:\n  " + "\n  ".join(problems))
        print(
            f"asvs.md: {sum(total.values())} requirements, " + ", ".join(f"{total[s]} {s}" for s in STATUSES)
        )
        return
    if problems:
        sys.exit("asvs.md:\n  " + "\n  ".join(problems))
    DOC.write_text(written, encoding="utf-8", newline="\n")
    print("wrote the summary in", DOC.relative_to(ROOT))


if __name__ == "__main__":
    main()
