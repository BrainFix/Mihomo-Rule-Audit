#!/usr/bin/env python3
"""Compare a successful audit with its previous successful snapshot."""
import argparse
import csv
import json
from pathlib import Path

def read_table(path):
    with path.open(encoding="utf-8", newline="") as file:
        reader = csv.reader(file, delimiter="\t")
        return next(reader), {tuple(row) for row in reader}

def write_table(path, header, rows):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, delimiter="\t")
        writer.writerow(header)
        writer.writerows(sorted(rows))

def compare(current, previous):
    output = current / "changes.md"
    if not previous or not (previous / "manifest.json").is_file():
        output.write_text("# Changes\n\nNo previous successful snapshot. This run establishes a baseline.\n", encoding="utf-8")
        print("No previous snapshot; baseline established.")
        return
    old = json.loads((previous / "manifest.json").read_text(encoding="utf-8"))
    new = json.loads((current / "manifest.json").read_text(encoding="utf-8"))
    changed = [n for n in sorted(set(old) | set(new)) if old.get(n) != new.get(n)]
    warnings = []
    lines = ["# Changes since previous successful audit", "", f"Changed sources: {len(changed)}", ""]
    for n in changed:
        before = old.get(n, {}).get("entries", 0)
        after = new.get(n, {}).get("entries", 0)
        lines.append(f"- {n}: {before} → {after} entries")
        if n in old and (n not in new or (before >= 100 and after < before * 0.7)):
            warnings.append(f"{n}: significant shrink or removal ({before} → {after})")
    review = 0
    for kind in ("domain", "ip"):
        filename = f"{kind}-overlaps.tsv"
        h1, a = read_table(previous / filename)
        h2, b = read_table(current / filename)
        if h1 != h2:
            raise ValueError(f"{kind}: report schema changed; manual baseline review required")
        added, removed = b - a, a - b
        write_table(current / f"new-{filename}", h2, added)
        write_table(current / f"removed-{filename}", h2, removed)
        lines += ["", f"## {kind.title()} overlaps", f"- Added: {len(added)}", f"- Removed: {len(removed)}"]
        if kind == "domain":
            candidates = {row for row in added if row[-1] in ("review-adlist", "partially-excepted")}
            review = len(candidates)
            write_table(current / "new-adlist-review.tsv", h2, candidates)
            lines.append(f"- New or changed Adlist candidates requiring review: {review}")
    if (current / "lifecycle.json").is_file():
        now = json.loads((current / "lifecycle.json").read_text(encoding="utf-8"))
        before = json.loads((previous / "lifecycle.json").read_text(encoding="utf-8")) if (previous / "lifecycle.json").is_file() else None
        lines += ["", "## Decision lifecycle"]
        for kind in ("approved", "rejected"):
            active, archived = now[kind]["active"], now[kind]["archived"]
            lines.append(f"- {kind}: {len(active)} active, {len(archived)} archived")
            if before is not None:
                def keys(items):
                    return {(i["type"], i["value"]) for i in items}
                for label, changed_rules in (
                    ("Archived", keys(before[kind]["active"]) & keys(archived)),
                    ("Restored", keys(before[kind]["archived"]) & keys(active))):
                    for typ, value in sorted(changed_rules):
                        lines.append(f"  - {label}: {typ} {value}")
        lines.append(f"- Technical fallback www.ru: {now['technical_fallback']}")
    if warnings:
        lines += ["", "## Safety warnings", *["- " + w for w in warnings]]
    if not changed and not review:
        lines += ["", "No upstream source changes detected."]
    output.write_text("\n".join(lines)+"\n", encoding="utf-8")
    print("\n".join(lines))
    if warnings:
        raise SystemExit("Safety guard: significant source shrink; inspect before publication.")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--current", type=Path, required=True)
    p.add_argument("--previous", type=Path)
    args = p.parse_args()
    compare(args.current, args.previous)
