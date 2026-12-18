"""Turns generated traffic into a dataset: one row per client and minute, with a
label, a split and checks that the split does not leak.

Features come from the gateway's own code (`gateway features`), so training and
live scoring compute them the same way.
"""

import hashlib
import json
import statistics
import subprocess
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from aegis_ml import generate

FEATURES_V1 = [
    "request_frequency", "failed_auth_ratio", "unique_endpoints", "avg_request_size", "unique_ips",
    "denied_ratio", "mean_interval", "unusual_hour", "status_entropy", "distinct_user_agents",
]  # fmt: skip
FEATURES_V2 = [
    *FEATURES_V1,
    "schema_violation_ratio",
    "distinct_object_ids",
    "id_sequentiality",
    "interval_cv",
]
# Days of the 14 that each split covers. Validation and test come later than training.
DAYS = {"train": range(8), "validation": range(8, 10), "test": range(10, 14)}
# Normal clients are divided by name as well, so that none is seen in two splits.
SHARES = (("train", 50), ("validation", 20), ("test", 30))
FILES = ("events.jsonl", "labels.jsonl", "rows.jsonl", "dataset.jsonl")


class Leak(Exception):
    """The split would let a model see the answer."""


def features(events: Path, rows: Path, program: str = "/usr/local/bin/gateway") -> None:
    with events.open("rb") as src, rows.open("wb") as out:
        subprocess.run([program, "features"], stdin=src, stdout=out, check=True, timeout=600)


def groups(labels: dict[str, dict]) -> dict[str, str]:
    """A split for each normal client. Within each kind of client the names are put in
    a fixed order by hash and divided by the shares, so that a few busy machines
    cannot all fall into one split. Independent of the seed."""
    kinds: dict[str, set] = defaultdict(set)
    for item in labels.values():
        if item["label"] == "normal":
            kinds[item["family"]].add(item["unit"])
    chosen = {}
    for names in kinds.values():
        ordered = sorted(names, key=lambda n: hashlib.sha256(n.encode()).hexdigest())
        edge, start = 0.0, 0
        for split, share in SHARES:
            edge += share / 100 * len(ordered)
            for name in ordered[start : round(edge)]:
                chosen[name] = split
            start = round(edge)
    return chosen


def day_of(start: str) -> int:
    return (datetime.fromisoformat(start) - generate.START).days


def split_of(label: dict, start: str, run_day: dict, group: dict) -> str | None:
    """None when the row is dropped, to keep splits apart."""
    if label["family"] == generate.WITHHELD:
        return "withheld"
    if label["label"] == "normal":
        chosen = group[label["unit"]]
        return chosen if day_of(start) in DAYS[chosen] else None
    chosen = next(s for s, days in DAYS.items() if run_day[label["unit"]] in days)
    return chosen if day_of(start) in DAYS[chosen] else None  # a run past midnight into another split


def label_rows(rows: list[dict], labels: dict[str, dict]) -> list[dict]:
    """A window takes the label most of its events have; attacks win ties."""
    run_day: dict[str, int] = {}
    for row in rows:
        for event_id in row["event_ids"]:
            unit = labels[event_id]["unit"]
            if labels[event_id]["label"] != "normal":
                run_day[unit] = min(run_day.get(unit, 99), day_of(row["window_start"]))
    group, out = groups(labels), []
    for row in rows:
        counts = Counter(
            (labels[e]["label"], labels[e]["family"], labels[e]["unit"]) for e in row["event_ids"]
        )
        (label, family, unit), _ = max(counts.items(), key=lambda kv: (kv[1], kv[0][0] != "normal"))
        attack = sum(n for (lab, _, _), n in counts.items() if lab != "normal") / row["requests"]
        chosen = {"label": label, "family": family, "unit": unit}
        split = split_of(chosen, row["window_start"], run_day, group)
        if split:
            out.append({
                "split": split, **chosen, "attack_share": round(attack, 4), "tenant_id": row["tenant_id"],
                "entity_kind": row["entity_kind"], "entity": row["entity"], "window_start": row["window_start"],
                "requests": row["requests"], "features": row["features"],
            })  # fmt: skip
    return out


def check(dataset: list[dict]) -> list[str]:
    """Raises Leak for what would make results worthless; returns warnings for the report."""
    splits = defaultdict(set)
    for r in dataset:
        splits[r["unit"]].add(r["split"])
        if sorted(r["features"]) != sorted(FEATURES_V2):
            raise Leak(f"unexpected inputs: {sorted(set(r['features']) ^ set(FEATURES_V2))}")
    if shared := sorted(u for u, s in splits.items() if len(s) > 1):
        raise Leak(f"{len(shared)} clients or attack runs in more than one split, such as {shared[0]}")
    times = {s: [r["window_start"] for r in dataset if r["split"] == s] for s in DAYS}
    if not all(times.values()):
        raise Leak(f"empty split: {[s for s, t in times.items() if not t]}")
    if not max(times["train"]) < min(times["validation"]) <= max(times["validation"]) < min(times["test"]):
        raise Leak("validation or test is not later than training")
    for s in DAYS:
        missing = set(generate.CLASSES) - {r["label"] for r in dataset if r["split"] == s}
        if missing:
            raise Leak(f"{s} lacks {sorted(missing)}")
    if not any(r["split"] == "withheld" for r in dataset):
        raise Leak("the withheld family is missing")
    warnings = []
    for cls, name, auc in separators(dataset):
        warnings.append(
            f"`{name}` alone separates {cls} from normal traffic (AUC {auc:.3f}). Check it is not a leak."
        )
    train = {tuple(r["features"][f] for f in FEATURES_V2) for r in dataset if r["split"] == "train"}
    test = [r for r in dataset if r["split"] == "test" and r["label"] != "normal"]
    if (
        test
        and (same := sum(tuple(r["features"][f] for f in FEATURES_V2) in train for r in test) / len(test))
        > 0.05
    ):
        warnings.append(f"{same:.0%} of attack rows in the test split also appear, identically, in training.")
    return warnings


def auc(positive: list[float], negative: list[float]) -> float:
    """Probability that a random positive scores above a random negative (ties count half)."""
    ranked = sorted([(x, 1) for x in positive] + [(x, 0) for x in negative])
    rank_sum, i = 0.0, 0
    while i < len(ranked):
        j = i
        while j < len(ranked) and ranked[j][0] == ranked[i][0]:
            j += 1
        rank_sum += sum(1 for k in range(i, j) if ranked[k][1]) * (i + j + 1) / 2
        i = j
    p, n = len(positive), len(negative)
    return (rank_sum - p * (p + 1) / 2) / (p * n)


def separators(dataset: list[dict], limit: float = 0.99) -> list[tuple[str, str, float]]:
    train = [r for r in dataset if r["split"] == "train"]
    normal = [r for r in train if r["label"] == "normal"]
    found = []
    for cls in generate.CLASSES[1:]:
        hits = [r for r in train if r["label"] == cls]
        if not hits or not normal:
            continue
        for name in FEATURES_V2:
            a = auc([r["features"][name] for r in hits], [r["features"][name] for r in normal])
            if max(a, 1 - a) > limit:
                found.append((cls, name, max(a, 1 - a)))
    return found


def report(dataset: list[dict], manifest: dict, warnings: list[str]) -> str:
    order = [*DAYS, "withheld"]
    lines = [
        f"# Dataset {manifest['id']}", "",
        (
            f"Seed {manifest['seed']}, scale {manifest['scale']}, generator {manifest['generator_version']}, "
            f"features version {manifest['features_version']}. One row is one client in one minute."
        ), "",
        "## Rows by split and class", "", "| Class | " + " | ".join(order) + " |", "|---" * (len(order) + 1) + "|",
    ]  # fmt: skip
    counts = Counter((r["label"], r["split"]) for r in dataset)
    for cls in generate.CLASSES:
        lines.append(f"| {cls} | " + " | ".join(str(counts[cls, s]) for s in order) + " |")
    lines += ["", "## Families", "", "| Family | Class | Rows | Runs or clients |", "|---|---|---|---|"]
    families = defaultdict(lambda: [0, set(), ""])
    for r in dataset:
        f = families[r["family"]]
        f[0] += 1
        f[1].add(r["unit"])
        f[2] = r["label"]
    for name, (n, units, cls) in sorted(families.items(), key=lambda kv: (kv[1][2], kv[0])):
        lines.append(f"| {name} | {cls} | {n} | {len(units)} |")
    lines += ["", "## Features in training, median and 90th percentile", ""]
    lines += [
        "| Feature | " + " | ".join(generate.CLASSES) + " |",
        "|---" * (len(generate.CLASSES) + 1) + "|",
    ]
    train = [r for r in dataset if r["split"] == "train"]
    for name in FEATURES_V2:
        cells = []
        for cls in generate.CLASSES:
            xs = sorted(r["features"][name] for r in train if r["label"] == cls)
            cells.append(f"{statistics.median(xs):.3g} / {xs[int(0.9 * (len(xs) - 1))]:.3g}" if xs else "–")
        lines.append(f"| `{name}` | " + " | ".join(cells) + " |")
    passed = (
        "Passed: no client or attack run in two splits; validation and test later than training; "
        "every class in every split; the withheld family only in its own split."
    )
    lines += ["", "## Checks", "", passed, ""]
    lines += ["### Warnings", ""] + ([f"- {w}" for w in warnings] or ["None."])
    lines += ["", "Synthetic traffic. Nothing here measures detection of real attacks.", ""]
    return "\n".join(lines)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def build(seed: int, scale: float, out: Path, program: str = "/usr/local/bin/gateway") -> Path:
    """Writes a dataset into a new folder under `out`, named by its content."""
    work = out / "building"
    work.mkdir(parents=True, exist_ok=True)
    generate.write(generate.generate(seed, scale), work)
    features(work / "events.jsonl", work / "rows.jsonl", program)
    labels = {}
    with (work / "labels.jsonl").open(encoding="utf-8") as f:
        for line in f:
            item = json.loads(line)
            labels[item["event_id"]] = item
    with (work / "rows.jsonl").open(encoding="utf-8") as f:
        rows = [json.loads(line) for line in f]
    dataset = label_rows(rows, labels)
    warnings = check(dataset)
    with (work / "dataset.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for r in dataset:
            f.write(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n")
    files = {name: sha256(work / name) for name in FILES}
    manifest = {
        "id": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:12],
        "seed": seed, "scale": scale, "generator_version": generate.GENERATOR_VERSION,
        "features_version": rows[0]["features_version"], "files": files,
        "rows": Counter(r["split"] for r in dataset), "dropped_at_split_edges": len(rows) - len(dataset),
    }  # fmt: skip
    (work / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (work / "REPORT.md").write_text(report(dataset, manifest, warnings), encoding="utf-8", newline="\n")
    final = out / manifest["id"]
    if final.exists():  # the same seed again: identical content
        for name in [*FILES, "manifest.json", "REPORT.md"]:
            (work / name).unlink()
        work.rmdir()
    else:
        work.rename(final)
    return final
