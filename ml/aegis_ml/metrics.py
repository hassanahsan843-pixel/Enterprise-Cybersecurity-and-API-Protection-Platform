"""Metrics, with confidence intervals that respect how the data was made.

Rows of one client or one attack run are alike, so intervals come from resampling
whole clients and runs (a cluster bootstrap), not single rows. Resampling rows
would make the intervals look narrower than they are.
"""

from collections import defaultdict

import numpy as np
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score

from aegis_ml.generate import CLASSES

TEST_DAYS = 4
ROUNDS = 300


def ratio(a: float, b: float) -> float:
    return float(a / b) if b else float("nan")


def binary(truth: np.ndarray, flagged: np.ndarray) -> dict:
    tp = int((truth & flagged).sum())
    fp = int((~truth & flagged).sum())
    fn = int((truth & ~flagged).sum())
    tn = int((~truth & ~flagged).sum())
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    return {
        "precision": precision, "recall": recall, "f1": ratio(2 * precision * recall, precision + recall),
        "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
        "false_alerts": fp, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }  # fmt: skip


def interval(units: np.ndarray, compute, seed: int = 0) -> dict:
    """compute(indices) -> dict of numbers. Returns the 2.5th and 97.5th percentiles."""
    groups = defaultdict(list)
    for i, u in enumerate(units):
        groups[u].append(i)
    members = [np.array(v) for v in groups.values()]
    rng = np.random.default_rng(seed)
    samples = defaultdict(list)
    for _ in range(ROUNDS):
        chosen = np.concatenate([members[j] for j in rng.integers(0, len(members), len(members))])
        for k, v in compute(chosen).items():
            if not np.isnan(v):
                samples[k].append(v)
    return {k: (float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))) for k, v in samples.items()}


def detection(split, flagged: np.ndarray, score: np.ndarray | None = None, seed: int = 0) -> dict:
    """Attack against normal, whatever the class."""
    truth = split.attack
    out = binary(truth, flagged)
    out["false_alerts_per_day"] = out["false_alerts"] / TEST_DAYS
    if score is not None and truth.any() and (~truth).any():
        out["pr_auc"] = float(average_precision_score(truth, score))
        out["roc_auc"] = float(roc_auc_score(truth, score))
    keys = ("precision", "recall", "false_positive_rate")
    out["intervals"] = interval(
        split.unit, lambda i: {k: binary(truth[i], flagged[i])[k] for k in keys}, seed
    )
    out["normal_families"] = {
        fam: ratio(flagged[(split.family == fam) & ~truth].sum(), ((split.family == fam) & ~truth).sum())
        for fam in sorted(set(split.family[~truth]))
    }
    out["attack_families"] = {
        fam: ratio(flagged[split.family == fam].sum(), (split.family == fam).sum())
        for fam in sorted(set(split.family[truth]))
    }
    bins = [(1, 5), (6, 30), (31, 120), (121, 10**9)]
    out["recall_by_requests"] = {
        f"{lo}-{hi if hi < 10**9 else ''}": ratio(flagged[truth & (split.requests >= lo) & (split.requests <= hi)].sum(),
                                                (truth & (split.requests >= lo) & (split.requests <= hi)).sum())
        for lo, hi in bins
    }  # fmt: skip
    out["latency"] = latency(split, flagged)
    return out


def latency(split, flagged: np.ndarray) -> dict:
    """Minutes from an attack run's first minute to its first flagged minute."""
    delays, missed = [], 0
    for run in sorted(set(split.unit[split.attack])):
        rows = np.where(split.unit == run)[0]
        first = split.start[rows].min()
        hit = rows[flagged[rows]]
        if len(hit):
            delays.append(float(split.start[hit].min() - first))
        else:
            missed += 1
    return {
        "runs": len(delays) + missed, "detected": len(delays),
        "median_minutes": float(np.median(delays)) if delays else float("nan"),
        "max_minutes": float(max(delays)) if delays else float("nan"),
    }  # fmt: skip


def classification(
    split, predicted: np.ndarray, probabilities: np.ndarray | None = None, seed: int = 0
) -> dict:
    """Per class, and as attack against normal."""
    per_class = {}
    for c, name in enumerate(CLASSES):
        b = binary(split.y == c, predicted == c)
        per_class[name] = {k: b[k] for k in ("precision", "recall", "f1")} | {
            "support": int((split.y == c).sum())
        }
        if probabilities is not None and (split.y == c).any():
            per_class[name]["pr_auc"] = float(average_precision_score(split.y == c, probabilities[:, c]))
    macro = float(np.nanmean([v["f1"] for v in per_class.values()]))
    score = None if probabilities is None else 1 - probabilities[:, 0]
    out = {
        "macro_f1": macro, "per_class": per_class,
        "confusion": confusion_matrix(split.y, predicted, labels=range(len(CLASSES))).tolist(),
        "detection": detection(split, predicted != 0, score, seed),
    }  # fmt: skip
    if probabilities is not None:
        out["roc_auc_ovr"] = float(
            roc_auc_score(split.y, probabilities, multi_class="ovr", labels=range(len(CLASSES)))
        )
    out["macro_f1_interval"] = interval(
        split.unit,
        lambda i: {"macro_f1": float(np.nanmean([binary(split.y[i] == c, predicted[i] == c)["f1"]
                                                  for c in range(len(CLASSES)) if (split.y[i] == c).any()]))},
        seed,
    )["macro_f1"]  # fmt: skip
    return out


def withheld(split, flagged: np.ndarray, predicted: np.ndarray | None = None) -> dict:
    """The family no model saw: how much of it still looks like an attack."""
    out = {"rows": len(split), "flagged": ratio(flagged.sum(), len(split)), "runs": latency(split, flagged)}
    if predicted is not None:
        out["called_authentication_abuse"] = ratio(
            (predicted == CLASSES.index("authentication_abuse")).sum(), len(split)
        )
    return out
