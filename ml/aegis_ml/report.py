"""The evaluation report, in Markdown, from the metrics of one training run."""

import math

from aegis_ml.generate import CLASSES

WARNING = (
    "> **Synthetic data.** Every number here comes from traffic our own generator made, with attacks "
    "we wrote. It measures how well the models learn our scenarios, not how well they would detect "
    "real attacks. Real traffic is messier and real attackers adapt."
)


def missing(v) -> bool:
    return v is None or math.isnan(v)


def pct(v) -> str:
    return "–" if missing(v) else f"{100 * v:.1f}%"


def num(v, digits=3) -> str:
    return "–" if missing(v) else f"{v:.{digits}f}"


def ci(d: dict, key: str) -> str:
    lo, hi = d.get("intervals", {}).get(key, (float("nan"), float("nan")))
    return f"{pct(d[key])} ({pct(lo)}–{pct(hi)})"


def detection_table(rows: dict) -> list[str]:
    out = [
        "| Method | Precision (95% CI) | Recall (95% CI) | False-positive rate (95% CI) | False alerts a day | PR-AUC | ROC-AUC | Runs detected | Median minutes to detect |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for name, d in rows.items():
        lat = d["latency"]
        out.append(
            f"| {name} | {ci(d, 'precision')} | {ci(d, 'recall')} | {ci(d, 'false_positive_rate')} | "
            f"{d['false_alerts_per_day']:.0f} | {num(d.get('pr_auc'))} | {num(d.get('roc_auc'))} | "
            f"{lat['detected']}/{lat['runs']} | {num(lat['median_minutes'], 1)} |"
        )
    return out


def families(rows: dict, key: str, title: str) -> list[str]:
    names = sorted({f for d in rows.values() for f in d[key]})
    out = [f"| {title} | " + " | ".join(rows) + " |", "|---" * (len(rows) + 1) + "|"]
    for f in names:
        out.append(f"| {f} | " + " | ".join(pct(d[key].get(f)) for d in rows.values()) + " |")
    return out


def write(result: dict, registry: list, timing: dict) -> str:
    m1, m2, m3 = result["model1"], result["model2"], result["model3"]
    chosen = result["chosen"]["model"]
    lines = [
        "# Model evaluation", "", WARNING, "",
        f"Dataset `{result['dataset']}`, seed {result['seed']}. Rows: "
        + ", ".join(f"{k} {v:,}" for k, v in result["rows"].items()) + ".",
        "Thresholds were set on the validation days to flag 1% of normal rows; the test days were used once, at the end.",
        "Intervals resample whole clients and attack runs (a cluster bootstrap, 300 rounds).", "",
        "## Model 1: anomaly detection", "",
        "Isolation Forest per kind of client, trained without labels, against robust z-scores and against our rules.", "",
        *detection_table(m1), "",
        *families(m1, "normal_families", "Normal rows flagged, by kind of client"), "",
        *families(m1, "attack_families", "Attack rows flagged, by family"), "",
        "## Model 2: classification", "",
        f"Chosen on validation macro F1: **{chosen}**. The rules column is our detection rules on the same rows.", "",
        "| Method | Macro F1 (95% CI) | " + " | ".join(f"F1 {c}" for c in CLASSES) + " | Attack recall | False-positive rate | ROC-AUC (one against rest) |",
        "|---" * (len(CLASSES) + 5) + "|",
    ]  # fmt: skip
    for name, d in m2.items():
        lo, hi = d["macro_f1_interval"]
        det = d["detection"]
        lines.append(
            f"| {name} | {num(d['macro_f1'])} ({num(lo)}–{num(hi)}) | "
            + " | ".join(num(d["per_class"][c]["f1"]) for c in CLASSES)
            + f" | {pct(det['recall'])} | {pct(det['false_positive_rate'])} | {num(d.get('roc_auc_ovr'))} |"
        )
    lines += ["", f"Confusion matrix of {chosen} (rows are the truth, columns the prediction):", "",
              "| | " + " | ".join(CLASSES) + " |", "|---" * (len(CLASSES) + 1) + "|"]  # fmt: skip
    for c, row in zip(CLASSES, m2[chosen]["confusion"], strict=True):
        lines.append(f"| **{c}** | " + " | ".join(f"{v:,}" for v in row) + " |")
    lines += ["", *families({k: m2[k]["detection"] for k in ("rules", chosen)}, "recall_by_requests",
                            "Attack recall by requests in the minute"), ""]  # fmt: skip
    f = result["features"]
    lines += [
        f"Feature set v1 (the 10 of the specification) against v2 (14), with XGBoost: macro F1 {num(f['v1'])} against {num(f['v2'])}.",
        "",
    ]
    n = result["networks"]
    lines += [
        "### The neural network", "",
        (f"Written with NumPy alone: {' → '.join(str(s) for s in (14, 32, 16, 6))}, ReLU, softmax with cross-entropy, Adam; {n['parameters']:,} parameters, "
        f"{n['epochs']} epochs with early stopping on validation loss."), "",
        (f"- Backpropagation against central differences: largest relative difference {n['gradient_check']:.1e} "
        "(below 1e-4 is expected: a finite difference can step across the kink of a ReLU)."),
        (f"- Against PyTorch with the same weights: probabilities {n['pytorch_at_start']['probabilities']:.1e}, "
        f"loss {n['pytorch_at_start']['loss']:.1e}, gradients {n['pytorch_at_start']['gradients']:.1e}."),
        f"- After both trained from the same start, with the same batches: largest difference in probabilities {n['trained_difference']:.1e}.", "",
        "## Model 3: behavioural risk", "",
        "Gradient boosting over each client's change from its own earlier minutes, both anomaly scores and whether a rule fired; against Model 1 alone.", "",
        *detection_table(m3), "",
        "## The withheld family", "",
        ("Slow key guessing spread over many addresses was kept out of training and validation. How much of it each method still flags, "
        f"and how much it flags of the {result['lookalike_rows']:,} normal test rows that look the same within a minute: an anonymous "
        "address whose requests were mostly refused, such as a person mistyping a key. **A method that flags both has learnt "
        "\"a refused login\", not this attack;** telling them apart needs memory across minutes and addresses, which these "
        "features do not have."), "",
        "| Method | Withheld rows flagged | Runs detected | Look-alike normal rows flagged |", "|---|---|---|---|",
    ]  # fmt: skip
    for name, d in result["withheld"].items():
        lines.append(
            f"| {name} | {pct(d['flagged'])} | {d['runs']['detected']}/{d['runs']['runs']} | {pct(d.get('lookalikes'))} |"
        )
    c = result["campaigns"]
    lines += [
        "", "## Campaigns", "",
        (f"DBSCAN over what {chosen} flags, per tenant and hour, radius {c['radius']} chosen on validation: "
        f"{c.get('campaigns', 0)} campaigns for {c.get('runs', 0)} true attack runs; adjusted Rand index {num(c['adjusted_rand'])}"
        f" (1 is perfect agreement, 0 is chance); {c.get('unclustered_rows', 0)} flagged rows left alone."), "",
        "## Exported models", "",
        "All are candidates: none is used for any decision until a person approves it (G5c).", "",
        "| Model | File | SHA-256 | Largest ONNX difference | Microseconds a row, alone / in a batch |",
        "|---|---|---|---|---|",
    ]  # fmt: skip
    for e in registry:
        t = timing.get(e["name"])
        speed = f"{t['single_row_us']} / {t['batch_us_per_row']}" if t else "–"
        lines.append(
            f"| {e['name']} | `{e['file']}` | `{e['sha256'][:16]}…` | {e['onnx_difference']:.1e} | {speed} |"
        )
    return "\n".join(lines) + "\n"
