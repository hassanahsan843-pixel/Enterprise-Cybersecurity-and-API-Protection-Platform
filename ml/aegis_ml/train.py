"""Trains and evaluates every model on one dataset, compares each with its baseline
on the same test rows, exports ONNX files and writes the evaluation report.

The test split is looked at once, here, after every choice has been made on
validation data.
"""

import dataclasses
import json
import subprocess
import time
from pathlib import Path

import numpy as np

from aegis_ml import data, drift, export, metrics, models, report, torchnet
from aegis_ml.generate import CLASSES

# A classifier flags a minute when the probability that it is not normal reaches this.
ATTACK = 0.5
MODEL2 = ("logistic_regression", "random_forest", "xgboost", "network_numpy", "network_pytorch")


def rules(folder: Path, out: Path, program: str) -> Path:
    hits = out / "rules.jsonl"
    with (folder / "events.jsonl").open("rb") as src, hits.open("wb") as dst:
        subprocess.run([program, "rules"], stdin=src, stdout=dst, check=True, timeout=1200)
    return hits


def first(split, n: int):
    """The same rows with only the first `n` features: feature set v1."""
    return dataclasses.replace(split, raw=split.raw[:, :n])


def classifiers(splits, seed):
    """Model 2 in all its forms. Returns probability functions and the network checks."""
    train, validation = splits["train"], splits["validation"]
    nets = models.networks(train, validation, seed)
    net, scale = nets["numpy"]
    twin, _ = nets["pytorch"]
    fitted = {
        "logistic_regression": models.logistic(train, seed),
        "random_forest": models.forest(train, seed),
        "xgboost": models.boosted(train, seed),
    }
    predict = {name: (lambda s, m=m: m.predict_proba(s.x)) for name, m in fitted.items()}
    predict["network_numpy"] = lambda s: net.predict(scale(s.x))
    predict["network_pytorch"] = lambda s: torchnet.predict(twin, scale(s.x))
    return fitted, (net, scale), predict, nets["checks"]


def main(
    folder: Path, out_root: Path, seed: int, commit: str, program: str = "/usr/local/bin/gateway"
) -> Path:
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    out = out_root / f"{manifest['id']}-seed{seed}"
    out.mkdir(parents=True, exist_ok=True)
    splits = data.load(folder)
    train, validation, test, held = (splits[s] for s in ("train", "validation", "test", "withheld"))
    hits = rules(folder, out, program)
    ruled = {name: data.rule_predictions(hits, s) for name, s in splits.items()}
    result: dict = {"dataset": manifest["id"], "seed": seed, "rows": {k: len(v) for k, v in splits.items()}}

    # Model 1 against statistics and against the rules, as attack or not.
    anomaly = models.PerKind(models.Forest, seed).fit(train).calibrate(validation)
    zscore = models.PerKind(models.ZScore, seed).fit(train).calibrate(validation)
    result["model1"] = {
        "isolation_forest": metrics.detection(test, anomaly.flag(test), anomaly.score(test), seed),
        "zscore": metrics.detection(test, zscore.flag(test), zscore.score(test), seed),
        "rules": metrics.detection(test, ruled["test"] != 0, None, seed),
    }
    # Normal test rows that look like the withheld family in one minute: an anonymous
    # address whose requests were mostly refused. A method that flags the withheld family
    # but also these has learnt "a failed login", not the attack.
    denied = test.raw[:, data.FEATURES_V2.index("denied_ratio")]
    lookalike = ~test.attack & (test.kind == "ip") & (denied >= 0.5)
    result["lookalike_rows"] = int(lookalike.sum())

    def honest(flagged):
        return metrics.ratio(flagged[lookalike].sum(), lookalike.sum())

    result["withheld"] = {
        "isolation_forest": metrics.withheld(held, anomaly.flag(held))
        | {"lookalikes": honest(anomaly.flag(test))},
        "zscore": metrics.withheld(held, zscore.flag(held)) | {"lookalikes": honest(zscore.flag(test))},
        "rules": metrics.withheld(held, ruled["withheld"] != 0, ruled["withheld"])
        | {"lookalikes": honest(ruled["test"] != 0)},
    }

    # Model 2 against the rules, by class.
    fitted, (net, scale), predict, checks = classifiers(splits, seed)
    result["networks"] = checks
    result["model2"], chosen_on = {"rules": metrics.classification(test, ruled["test"], None, seed)}, {}
    probabilities = {}
    for name in MODEL2:
        p_val, p_test = predict[name](validation), predict[name](test)
        probabilities[name] = p_test
        chosen_on[name] = metrics.classification(validation, p_val.argmax(1), p_val, seed)["macro_f1"]
        result["model2"][name] = metrics.classification(test, p_test.argmax(1), p_test, seed)
        p_held = predict[name](held)
        result["withheld"][name] = metrics.withheld(held, p_held.argmax(1) != 0, p_held.argmax(1)) | {
            "lookalikes": honest(p_test.argmax(1) != 0)
        }
    best = max(MODEL2, key=lambda n: chosen_on[n])
    result["chosen"] = {"model": best, "validation_macro_f1": chosen_on}
    agree = np.abs(probabilities["network_numpy"] - probabilities["network_pytorch"]).max()
    result["networks"]["trained_difference"] = float(agree)

    # Feature set v1 against v2, with the same model.
    v1 = {k: first(s, len(data.FEATURES_V1)) for k, s in splits.items()}
    small = models.boosted(v1["train"], seed)
    result["features"] = {
        "v1": metrics.classification(v1["test"], small.predict_proba(v1["test"].x).argmax(1), None, seed)[
            "macro_f1"
        ],
        "v2": result["model2"]["xgboost"]["macro_f1"],
    }

    # Model 3 against Model 1 alone.
    history = models.habits(splits, data.FEATURES_V2)
    inputs = {k: models.risk_inputs(s, history[k], anomaly, zscore, ruled[k] != 0) for k, s in splits.items()}
    risk = models.risk_model(inputs["train"], train.attack.astype(int), seed)
    scores = {k: risk.predict_proba(inputs[k])[:, 1] for k in splits}
    limit = models.threshold_for(scores["validation"], ~validation.attack)
    result["model3"] = {
        "behavioural_risk": metrics.detection(test, scores["test"] > limit, scores["test"], seed),
        "model1_alone": result["model1"]["isolation_forest"],
    }
    result["withheld"]["behavioural_risk"] = metrics.withheld(held, scores["withheld"] > limit) | {
        "lookalikes": honest(scores["test"] > limit)
    }

    # Campaigns among what the chosen model flags; the radius is chosen on validation.
    flag_val = predict[best](validation).argmax(1) != 0
    flag_test = probabilities[best].argmax(1) != 0
    radius = max((0.5, 1.0, 1.5, 2.0, 3.0), key=lambda e: np.nan_to_num(
        models.campaign_quality(validation, flag_val, models.campaigns(validation, flag_val, e))["adjusted_rand"], nan=-1))  # fmt: skip
    result["campaigns"] = {"radius": radius} | models.campaign_quality(
        test, flag_test, models.campaigns(test, flag_test, radius)
    )

    # Export, check and register.
    inputs_count = test.x.shape[1]
    exported = {
        "logistic_regression": export.sklearn_model(fitted["logistic_regression"], inputs_count),
        "random_forest": export.sklearn_model(fitted["random_forest"], inputs_count),
        "xgboost": export.xgboost_model(fitted["xgboost"], inputs_count),
        "network_numpy": export.network_model(net, scale),
    }
    registry, timing = [], {}
    reference = drift.reference(train.x, data.FEATURES_V2)
    for name, onnx_model in exported.items():
        outputs = export.run(onnx_model, test.x)
        gap = export.difference(probabilities[name], export.probabilities(outputs))
        file, digest = export.save(onnx_model, out, name)
        timing[name] = timed(onnx_model, test.x)
        registry.append(entry(name, file, digest, manifest, commit, result["model2"][name], gap, "probabilities",
                              threshold=ATTACK, reference=reference))  # fmt: skip
    for kind, detector in anomaly.models.items():
        onnx_model = export.sklearn_model(detector.model, inputs_count)
        rows = test.kind == kind
        native = detector.model.decision_function(test.x[rows])
        gap = export.difference(native, export.run(onnx_model, test.x[rows])[1].ravel())
        file, digest = export.save(onnx_model, out, f"isolation_forest_{kind}")
        threshold = -anomaly.thresholds[kind] - detector.model.offset_  # in terms of decision_function
        rows_train = train.kind == kind
        registry.append(entry(f"isolation_forest_{kind}", file, digest, manifest, commit, None, gap,
                              "decision_function", threshold=float(threshold), entity_kind=kind,
                              reference=drift.reference(train.x[rows_train], data.FEATURES_V2)))  # fmt: skip
    result["onnx"] = {e["name"]: e["onnx_difference"] for e in registry}
    (out / "metrics.json").write_text(
        json.dumps(result, indent=1, sort_keys=True, default=float) + "\n", encoding="utf-8"
    )
    (out / "registry.json").write_text(json.dumps(registry, indent=1) + "\n", encoding="utf-8")
    (out / "timing.json").write_text(json.dumps(timing, indent=1) + "\n", encoding="utf-8")
    (out / "EVALUATION.md").write_text(report.write(result, registry, timing), encoding="utf-8", newline="\n")
    return out


def timed(model, x: np.ndarray) -> dict:
    """Microseconds per row, one row at a time and in a batch of 1,000."""
    import onnxruntime

    options = onnxruntime.SessionOptions()
    options.intra_op_num_threads = 1
    session = onnxruntime.InferenceSession(
        model.SerializeToString(), options, providers=["CPUExecutionProvider"]
    )
    name, x32 = session.get_inputs()[0].name, x[:1000].astype(np.float32)
    began = time.perf_counter()
    for row in x32[:200]:
        session.run(None, {name: row[None, :]})
    single = (time.perf_counter() - began) / 200 * 1e6
    began = time.perf_counter()
    session.run(None, {name: x32})
    return {
        "single_row_us": round(single, 1),
        "batch_us_per_row": round((time.perf_counter() - began) / len(x32) * 1e6, 2),
    }


def entry(
    name, file, digest, manifest, commit, scores, gap, output, *, threshold, reference, entity_kind=None
) -> dict:
    """What the control plane's registry takes (POST /api/v1/ml/models), less the file itself."""
    return {
        "name": name, "version": 1, "file": file, "sha256": digest, "dataset": manifest["id"], "code_commit": commit,
        "entity_kind": entity_kind, "reference": reference,
        "inputs": data.FEATURES_V2, "preprocessing": "log1p", "output": output,
        "classes": list(CLASSES) if output == "probabilities" else None, "threshold": threshold,
        "test_macro_f1": None if scores is None else scores["macro_f1"],
        "onnx_difference": gap, "state": "candidate", "approved_by": None,
    }  # fmt: skip
