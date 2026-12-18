"""Loads a dataset into arrays, and the findings of our rules for the same events."""

import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import numpy as np

from aegis_ml.dataset import FEATURES_V1, FEATURES_V2
from aegis_ml.generate import CLASSES

# Which class each rule's finding stands for. Rules about endpoints say nothing about a client.
RULE_CLASS = {
    "credential_attack": "authentication_abuse",
    "object_enumeration": "authorization_abuse", "object_denials": "authorization_abuse",
    "function_abuse": "authorization_abuse", "key_from_new_network": "authorization_abuse",
    "rate_limit_abuse": "request_flooding", "unusual_volume": "request_flooding",
    "schema_probing": "parameter_manipulation", "flow_abuse": "parameter_manipulation",
    "endpoint_scan": "scanning",
}  # fmt: skip
# When several rules fire in one minute, the most certain wins (their confidence).
RULE_ORDER = ["object_enumeration", "credential_attack", "function_abuse", "endpoint_scan", "object_denials",
              "schema_probing", "flow_abuse", "key_from_new_network", "rate_limit_abuse", "unusual_volume"]  # fmt: skip


@dataclass
class Split:
    name: str
    raw: np.ndarray  # features as computed
    y: np.ndarray  # class index
    family: np.ndarray
    unit: np.ndarray  # client or attack run
    kind: np.ndarray  # user, api_key or ip
    key: list  # (tenant, kind, entity, window start)
    start: np.ndarray  # minutes since the start of the data
    requests: np.ndarray

    @property
    def x(self) -> np.ndarray:
        """What every model takes: log(1 + feature). All features are counts, ratios or
        durations, so never negative; the logarithm tames the long tails."""
        return np.log1p(self.raw)

    @property
    def attack(self) -> np.ndarray:
        return self.y != 0

    def __len__(self) -> int:
        return len(self.y)


def minutes(stamp: str) -> int:
    return int(datetime.fromisoformat(stamp).timestamp() // 60)


def load(folder: Path, features: list[str] = FEATURES_V2) -> dict[str, Split]:
    columns = defaultdict(lambda: defaultdict(list))
    with (folder / "dataset.jsonl").open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            c = columns[r["split"]]
            c["raw"].append([r["features"][n] for n in features])
            c["y"].append(CLASSES.index(r["label"]))
            for name in ("family", "unit", "requests"):
                c[name].append(r[name])
            c["kind"].append(r["entity_kind"])
            c["key"].append((r["tenant_id"], r["entity_kind"], r["entity"], minutes(r["window_start"])))
    origin = min(min(k[3] for k in c["key"]) for c in columns.values())
    return {
        name: Split(
            name,
            np.array(c["raw"], dtype=np.float64),
            np.array(c["y"]),
            np.array(c["family"]),
            np.array(c["unit"]),
            np.array(c["kind"]),
            c["key"],
            np.array([k[3] - origin for k in c["key"]]),
            np.array(c["requests"]),
        )
        for name, c in columns.items()
    }


def rule_predictions(hits_file: Path, split: Split) -> np.ndarray:
    """The class our rules give each row: that of the most certain rule that fired for
    this client in this minute, or normal."""
    fired: dict[tuple, str] = {}
    with hits_file.open(encoding="utf-8") as f:
        for line in f:
            h = json.loads(line)
            if h["rule"] not in RULE_CLASS:
                continue
            key = (h["tenant_id"], h["entity_kind"], h["entity"], minutes(h["at"]))
            if key not in fired or RULE_ORDER.index(h["rule"]) < RULE_ORDER.index(fired[key]):
                fired[key] = h["rule"]
    return np.array([CLASSES.index(RULE_CLASS[fired[k]]) if k in fired else 0 for k in split.key])


__all__ = ["CLASSES", "FEATURES_V1", "FEATURES_V2", "Split", "load", "rule_predictions"]
