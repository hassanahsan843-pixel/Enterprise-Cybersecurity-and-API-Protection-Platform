"""How far live inputs have moved from training: the population stability index.

Training records, for each input, the edges of ten bins of equal share and each
bin's share; live traffic is put into the same bins. Shared by training and the
scoring worker, so both bin alike. NumPy only.
"""

import numpy as np

BINS = 10
FLOOR = 1e-4  # an empty bin would make the logarithm infinite
STABLE, SHIFTED = 0.1, 0.25  # the usual reading of the index


def reference(x: np.ndarray, names: list[str]) -> dict:
    """x holds the model's inputs (after log1p), one column per name."""
    out = {}
    for i, name in enumerate(names):
        edges = np.unique(np.quantile(x[:, i], np.linspace(0, 1, BINS + 1)[1:-1]))
        out[name] = {"edges": [float(e) for e in edges], "shares": shares(x[:, i], edges).tolist()}
    return out


def shares(column: np.ndarray, edges) -> np.ndarray:
    counts = np.bincount(np.searchsorted(np.asarray(edges), column, side="right"), minlength=len(edges) + 1)
    return counts / max(1, len(column))


def psi(expected, actual) -> float:
    """sum (a - e) ln(a / e) over bins."""
    e = np.maximum(np.asarray(expected, dtype=float), FLOOR)
    a = np.maximum(np.asarray(actual, dtype=float), FLOOR)
    return float(np.sum((a - e) * np.log(a / e)))


def compare(ref: dict, x: np.ndarray, names: list[str]) -> dict[str, float]:
    return {
        name: round(psi(ref[name]["shares"], shares(x[:, i], ref[name]["edges"])), 4)
        for i, name in enumerate(names)
        if name in ref
    }
