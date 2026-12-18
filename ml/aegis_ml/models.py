"""The three models of the specification, their baselines, and campaign clustering."""

from collections import defaultdict

import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import adjusted_rand_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from aegis_ml import network, torchnet
from aegis_ml.generate import CLASSES

KINDS = ("user", "api_key", "ip")
FALSE_POSITIVE_TARGET = 0.01  # thresholds allow 1% of normal validation rows to be flagged


# -- Model 1: anomaly detection, without labels ---------------------------------------------------


class PerKind:
    """One detector per kind of client (peer group): an API key is not compared with a person."""

    def __init__(self, make, seed: int):
        self.make, self.seed, self.models, self.thresholds = make, seed, {}, {}

    def fit(self, split):
        for kind in KINDS:
            rows = split.kind == kind
            if rows.sum() >= 20:
                self.models[kind] = self.make(self.seed).fit(split.x[rows])
        return self

    def score(self, split) -> np.ndarray:
        """Higher is stranger."""
        out = np.zeros(len(split))
        for kind, model in self.models.items():
            rows = split.kind == kind
            if rows.any():
                out[rows] = model.strangeness(split.x[rows])
        return out

    def calibrate(self, validation):
        """Per peer group, the score above which 1% of its normal validation rows lie.
        Only the normal rows' labels are used: in practice, traffic known to be clean."""
        scores = self.score(validation)
        for kind in self.models:
            clean = (validation.kind == kind) & ~validation.attack
            self.thresholds[kind] = (
                float(np.quantile(scores[clean], 1 - FALSE_POSITIVE_TARGET)) if clean.any() else np.inf
            )
        return self

    def flag(self, split) -> np.ndarray:
        scores = self.score(split)
        limits = np.array([self.thresholds.get(k, np.inf) for k in split.kind])
        return scores > limits


class Forest:
    """Isolation Forest, trained on all training traffic: labels are not used."""

    def __init__(self, seed):
        self.model = IsolationForest(n_estimators=200, random_state=seed, n_jobs=4)

    def fit(self, x):
        self.model.fit(x)
        return self

    def strangeness(self, x):
        return -self.model.score_samples(x)


class ZScore:
    """The baseline: how many robust standard deviations the most unusual feature is
    from the median of its peer group."""

    def __init__(self, seed):
        pass

    def fit(self, x):
        self.median = np.median(x, axis=0)
        self.spread = 1.4826 * np.median(np.abs(x - self.median), axis=0) + 0.05
        return self

    def strangeness(self, x):
        return np.max(np.abs(x - self.median) / self.spread, axis=1)


# -- Model 2: classification ----------------------------------------------------------------------


def class_weights(y: np.ndarray) -> np.ndarray:
    """Rare classes count more, so that a model cannot ignore them."""
    counts = np.bincount(y, minlength=len(CLASSES)).astype(float)
    return len(y) / (len(CLASSES) * np.maximum(counts, 1))


def logistic(train, seed):
    model = make_pipeline(
        StandardScaler(), LogisticRegression(max_iter=3000, class_weight="balanced", random_state=seed)
    )
    return model.fit(train.x, train.y)


def forest(train, seed):
    model = RandomForestClassifier(
        n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample", n_jobs=4, random_state=seed
    )
    return model.fit(train.x, train.y)


def boosted(train, seed):
    model = XGBClassifier(
        n_estimators=300, max_depth=6, learning_rate=0.1, objective="multi:softprob", tree_method="hist",
        n_jobs=4, random_state=seed, eval_metric="mlogloss",
    )  # fmt: skip
    return model.fit(train.x, train.y, sample_weight=class_weights(train.y)[train.y])


class Scaled:
    """Standardisation learnt on training data, in front of a network."""

    def __init__(self, train):
        self.mean, self.std = train.x.mean(axis=0), train.x.std(axis=0) + 1e-9

    def __call__(self, x):
        return (x - self.mean) / self.std


def networks(train, validation, seed) -> dict:
    """The NumPy network and its PyTorch twin, from the same start."""
    scale = Scaled(train)
    weights = class_weights(train.y)
    x, xv = scale(train.x), scale(validation.x)
    net = network.Network.create(x.shape[1], len(CLASSES), seed)
    start = network.Network(net.sizes, {k: v.copy() for k, v in net.params.items()})
    sample = np.random.default_rng(seed).choice(len(x), 200, replace=False)
    checks = {
        "parameters": net.count,
        "gradient_check": network.gradient_check(net, x[sample], train.y[sample], weights),
        "pytorch_at_start": torchnet.compare(net, x[sample], train.y[sample], weights),
    }
    history = network.train(net, x, train.y, weights, xv, validation.y, seed=seed)
    twin = torchnet.train(start, x, train.y, weights, xv, validation.y, seed=seed)
    checks["epochs"] = len(history)
    checks["history"] = history
    return {"numpy": (net, scale), "pytorch": (twin, scale), "checks": checks}


# -- Model 3: behavioural risk ----------------------------------------------------------------------

HABITS = ("request_frequency", "unique_endpoints", "unique_ips", "denied_ratio")


def habits(splits: dict, features: list[str]) -> dict[str, np.ndarray]:
    """For each row, how far it is from the same client's earlier minutes ("normally 8 a
    minute, now 300"). Only that client's own past counts; clients never span splits."""
    columns = [features.index(h) for h in HABITS]
    out = {}
    for name, split in splits.items():
        order = np.lexsort((split.start, np.array([f"{k[0]}|{k[1]}|{k[2]}" for k in split.key])))
        result = np.zeros((len(split), len(HABITS) + 1))
        memory: dict = {}
        for i in order:
            who = split.key[i][:3]
            now = split.raw[i, columns]
            seen, average = memory.get(who, (0, now))
            result[i, :-1] = np.log((now + 1) / (average + 1))
            result[i, -1] = np.log1p(seen)
            memory[who] = (seen + 1, 0.9 * average + 0.1 * now if seen else now)
        out[name] = result
    return out


def risk_inputs(split, history, anomaly, zscore, rules_flag) -> np.ndarray:
    return np.column_stack([split.x, history, anomaly.score(split), zscore.score(split), rules_flag])


def risk_model(x, y, seed):
    """Gradient boosting over rolling statistics, the anomaly scores and the rules."""
    positives = max(1, y.sum())
    model = XGBClassifier(
        n_estimators=300, max_depth=4, learning_rate=0.1, tree_method="hist", n_jobs=4, random_state=seed,
        scale_pos_weight=(len(y) - positives) / positives, eval_metric="aucpr",
    )  # fmt: skip
    return model.fit(x, y)


def threshold_for(scores_validation: np.ndarray, normal: np.ndarray) -> float:
    return float(np.quantile(scores_validation[normal], 1 - FALSE_POSITIVE_TARGET))


# -- Campaigns ------------------------------------------------------------------------------------


def campaigns(split, flagged: np.ndarray, eps: float, cap: int = 500) -> np.ndarray:
    """Groups flagged rows into campaigns: similar behaviour, close in time, one tenant.
    Clustered per tenant and hour, as a batch job would; at most `cap` rows per batch."""
    labels = np.full(len(split), -1)
    scale = Scaled(split)
    batches = defaultdict(list)
    for i in np.where(flagged)[0]:
        batches[split.key[i][0], split.start[i] // 60].append(i)
    offset = 0
    for rows in batches.values():
        rows = np.array(rows[:cap])
        x = np.column_stack([scale(split.x[rows]), split.start[rows] / 10.0])
        found = DBSCAN(eps=eps, min_samples=2).fit_predict(x)
        labels[rows] = np.where(found >= 0, found + offset, -1)
        offset += max(found.max() + 1, 0)
    return labels


def campaign_quality(split, flagged, labels) -> dict:
    """Agreement with the true attack runs, over flagged attack rows."""
    rows = flagged & split.attack
    if rows.sum() < 2:
        return {"adjusted_rand": float("nan"), "campaigns": 0, "runs": 0}
    ours = labels[rows].copy()
    lone = ours == -1  # each unclustered row is its own campaign
    ours[lone] = np.arange(lone.sum()) + ours.max() + 1
    return {
        "adjusted_rand": float(adjusted_rand_score(split.unit[rows], ours)),
        "campaigns": len(set(labels[rows]) - {-1}), "runs": len(set(split.unit[rows])),
        "unclustered_rows": int(lone.sum()),
    }  # fmt: skip
