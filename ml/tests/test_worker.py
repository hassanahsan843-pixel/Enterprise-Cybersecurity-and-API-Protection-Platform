"""The scoring worker refuses tampered models, scores like training, and measures drift."""

import hashlib
import json

import numpy as np
import pytest
from aegis_ml import drift, worker
from aegis_ml.dataset import FEATURES_V2
from skl2onnx import to_onnx
from skl2onnx.common.data_types import FloatTensorType
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression

CLASSES = ["normal", "scanning"]


@pytest.fixture(scope="module")
def data():
    rng = np.random.default_rng(0)
    raw = rng.exponential(1, (600, len(FEATURES_V2)))
    y = (raw[:, FEATURES_V2.index("unique_endpoints")] > 2).astype(int)
    return raw, y


def onnx_bytes(model, inputs):
    options = {id(model): {"zipmap": False}} if hasattr(model, "predict_proba") else None
    return to_onnx(model, initial_types=[("features", FloatTensorType([None, inputs]))],
                   target_opset={"": 17, "ai.onnx.ml": 3}, options=options).SerializeToString()  # fmt: skip


def registry_row(content, **extra):
    return {
        "id": "0190f0f0-0000-7000-8000-000000000001", "name": "lr", "version": 1, "state": "shadow",
        "sha256": hashlib.sha256(content).hexdigest(), "content": content, "output": "probabilities",
        "entity_kind": None, "inputs": FEATURES_V2, "classes": CLASSES, "threshold": 0.5, "reference": {},
    } | extra  # fmt: skip


@pytest.fixture(scope="module")
def classifier(data):
    raw, y = data
    model = LogisticRegression(max_iter=1000).fit(np.log1p(raw), y)
    return model, onnx_bytes(model, len(FEATURES_V2))


def row(raw, kind="user", **change):
    r = {
        "features_version": 2, "tenant_id": "11111111-1111-4111-8111-111111111111", "entity_kind": kind,
        "entity": "u1", "window_start": "2026-12-18T10:00:00Z", "requests": 5,
        "features": dict(zip(FEATURES_V2, map(float, raw), strict=True)),
    }  # fmt: skip
    return r | change


def test_scores_match_the_model_it_came_from(data, classifier):
    raw, _ = data
    model, content = classifier
    m = worker.load(registry_row(content))
    out = worker.predict([m], [row(r) for r in raw[:50]])
    expected = 1 - model.predict_proba(np.log1p(raw[:50]))[:, 0]
    np.testing.assert_allclose([p[5] for p in out], expected, atol=1e-5)
    assert all(p[7] == (p[5] >= 0.5) for p in out)
    assert {p[6] for p in out} <= set(CLASSES)
    assert not any(p[8] for p in out), "a model in shadow never counts"


def test_tampered_or_broken_models_are_refused(classifier):
    _, content = classifier
    before = worker.rejected._value.get()
    tampered = registry_row(content)
    tampered["content"] = content[:-1] + bytes([content[-1] ^ 1])
    assert worker.load(tampered) is None
    assert worker.load(registry_row(b"not a model")) is None
    assert worker.load(registry_row(content, inputs=FEATURES_V2[:5])) is None, "wrong number of inputs"
    assert worker.rejected._value.get() == before + 3


def test_only_active_models_count(data, classifier):
    raw, _ = data
    m = worker.load(registry_row(content := classifier[1], state="active"))
    assert content and all(p[8] for p in worker.predict([m], [row(raw[0])]))


def test_a_model_for_one_kind_of_client_scores_only_that_kind(data):
    raw, _ = data
    forest = IsolationForest(n_estimators=50, random_state=0).fit(np.log1p(raw))
    content = onnx_bytes(forest, len(FEATURES_V2))
    decision = forest.decision_function(np.log1p(raw[:20]))
    threshold = float(np.median(decision))
    m = worker.load(
        registry_row(content, output="decision_function", classes=None, entity_kind="ip", threshold=threshold)
    )
    assert worker.predict([m], [row(r, kind="user") for r in raw[:20]]) == []
    out = worker.predict([m], [row(r, kind="ip") for r in raw[:20]])
    np.testing.assert_array_equal([p[7] for p in out], decision < threshold)
    assert all(0 <= p[5] <= 1 for p in out)
    assert all((p[5] > 0.5) == p[7] for p in out if abs(p[5] - 0.5) > 1e-3)


@pytest.mark.parametrize(
    "change",
    [
        {"features_version": 1}, {"tenant_id": "not-a-tenant"}, {"entity_kind": "backend"}, {"entity": ""},
        {"entity": "x" * 301}, {"features": {"denied_ratio": -1}}, {"features": {"denied_ratio": float("nan")}},
        {"features": {"denied_ratio": "1"}}, {"features": []},
    ],
)  # fmt: skip
def test_bad_rows_cost_one_row(data, change):
    assert worker.parse(json.dumps(row(data[0][0], **change)).encode()) is None


def test_good_rows_parse(data):
    assert worker.parse(json.dumps(row(data[0][0])).encode())["entity"] == "u1"
    assert worker.parse(b"{not json") is None


def test_drift_is_near_zero_for_the_same_traffic_and_large_for_a_shift(data):
    raw, _ = data
    x = np.log1p(raw)
    ref = drift.reference(x[:300], FEATURES_V2)
    same = drift.compare(ref, x[300:], FEATURES_V2)
    assert max(same.values()) < drift.STABLE
    shifted = x[300:].copy()
    shifted[:, 0] += 2
    moved = drift.compare(ref, shifted, FEATURES_V2)
    assert moved[FEATURES_V2[0]] > drift.SHIFTED
    assert moved[FEATURES_V2[1]] < drift.STABLE


def test_psi_by_hand():
    assert drift.psi([0.5, 0.5], [0.5, 0.5]) == 0
    assert drift.psi([0.5, 0.5], [0.9, 0.1]) == pytest.approx(0.4 * np.log(1.8) - 0.4 * np.log(0.2))


def test_drift_rows_need_enough_traffic(data, classifier):
    raw, _ = data
    m = worker.load(registry_row(classifier[1], reference=drift.reference(np.log1p(raw), FEATURES_V2)))
    worker.predict([m], [row(r) for r in raw[: worker.DRIFT_MIN - 1]])
    assert worker.drift_rows([m]) == []
    worker.predict([m], [row(raw[0])])
    [(_, rows, psi, share)] = worker.drift_rows([m])
    assert rows == worker.DRIFT_MIN and set(json.loads(psi)) == set(FEATURES_V2) and 0 <= share <= 1
