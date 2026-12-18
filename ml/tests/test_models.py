"""The network's mathematics, its agreement with PyTorch, the metrics, the exports,
and one full training run on a small dataset."""

import json
from types import SimpleNamespace

import numpy as np
import pytest
from aegis_ml import data, dataset, export, metrics, network, torchnet, train
from aegis_ml.generate import CLASSES


@pytest.fixture
def toy():
    rng = np.random.default_rng(1)
    x = rng.normal(size=(300, 14))
    y = (x[:, 0] > 0).astype(int) + 2 * (x[:, 1] > 1) + 3 * (x[:, 2] > 1.5)
    return x, np.minimum(y, 5)


def test_network_has_the_planned_size():
    assert network.Network.create(14, 6, 0).count == 14 * 32 + 32 + 32 * 16 + 16 + 16 * 6 + 6 == 1110
    assert network.Network.create(10, 6, 0).count == 982


def test_softmax_is_stable_and_sums_to_one():
    p = network.softmax(np.array([[1000.0, 1000.0, -1000.0], [0.0, 0.0, 0.0]]))
    assert np.isfinite(p).all()
    np.testing.assert_allclose(p.sum(axis=1), 1)
    np.testing.assert_allclose(p[0], [0.5, 0.5, 0])


def test_cross_entropy_by_hand():
    p = np.array([[0.7, 0.2, 0.1], [0.1, 0.1, 0.8]])
    assert network.cross_entropy(p, np.array([0, 2])) == pytest.approx(-(np.log(0.7) + np.log(0.8)) / 2)
    weighted = network.cross_entropy(p, np.array([0, 2]), np.array([1.0, 1.0, 3.0]))
    assert weighted == pytest.approx(-(np.log(0.7) + 3 * np.log(0.8)) / 4)


def test_backpropagation_matches_finite_differences(toy):
    x, y = toy
    net = network.Network.create(14, 6, 0)
    assert network.gradient_check(net, x[:60], y[:60], np.array([1, 2, 1, 3, 1, 1.0])) < 1e-6


def test_gradient_check_notices_a_wrong_gradient(toy, monkeypatch):
    x, y = toy
    net = network.Network.create(14, 6, 0)
    right = net.gradients

    def wrong(*a, **k):
        loss, grads = right(*a, **k)
        grads["W2"] = grads["W2"] * 1.1
        return loss, grads

    monkeypatch.setattr(net, "gradients", wrong)
    assert network.gradient_check(net, x[:60], y[:60]) > 1e-3


def test_pytorch_agrees_with_the_same_weights(toy):
    x, y = toy
    net = network.Network.create(14, 6, 3)
    gaps = torchnet.compare(net, x, y, np.array([1, 2, 1, 3, 1, 1.0]))
    assert max(gaps.values()) < 1e-10, gaps


def test_training_learns_and_both_implementations_agree(toy):
    x, y = toy
    net = network.Network.create(14, 6, 0)
    start = network.Network(net.sizes, {k: v.copy() for k, v in net.params.items()})
    before = net.loss(x[:200], y[:200])
    network.train(net, x[:200], y[:200], None, x[200:], y[200:], epochs=30, seed=0)
    twin = torchnet.train(start, x[:200], y[:200], None, x[200:], y[200:], epochs=30, seed=0)
    assert net.loss(x[:200], y[:200]) < before / 2
    assert np.abs(net.predict(x) - torchnet.predict(twin, x)).max() < 1e-6


def test_adam_first_step_moves_each_weight_by_the_rate():
    params = {"w": np.array([1.0, -1.0])}
    network.Adam(rate=0.1).update(params, {"w": np.array([5.0, -0.001])})
    np.testing.assert_allclose(
        params["w"], [0.9, -0.9], atol=1e-6
    )  # bias correction makes the first step ±rate


def test_binary_metrics():
    truth = np.array([1, 1, 1, 0, 0, 0, 0, 0], bool)
    flagged = np.array([1, 1, 0, 1, 0, 0, 0, 0], bool)
    m = metrics.binary(truth, flagged)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (2, 1, 1, 4)
    assert m["precision"] == pytest.approx(2 / 3) and m["recall"] == pytest.approx(2 / 3)
    assert m["false_positive_rate"] == pytest.approx(0.2)
    assert np.isnan(metrics.binary(np.zeros(3, bool), np.zeros(3, bool))["precision"])


def test_intervals_resample_whole_units():
    # Two units, each perfectly consistent: a row bootstrap would give a narrow interval,
    # resampling the units shows that only two independent things were observed.
    units = np.array(["a"] * 50 + ["b"] * 50)
    hit = np.array([1] * 50 + [0] * 50, bool)
    lo, hi = metrics.interval(units, lambda i: {"rate": hit[i].mean()})["rate"]
    assert lo == 0 and hi == 1


def test_latency_counts_minutes_to_the_first_flag():
    split = SimpleNamespace(
        attack=np.array([1, 1, 1, 1, 1, 0], bool), unit=np.array(["r1", "r1", "r1", "r2", "r2", "u"]),
        start=np.array([10, 11, 12, 50, 51, 0]),
    )  # fmt: skip
    out = metrics.latency(split, np.array([0, 0, 1, 0, 0, 1], bool))
    assert out == {"runs": 2, "detected": 1, "median_minutes": 2.0, "max_minutes": 2.0}


def test_network_onnx_matches(toy):
    x, _ = toy
    net = network.Network.create(14, 6, 0)
    scale = SimpleNamespace(mean=x.mean(0), std=x.std(0))
    native = net.predict((x - scale.mean) / scale.std)
    exported = export.run(export.network_model(net, scale), x)[0]
    assert export.difference(native, exported) < 1e-5


def test_exports_are_the_same_bytes_every_time(toy):
    from xgboost import XGBClassifier

    x, y = toy
    model = XGBClassifier(n_estimators=5, max_depth=2, random_state=0).fit(x, y)
    assert (
        export.xgboost_model(model, 14).SerializeToString()
        == export.xgboost_model(model, 14).SerializeToString()
    )


def test_rules_map_to_classes():
    assert set(data.RULE_CLASS.values()) <= set(CLASSES[1:])
    assert set(data.RULE_ORDER) == set(data.RULE_CLASS)


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    folder = dataset.build(5, 0.1, tmp_path_factory.mktemp("data"))
    return train.main(folder, tmp_path_factory.mktemp("models"), 5, "test")


def test_full_run_writes_checked_models(trained):
    result = json.loads((trained / "metrics.json").read_text(encoding="utf-8"))
    registry = json.loads((trained / "registry.json").read_text(encoding="utf-8"))
    assert {"model1", "model2", "model3", "withheld", "campaigns", "networks"} <= set(result)
    assert result["networks"]["gradient_check"] < 1e-4  # finite differences straddle ReLU kinks on real rows
    assert result["networks"]["trained_difference"] < 1e-4
    for e in registry:
        assert e["state"] == "candidate" and e["approved_by"] is None
        assert e["onnx_difference"] < 1e-3, e["name"]
        assert len(e["sha256"]) == 64 and (trained / e["file"]).exists()
    assert not list(trained.glob("*.pkl")), "models leave only as ONNX"
    assert "Synthetic data" in (trained / "EVALUATION.md").read_text(encoding="utf-8")


def test_rules_run_offline_over_the_same_events(trained):
    hits = [json.loads(line) for line in (trained / "rules.jsonl").read_text(encoding="utf-8").splitlines()]
    assert hits and {"credential_attack", "object_enumeration"} <= {h["rule"] for h in hits}
