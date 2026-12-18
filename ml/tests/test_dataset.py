"""The generator is reproducible and realistic in form; the dataset does not leak."""

import json
import random
from collections import Counter
from pathlib import Path

import pytest
from aegis_ml import dataset, generate
from jsonschema import Draft202012Validator, FormatChecker

SCHEMA = json.loads(Path("/schemas/security-event.v1.json").read_text(encoding="utf-8"))
SCALE = 0.1


@pytest.fixture(scope="module")
def small():
    return generate.generate(3, SCALE)


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    return dataset.build(3, SCALE, tmp_path_factory.mktemp("data"))


def test_same_seed_same_bytes(tmp_path):
    for name in ("a", "b"):
        (tmp_path / name).mkdir()
        generate.write(generate.generate(11, SCALE), tmp_path / name)
    for f in ("events.jsonl", "labels.jsonl"):
        assert (tmp_path / "a" / f).read_bytes() == (tmp_path / "b" / f).read_bytes()
    generate.write(generate.generate(12, SCALE), tmp_path)
    assert (tmp_path / "events.jsonl").read_bytes() != (tmp_path / "a" / "events.jsonl").read_bytes()


def test_events_follow_the_published_contract(small):
    check = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
    for event in random.Random(0).sample(small.events, 2000):
        check.validate(event)
    assert all("label" not in e and "family" not in e for e in small.events), "labels stay apart"


def test_every_class_and_the_withheld_family(small):
    labels = Counter(item["label"] for item in small.labels)
    assert set(labels) == set(generate.CLASSES)
    assert any(item["family"] == generate.WITHHELD for item in small.labels)
    assert labels["normal"] > sum(n for c, n in labels.items() if c != "normal"), "mostly normal, as in life"


def test_refused_logins_name_nobody(small):
    for event in small.events:
        if event["event_type"] == "AUTHENTICATION_FAILURE":
            assert event["principal_id"] is None and event["source_ip"]


def test_dataset(built):
    manifest = json.loads((built / "manifest.json").read_text())
    assert built.name == manifest["id"]
    assert set(manifest["rows"]) == {"train", "validation", "test", "withheld"}
    rows = [json.loads(line) for line in (built / "dataset.jsonl").open()]
    assert {r["label"] for r in rows if r["split"] == "withheld"} == {"authentication_abuse"}
    assert all(r["family"] != generate.WITHHELD for r in rows if r["split"] != "withheld")
    report = (built / "REPORT.md").read_text()
    assert "## Checks" in report and "Synthetic traffic" in report


def test_same_seed_same_dataset(built, tmp_path):
    again = dataset.build(3, SCALE, tmp_path)
    assert again.name == built.name
    assert (again / "dataset.jsonl").read_bytes() == (built / "dataset.jsonl").read_bytes()


def row(split, unit, start, label="normal", **features):
    values = dict.fromkeys(dataset.FEATURES_V2, 0.0) | features
    return {
        "split": split,
        "unit": unit,
        "label": label,
        "family": label,
        "window_start": start,
        "features": values,
    }


def clean():
    rows = []
    for split, start in (("train", "2026-03-24"), ("validation", "2026-04-01"), ("test", "2026-04-03")):
        for i, cls in enumerate(generate.CLASSES):
            rows.append(
                row(split, f"{split}-{i}", f"{start}T10:00:00Z", cls, request_frequency=i + random.random())
            )
    return [*rows, row("withheld", "w", "2026-03-30T10:00:00Z", "authentication_abuse")]


def test_leaks_are_refused():
    dataset.check(clean())
    for change, message in (
        (lambda r: r.__setitem__(0, r[0] | {"unit": "test-0"}), "more than one split"),
        (lambda r: r.__setitem__(0, r[0] | {"window_start": "2026-04-05T10:00:00Z"}), "not later"),
        (lambda r: r[0]["features"].__setitem__("label", 1), "unexpected inputs"),
        (lambda r: r.pop(), "withheld"),
        (lambda r: r.__delitem__(slice(12, 18)), "empty split"),
    ):
        rows = clean()
        change(rows)
        with pytest.raises(dataset.Leak, match=message):
            dataset.check(rows)


def test_a_perfect_feature_is_reported():
    rows = [row("train", f"n{i}", "2026-03-24T11:00:00Z", unique_endpoints=1) for i in range(5)]
    rows += [row("train", f"s{i}", "2026-03-24T11:00:00Z", "scanning", unique_endpoints=50) for i in range(5)]
    assert ("scanning", "unique_endpoints", 1.0) in dataset.separators(rows)


def test_auc():
    assert dataset.auc([3, 4], [1, 2]) == 1
    assert dataset.auc([1, 2], [3, 4]) == 0
    assert dataset.auc([1, 1], [1, 1]) == 0.5
