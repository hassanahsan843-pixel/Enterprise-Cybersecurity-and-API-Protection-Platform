"""The scoring worker: one row per client and minute in, predictions out.

It reads only `features.v1` and writes only predictions and drift. It has no
way to reach a gateway, Redis or a request: if it stops, nothing is refused or
let through that would not have been anyway. Models in shadow are recorded;
only an approved, active model's flags are counted by the detector, and then as
one capped part of a risk score (ADR 0018).

Each model is loaded from the registry and checked against its SHA-256 every
time; a model whose bytes do not match is refused.
"""

import base64
import functools
import hashlib
import http.client
import json
import logging
import math
import os
import signal
import ssl
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from uuid import UUID

import numpy as np
import onnxruntime
import psycopg
from prometheus_client import Counter, Gauge, Histogram, start_http_server
from psycopg.rows import dict_row

from aegis_ml import drift

log = logging.getLogger("aegis_ml.worker")
onnxruntime.disable_telemetry_events()  # nothing about our traffic leaves the worker
PORT = 9100
TOPIC = "features.v1"  # written by the gateway's featurizer
KINDS = {"user", "api_key", "ip"}
FEATURES_VERSION = 2
REFRESH_S, DRIFT_S, PRUNE_S = 30, 60, 3600
DRIFT_ROWS, DRIFT_MIN = 5000, 200
BATCH, WAIT_S = 500, 1.0

ready = Gauge("aegis_ml_ready", "1 while the worker reads and writes.")
loaded = Gauge("aegis_ml_models_loaded", "Models in shadow or active that passed their hash check.")
rejected = Counter(
    "aegis_ml_models_rejected_total",
    "Models refused because their bytes do not match their hash or do not load.",
)
scored = Counter("aegis_ml_rows_scored_total", "Client minutes scored.", ["model"])
flagged_total = Counter("aegis_ml_flagged_total", "Client minutes flagged.", ["model", "state"])
invalid = Counter("aegis_ml_rows_invalid_total", "Feature rows that were not understood.")
latency = Histogram(
    "aegis_ml_batch_seconds", "Time to score and store one batch.", buckets=(0.01, 0.05, 0.1, 0.5, 1, 5)
)
psi_gauge = Gauge(
    "aegis_ml_drift_psi", "Population stability of an input against training.", ["model", "feature"]
)


@dataclass
class Model:
    id: str
    name: str
    version: int
    state: str
    output: str
    entity_kind: str | None
    inputs: list[str]
    classes: list[str] | None
    threshold: float
    reference: dict
    session: onnxruntime.InferenceSession
    recent: deque = field(default_factory=lambda: deque(maxlen=DRIFT_ROWS))
    flags: deque = field(default_factory=lambda: deque(maxlen=DRIFT_ROWS))

    @property
    def label(self) -> str:
        return f"{self.name}@{self.version}"

    def applies(self, row: dict) -> bool:
        return self.entity_kind is None or self.entity_kind == row["entity_kind"]

    def score(self, x: np.ndarray) -> tuple[np.ndarray, list[str | None], np.ndarray]:
        """Scores from 0 to 1, where 1 is surely an attack; a label; and whether it is flagged."""
        outputs = self.session.run(None, {self.session.get_inputs()[0].name: x.astype(np.float32)})
        if self.output == "probabilities":
            p = next(o for o in outputs if getattr(o, "ndim", 0) == 2)
            attack = 1 - p[:, self.classes.index("normal")]
            return attack, [self.classes[i] for i in p.argmax(axis=1)], attack >= self.threshold
        # Isolation Forest: below the threshold is strange. Mapped to 0..1, 0.5 at the threshold.
        decision = np.asarray(outputs[1], dtype=np.float64).ravel()
        strange = 1 / (1 + np.exp(np.clip((decision - self.threshold) * 20, -50, 50)))
        return strange, [None] * len(decision), decision < self.threshold


def load(row: dict) -> Model | None:
    """A registry row into a model, or None when its bytes do not match its hash."""
    content = bytes(row["content"])
    if hashlib.sha256(content).hexdigest() != row["sha256"]:
        rejected.inc()
        log.error("model refused: its bytes do not match its SHA-256", extra={"model": row["name"]})
        return None
    options = onnxruntime.SessionOptions()
    options.intra_op_num_threads = 1
    try:
        session = onnxruntime.InferenceSession(content, options, providers=["CPUExecutionProvider"])
    except Exception:  # an ONNX Runtime error of any kind: the file is not a usable model
        rejected.inc()
        log.exception("model refused: it does not load", extra={"model": row["name"]})
        return None
    if session.get_inputs()[0].shape[-1] not in (len(row["inputs"]), None, "None"):
        rejected.inc()
        log.error("model refused: it takes a different number of inputs", extra={"model": row["name"]})
        return None
    return Model(
        str(row["id"]), row["name"], row["version"], row["state"], row["output"], row["entity_kind"],
        list(row["inputs"]), list(row["classes"]) if row["classes"] else None, float(row["threshold"]),
        row["reference"] or {}, session,
    )  # fmt: skip


def parse(raw: bytes) -> dict | None:
    """A feature row, checked. The topic is written only by the featurizer, but a
    wrong row must cost one row, not the worker."""
    try:
        row = json.loads(raw)
        UUID(row["tenant_id"])
        values = row["features"]
        ok = (
            row["features_version"] == FEATURES_VERSION and row["entity_kind"] in KINDS
            and isinstance(row["entity"], str) and 0 < len(row["entity"]) <= 300
            and isinstance(values, dict)
            and all(isinstance(v, int | float) and math.isfinite(v) and v >= 0 for v in values.values())
        )  # fmt: skip
        row["window_start"] = str(row["window_start"])
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        invalid.inc()
        return None
    return row


def predict(models: list[Model], rows: list[dict]) -> list[tuple]:
    """Every applicable model on every row: tuples ready for model_predictions."""
    out = []
    for m in models:
        mine = [r for r in rows if m.applies(r) and all(n in r["features"] for n in m.inputs)]
        if not mine:
            continue
        x = np.log1p(np.array([[r["features"][n] for n in m.inputs] for r in mine], dtype=np.float64))
        scores, labels, flags = m.score(x)
        m.recent.extend(x)
        m.flags.extend(bool(f) for f in flags)
        scored.labels(m.label).inc(len(mine))
        flagged_total.labels(m.label, m.state).inc(int(flags.sum()))
        out += [
            (
                r["tenant_id"],
                m.id,
                r["entity_kind"],
                r["entity"],
                r["window_start"],
                float(s),
                lbl,
                bool(f),
                m.state == "active",
            )
            for r, s, lbl, f in zip(mine, scores, labels, flags, strict=True)
        ]
    return out


def drift_rows(models: list[Model]) -> list[tuple]:
    """For each model with enough recent rows: its inputs' stability against training."""
    out = []
    for m in models:
        if len(m.recent) < DRIFT_MIN or not m.reference:
            continue
        values = drift.compare(m.reference, np.array(m.recent), m.inputs)
        for feature, v in values.items():
            psi_gauge.labels(m.label, feature).set(v)
        out.append((m.id, len(m.recent), json.dumps(values), float(np.mean(m.flags))))
    return out


# One statement for a whole batch. Rows for a tenant that no longer exists are dropped.
INSERT = """INSERT INTO model_predictions (tenant_id, model_id, entity_kind, entity_id, window_start, score, label, flagged, active)
    SELECT p.* FROM unnest(%s::uuid[], %s::uuid[], %s::text[], %s::text[], %s::timestamptz[], %s::float8[], %s::text[],
                           %s::boolean[], %s::boolean[])
         AS p (tenant_id, model_id, entity_kind, entity_id, window_start, score, label, flagged, active)
    WHERE EXISTS (SELECT 1 FROM tenants t WHERE t.id = p.tenant_id)
    ON CONFLICT DO NOTHING"""
MODELS = """SELECT id, name, version, sha256, content, output, entity_kind, inputs, classes, threshold, reference, state
    FROM model_registry WHERE state IN ('shadow', 'active')"""


class Worker:
    def __init__(self, db_url: str, consumer):
        self.db_url, self.consumer = db_url, consumer
        self.db: psycopg.Connection | None = None
        self.models: dict[str, Model] = {}  # by sha256, so a model is loaded once
        self.refreshed = self.drifted = self.pruned = 0.0
        self.stopping = False

    def connect(self) -> psycopg.Connection:
        if self.db is None or self.db.closed:
            # TLS only, the lab authority only, and the server's name checked.
            self.db = psycopg.connect(
                self.db_url, autocommit=False, connect_timeout=5, sslmode="verify-full", sslrootcert=ca_file()
            )
        return self.db

    def refresh(self) -> None:
        with self.connect().cursor(row_factory=dict_row) as cur:
            rows = cur.execute(MODELS).fetchall()
        self.connect().rollback()
        current = {}
        for r in rows:
            known = self.models.get(r["sha256"])
            if known and known.id == str(r["id"]):
                known.state = r["state"]  # promotion or demotion takes effect without reloading
                current[r["sha256"]] = known
            elif m := load(r):
                current[r["sha256"]] = m
        self.models = current
        loaded.set(len(current))
        self.refreshed = time.monotonic()

    def store(self, predictions: list[tuple]) -> None:
        db = self.connect()
        if not predictions:
            return
        with db.cursor() as cur:
            cur.execute(INSERT, [list(column) for column in zip(*predictions, strict=True)])
        db.commit()

    def housekeeping(self) -> None:
        now = time.monotonic()
        db = self.connect()
        if now - self.drifted > DRIFT_S:
            rows = drift_rows(list(self.models.values()))
            with db.cursor() as cur:
                cur.executemany(
                    "INSERT INTO model_drift (model_id, rows, psi, flagged_share) VALUES (%s, %s, %s::jsonb, %s)",
                    rows,
                )
            db.commit()
            self.drifted = now
        if now - self.pruned > PRUNE_S:
            with db.cursor() as cur:
                cur.execute("DELETE FROM model_predictions WHERE created_at < now() - interval '7 days'")
                cur.execute("DELETE FROM model_drift WHERE computed_at < now() - interval '30 days'")
            db.commit()
            self.pruned = now

    def step(self) -> None:
        if time.monotonic() - self.refreshed > REFRESH_S:
            self.refresh()
        messages = self.consumer.consume(BATCH, WAIT_S)
        rows = []
        for msg in messages:
            if msg.error():
                log.warning("kafka: %s", msg.error())
                continue
            if row := parse(msg.value()):
                rows.append(row)
        if rows and self.models:
            with latency.time():
                self.store(predict(list(self.models.values()), rows))
        if messages:
            # After the predictions are stored: a crash scores some minutes twice,
            # which the primary key turns into nothing.
            self.consumer.commit(asynchronous=False)
        self.housekeeping()
        ready.set(1)

    def run(self) -> None:
        while not self.stopping:
            try:
                self.step()
            except (psycopg.Error, OSError) as e:
                ready.set(0)
                log.warning("scoring interrupted; trying again: %s", e)
                if self.db is not None:
                    self.db.close()
                self.db = None
                time.sleep(2)
        self.consumer.close()


def written(value: str) -> str:
    """A base64 PEM value as a private temporary file, for libraries that read only files."""
    with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as f:
        f.write(base64.b64decode(value))
    return f.name


@functools.cache
def ca_file() -> str:
    """The lab authority as a file, for libpq."""
    return written(os.environ["AEGIS_CA_CERT"])


def consumer():
    from confluent_kafka import Consumer

    return Consumer({
        "bootstrap.servers": os.environ["AEGIS_KAFKA_ADDR"], "security.protocol": "SASL_SSL",
        "ssl.ca.pem": base64.b64decode(os.environ["AEGIS_CA_CERT"]).decode(),
        "ssl.endpoint.identification.algorithm": "https",
        "sasl.mechanisms": "PLAIN", "sasl.username": "ml", "sasl.password": os.environ["AEGIS_KAFKA_PASSWORD"],
        "group.id": "ml", "enable.auto.commit": False, "auto.offset.reset": "latest", "client.id": "ml",
    })  # fmt: skip


def healthcheck() -> int:
    secure = ssl.create_default_context(cadata=base64.b64decode(os.environ["AEGIS_CA_CERT"]).decode())
    # The context verifies the certificate against the lab authority and checks the name.
    # nosemgrep: python.lang.security.audit.httpsconnection-detected.httpsconnection-detected
    connection = http.client.HTTPSConnection("127.0.0.1", PORT, timeout=1, context=secure)
    try:
        connection.request("GET", "/metrics")
        return 0 if b"aegis_ml_ready 1.0" in connection.getresponse().read() else 1
    except OSError:
        return 1
    finally:
        connection.close()


def main() -> None:
    if sys.argv[1:] == ["healthcheck"]:
        sys.exit(healthcheck())
    logging.basicConfig(level=logging.INFO, format='{"level":"%(levelname)s","msg":"%(message)s"}')
    # Metrics over TLS only; the server reads its certificate from files.
    certfile, keyfile = (written(os.environ.pop(f"AEGIS_WORKERS_{part}")) for part in ("CERT", "KEY"))
    start_http_server(PORT, certfile=certfile, keyfile=keyfile)
    c = consumer()
    c.subscribe([TOPIC])
    w = Worker(os.environ["AEGIS_EVENTS_URL"], c)

    def stop(*_):
        w.stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("scoring worker started")
    w.run()


if __name__ == "__main__":
    main()
