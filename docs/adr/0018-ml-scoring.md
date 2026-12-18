# 0018: Scoring in shadow first, then as one capped part of the risk score

**Status:** accepted (G5)

## Context

G5b exports models as ONNX candidates. Using them live raises four dangers:
- **Dependency.** Authentication or authorization comes to depend on a model, or on the service that runs it. The specification forbids both.
- **Unchecked models.** A model is used before anyone has seen how it behaves on real traffic.
- **Silent failure.** A file is swapped, or the features computed live differ from those it was trained on, and it fails silently.
- **False authority.** One model's score becomes a decision.

## Decision

### Features once, by the gateway's code

A new process, `gateway featurizer`, reads the event stream with its own consumer group. It runs the same `features` package as `gateway features` (training) and publishes one row per client and minute to `features.v1`, without event IDs:
- A minute is published 15 seconds after it ends.
- On starting fresh, the featurizer begins at the end of the stream.
- Minutes open when it stops are lost. Scoring is best effort, and nothing waits for it.

### A worker that can reach nothing that decides

`ml-worker` reads only `features.v1` and writes only predictions and drift:
- **Its networks** are `features`, with Kafka alone, and `scoring`, with the database alone. Both are internal, so the worker has no internet access and no route to a gateway, Redis, Envoy or the control plane. The end-to-end check proves this from inside the container.
- **Its database access** uses the pipeline's role, with grants limited to:
  - reading models that are in shadow or active;
  - writing predictions and drift.
- **Telemetry:** ONNX Runtime's telemetry is switched off.
- **Its image** has only NumPy, ONNX Runtime, the Kafka and PostgreSQL clients and Prometheus: 687 MB, against 3.5 GB for training.

### Models from the registry, checked every time

`model_registry` holds each model's bytes with its SHA-256, inputs, classes, threshold, training distribution, dataset and code commit. Rules:
- **Registration:** `POST /api/v1/ml/models` is for platform administrators, with a recent login. It refuses a file that does not match its hash, an input the gateway does not compute, and any extra field.
- **Unchangeable:** after registration, a model's file, inputs, threshold and registrar cannot change. A new version is a new row.
- **The worker checks the hash on every load**, and also refuses a model that does not load or takes the wrong number of inputs.
- **The database enforces it too.** A CHECK constraint compares the stored bytes with the hash, so even a faulty client cannot store a file under another file's hash. Writing this constraint caught a real fault: the API stored the base64 text instead of the file.

### Shadow comes first; a second person activates

States: `candidate → shadow → active → retired`, with `active → shadow` allowed.
- **Shadow:** the worker scores every minute and stores the prediction, marked as not counted. Analysts see predictions for their own tenant only (`/api/v1/ml/predictions`, `/api/v1/ml/shadow`). The shadow report says how often the model flagged a client in the same minute as one of our rules raised an alert about that client, and how often not.
- **Active:**
  - Activation needs `models:approve` and a different person from the one who registered the model.
  - Only one model may be active at a time.
  - A database trigger and constraints repeat these rules, so no path around the API can skip shadow or self-approve.
- **Audit:** every change needs a reason and is audited.

### As a signal: 10 points at most, never a decision

The detector reads flagged minutes of the active model every 3 seconds. Each one counts in a new risk category, `model`:
- **Its weight is 0.10 and it has no floor.** A model certain of an attack adds at most 10 points out of 100. On its own it cannot reach any challenge or block threshold, but it can support what the rules find.
- **What cannot change it:** predictions made in shadow never count, even after the model is activated. A person's risk reset also forgets what a model said before the reset.
- **It can only refuse.** The gateway reads risk only after authorization has agreed, and risk can only refuse. No score can let a request through.

### Drift

For each model, the worker compares its last 5,000 inputs with the training distribution of each input, using the population stability index:
- Below 0.1 is stable; above 0.25 is a shift worth acting on.
- Results go to `model_drift` (`/api/v1/ml/models/{id}/drift`) and to Prometheus (`aegis_ml_drift_psi`), with the share flagged.

Retraining happens only by a person's decision. Predictions are kept 7 days and drift 30.

## Consequences

- **Machine learning is optional, and the check proves it.** The whole attack suite runs with the featurizer and the worker stopped, and passes. The scenario that then starts them shows the same enforcement while scoring.
- An active model can tip a risk score that the rules have already raised past a threshold. That is the point of a signal, and the reason activation needs a second person after a period in shadow.
- **The live inputs are new data for the models.** On the lab's traffic, the synthetic-trained model gave a customer walking through other people's accounts 1.00 and an ordinary customer 0.00. That is two clients, not an evaluation; shadow mode exists to gather the real one.
- The worker uses the pipeline's database role rather than a role of its own, because new roles are only created on a fresh database. Its grants are narrow, and a role of its own is a known improvement.
