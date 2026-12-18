# 0017: Models compared with the rules, exported as ONNX candidates

**Status:** accepted (G5)

## Context

G5a gave us labelled synthetic traffic and features computed by the gateway's own code. The specification asks for three models:
1. anomaly detection;
2. classification of attacks, including a neural network written by hand;
3. behavioural risk.

Each must beat a simple baseline before it is worth anything. The usual mistakes:
- reporting accuracy on data where 97% of rows are normal;
- tuning on the test set;
- comparing a model with nothing;
- shipping a model file that runs code when loaded.

Our own detection rules exist already. A model is only worth adding where it does better than they do on the same events.

## Decision

### One command, one seed

`dev.py train` (or `python -m aegis_ml train --dataset FOLDER --seed N`) trains every model on the newest dataset. It runs without a network and writes a folder named by the dataset and seed. That folder holds `metrics.json`, `EVALUATION.md`, the ONNX files, `registry.json` and the rules' findings. Running it twice gives the same numbers.

### Every model against a baseline, on the same rows

- **Our rules.** The gateway binary has a `rules` command, which runs the built-in detection rules over the dataset's events as the detector would have seen them live. Each finding becomes a class for its client and minute. This is the baseline for every model.
- **Model 1, anomaly detection without labels.**
  - Method: Isolation Forest, one per kind of client (people, API keys, anonymous addresses), so a batch job is never compared with a person.
  - Baseline: robust z-scores (median and MAD) on the same features.
- **Model 2, classification into the six classes.**
  - Methods: logistic regression, random forest, XGBoost, and a neural network written with NumPy alone.
  - Training: each is trained with class weights, so rare attack classes count.
  - Choice: the model is chosen by macro F1 on the validation days.
- **Model 3, behavioural risk.**
  - Inputs: each client's change from its own earlier minutes ("normally 8 a minute, now 300"), both anomaly scores, and whether a rule fired.
  - Method: gradient boosting, giving one probability of attack.
  - Baseline: Model 1 alone.
- **Campaigns.** DBSCAN groups flagged minutes by behaviour and time, per tenant and hour, with at most 500 rows a batch. The radius is chosen on validation. The result is compared with the true attack runs by adjusted Rand index.

All inputs are log(1 + feature). Every feature is a count, ratio or duration, so the logarithm is always defined, and it keeps the exported models free of hidden preprocessing.

### Thresholds on validation, test used once

Thresholds flag 1% of normal validation rows. Model 1 sets one per kind of client. The test days are scored once, after every choice is made.

### Metrics that show the errors

The report gives, on the test days:
- precision, recall, F1, false-positive and false-negative rates, ROC-AUC, PR-AUC, the confusion matrix, and macro F1;
- false alerts a day, and the share flagged for each kind of normal client;
- recall by attack family and by intensity;
- how long each attack run goes before its first flag;
- the withheld family for every method, however poor.

Rows from one client or attack run are alike, so intervals resample whole clients and runs (a cluster bootstrap, 300 rounds). Resampling rows would make them look narrower than they are.

### The network by hand, checked twice

The network is 14 → 32 → 16 → 6 with ReLU, softmax with cross-entropy, backpropagation and Adam: 1,110 parameters. It is checked in two ways:
- backpropagation is compared with central differences for parameters in every layer;
- a PyTorch copy with the same weights must give the same probabilities, loss and gradients. After both train from the same start, with the same batches and settings, their predictions must still agree.

If a tree model does better, the tree model is chosen, and the report says so.

### Only ONNX leaves training

Pickle files run code when loaded, so a model leaves training only as ONNX:
- each export is run with ONNX Runtime and compared with the model it came from;
- each file is identified by its SHA-256;
- `registry.json` records each model's name, file, hash, dataset, code commit, inputs, preprocessing, threshold and test score;
- its state is `candidate`, with nobody's approval.

No model is used for any decision in G5b. G5c adds the scoring worker, first in shadow mode, and approval by a second person ([ADR 0018](0018-ml-scoring.md)).

### CPU only, Debian

PyTorch, XGBoost and ONNX Runtime publish no packages for Alpine, so the ML image is Debian slim. PyTorch comes from its CPU index and XGBoost as `xgboost-cpu`, which avoids gigabytes of GPU libraries. The image is still 3.5 GB, almost all of it PyTorch. The gateway and control plane never load it.

## Consequences

- Each model's worth is a measured difference from our rules, with intervals, on the same events.
- On seed 7 ([results](../ml/evaluation-seed7.md)):
  - The random forest is the candidate. It reaches 98.0% attack recall at a 0.3% false-positive rate, against 88.7% and 0% for the rules. This meets the specification's 90% recall on our controlled test set.
  - Its gain is mostly in quiet minutes: 94.8% against 78.1% when a minute has 1 to 5 requests.
  - The hand-written network is below the tree models (macro F1 0.938 against 0.959), so it is not chosen.
- **The models flag honest people the rules never flag:**
  - 13% of the minutes of people who mistype their key;
  - 5% of phones changing address;
  - Isolation Forest, 30% of batch jobs' minutes.
  These are the costs to watch in shadow mode.
- **The withheld family is not detected in any meaningful sense.** The classifiers flag all of it, but also a third to a half of honest minutes that look the same in one minute. Detecting it needs memory across minutes and addresses, which the features do not have.
- **The numbers describe our generator, not the world.** One feature alone separates each attack class (G5a), so high scores mainly mean that the models learnt our scenarios. Real traffic would score lower.
- The test set is small for some classes, which shows in wide intervals.
- Rows dropped at split edges and the minute window mean that an attack shorter than a minute shows as one row.
- Nothing here can change an enforcement decision. Authentication and authorization never depend on a model.
