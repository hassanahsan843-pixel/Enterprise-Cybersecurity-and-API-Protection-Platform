# Model evaluation

> **Synthetic data.** Every number here comes from traffic our own generator made, with attacks we wrote. It measures how well the models learn our scenarios, not how well they would detect real attacks. Real traffic is messier and real attackers adapt.

Dataset `b4157fa5f0d8`, seed 7. Rows: train 45,053, withheld 1,055, validation 4,245, test 14,372.
Thresholds were set on the validation days to flag 1% of normal rows; the test days were used once, at the end.
Intervals resample whole clients and attack runs (a cluster bootstrap, 300 rounds).

## Model 1: anomaly detection

Isolation Forest per kind of client, trained without labels, against robust z-scores and against our rules.

| Method | Precision (95% CI) | Recall (95% CI) | False-positive rate (95% CI) | False alerts a day | PR-AUC | ROC-AUC | Runs detected | Median minutes to detect |
|---|---|---|---|---|---|---|---|---|
| isolation_forest | 56.6% (33.3%–91.5%) | 61.1% (45.6%–76.5%) | 1.4% (0.2%–10.6%) | 48 | 0.198 | 0.886 | 52/72 | 0.0 |
| zscore | 69.8% (44.6%–94.3%) | 34.7% (21.6%–47.4%) | 0.4% (0.1%–3.6%) | 15 | 0.336 | 0.858 | 23/72 | 0.0 |
| rules | 100.0% (100.0%–100.0%) | 88.7% (85.4%–91.8%) | 0.0% (0.0%–0.0%) | 0 | – | – | 72/72 | 0.0 |

| Normal rows flagged, by kind of client | isolation_forest | zscore | rules |
|---|---|---|---|
| batch_job | 29.5% | 9.2% | 0.0% |
| business | 0.8% | 8.4% | 0.0% |
| customer | 0.6% | 0.0% | 0.0% |
| forgetful | 0.0% | 0.0% | 0.0% |
| mobile_customer | 3.2% | 0.0% | 0.0% |
| monitoring | 0.0% | 0.0% | 0.0% |
| support_agent | 2.0% | 0.0% | 0.0% |

| Attack rows flagged, by family | isolation_forest | zscore | rules |
|---|---|---|---|
| enumeration_random | 100.0% | 0.0% | 100.0% |
| enumeration_sequential | 100.0% | 0.0% | 100.0% |
| enumeration_slow | 97.4% | 0.0% | 94.7% |
| flooding | 40.0% | 0.0% | 90.0% |
| function_level | 90.7% | 0.0% | 88.4% |
| key_guessing | 3.5% | 0.0% | 91.9% |
| parameter_manipulation | 100.0% | 84.9% | 87.2% |
| scanning | 50.0% | 88.1% | 92.9% |
| slow_scanning | 45.7% | 88.6% | 65.7% |
| spread_flooding | 21.7% | 0.0% | 82.6% |

## Model 2: classification

Chosen on validation macro F1: **random_forest**. The rules column is our detection rules on the same rows.

| Method | Macro F1 (95% CI) | F1 normal | F1 authentication_abuse | F1 authorization_abuse | F1 request_flooding | F1 parameter_manipulation | F1 scanning | Attack recall | False-positive rate | ROC-AUC (one against rest) |
|---|---|---|---|---|---|---|---|---|---|---|
| rules | 0.939 (0.912–0.961) | 0.998 | 0.958 | 0.968 | 0.902 | 0.932 | 0.876 | 88.7% | 0.0% | – |
| logistic_regression | 0.952 (0.891–0.973) | 0.998 | 0.780 | 0.996 | 1.000 | 0.950 | 0.987 | 99.5% | 0.4% | 1.000 |
| random_forest | 0.959 (0.908–0.975) | 0.998 | 0.820 | 0.987 | 1.000 | 0.977 | 0.974 | 98.0% | 0.3% | 1.000 |
| xgboost | 0.956 (0.901–0.972) | 0.998 | 0.820 | 0.978 | 1.000 | 0.966 | 0.974 | 98.0% | 0.3% | 0.999 |
| network_numpy | 0.938 (0.870–0.962) | 0.997 | 0.756 | 0.991 | 0.977 | 0.939 | 0.968 | 98.3% | 0.5% | 1.000 |
| network_pytorch | 0.938 (0.870–0.962) | 0.997 | 0.756 | 0.991 | 0.977 | 0.939 | 0.968 | 98.3% | 0.5% | 1.000 |

Confusion matrix of random_forest (rows are the truth, columns the prediction):

| | normal | authentication_abuse | authorization_abuse | request_flooding | parameter_manipulation | scanning |
|---|---|---|---|---|---|---|
| **normal** | 13,929 | 32 | 0 | 0 | 3 | 2 |
| **authentication_abuse** | 4 | 82 | 0 | 0 | 0 | 0 |
| **authorization_abuse** | 2 | 0 | 111 | 0 | 0 | 1 |
| **request_flooding** | 0 | 0 | 0 | 43 | 0 | 0 |
| **parameter_manipulation** | 1 | 0 | 0 | 0 | 85 | 0 |
| **scanning** | 1 | 0 | 0 | 0 | 0 | 76 |

| Attack recall by requests in the minute | rules | random_forest |
|---|---|---|
| 1-5 | 78.1% | 94.8% |
| 121- | 100.0% | 100.0% |
| 31-120 | 94.4% | 100.0% |
| 6-30 | 94.1% | 100.0% |

Feature set v1 (the 10 of the specification) against v2 (14), with XGBoost: macro F1 0.952 against 0.956.

### The neural network

Written with NumPy alone: 14 → 32 → 16 → 6, ReLU, softmax with cross-entropy, Adam; 1,110 parameters, 20 epochs with early stopping on validation loss.

- Backpropagation against central differences: largest relative difference 2.6e-05 (below 1e-4 is expected: a finite difference can step across the kink of a ReLU).
- Against PyTorch with the same weights: probabilities 1.1e-16, loss 0.0e+00, gradients 2.5e-15.
- After both trained from the same start, with the same batches: largest difference in probabilities 4.8e-15.

## Model 3: behavioural risk

Gradient boosting over each client's change from its own earlier minutes, both anomaly scores and whether a rule fired; against Model 1 alone.

| Method | Precision (95% CI) | Recall (95% CI) | False-positive rate (95% CI) | False alerts a day | PR-AUC | ROC-AUC | Runs detected | Median minutes to detect |
|---|---|---|---|---|---|---|---|---|
| behavioural_risk | 85.9% (79.7%–90.8%) | 99.3% (98.4%–100.0%) | 0.5% (0.2%–3.6%) | 16 | 0.996 | 1.000 | 72/72 | 0.0 |
| model1_alone | 56.6% (33.3%–91.5%) | 61.1% (45.6%–76.5%) | 1.4% (0.2%–10.6%) | 48 | 0.198 | 0.886 | 52/72 | 0.0 |

## The withheld family

Slow key guessing spread over many addresses was kept out of training and validation. How much of it each method still flags, and how much it flags of the 92 normal test rows that look the same within a minute: an anonymous address whose requests were mostly refused, such as a person mistyping a key. **A method that flags both has learnt "a refused login", not this attack;** telling them apart needs memory across minutes and addresses, which these features do not have.

| Method | Withheld rows flagged | Runs detected | Look-alike normal rows flagged |
|---|---|---|---|
| isolation_forest | 0.0% | 0/3 | 0.0% |
| zscore | 0.0% | 0/3 | 0.0% |
| rules | 0.0% | 0/3 | 0.0% |
| logistic_regression | 100.0% | 3/3 | 51.1% |
| random_forest | 100.0% | 3/3 | 34.8% |
| xgboost | 100.0% | 3/3 | 34.8% |
| network_numpy | 100.0% | 3/3 | 53.3% |
| network_pytorch | 100.0% | 3/3 | 53.3% |
| behavioural_risk | 100.0% | 3/3 | 38.0% |

## Campaigns

DBSCAN over what random_forest flags, per tenant and hour, radius 3.0 chosen on validation: 64 campaigns for 72 true attack runs; adjusted Rand index 0.799 (1 is perfect agreement, 0 is chance); 93 flagged rows left alone.

## Exported models

All are candidates: none is used for any decision until a person approves it (G5c).

| Model | File | SHA-256 | Largest ONNX difference | Microseconds a row, alone / in a batch |
|---|---|---|---|---|
| logistic_regression | `logistic_regression.onnx` | `f2ddaff072fcbb19…` | 5.2e-07 | 12.1 / 0.13 |
| random_forest | `random_forest.onnx` | `a355f379c8faa309…` | 9.7e-07 | 18.7 / 6.26 |
| xgboost | `xgboost.onnx` | `384a3ee1279a9b50…` | 2.4e-07 | 35.4 / 14.7 |
| network_numpy | `network_numpy.onnx` | `7c77bd316aa39868…` | 1.2e-06 | 8.8 / 0.11 |
| isolation_forest_user | `isolation_forest_user.onnx` | `9b9b501531c17ce0…` | 3.2e-07 | – |
| isolation_forest_api_key | `isolation_forest_api_key.onnx` | `e59d28bf13843b00…` | 1.0e-07 | – |
| isolation_forest_ip | `isolation_forest_ip.onnx` | `133bbe6f5c493d39…` | 2.9e-07 | – |
