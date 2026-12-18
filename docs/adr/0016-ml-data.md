# 0016: Synthetic, labelled data for machine learning, with features from the gateway's code

**Status:** accepted (G5)

## Context

The models need labelled traffic. We have no real customers, and real attack traffic could not be shared anyway. Three common mistakes make results worthless:
- labels copied from our own rules, so a model learns to repeat them;
- features computed one way for training and another way live;
- splits that put the same client, the same attack or the same hour in training and test.

## Decision

### Traffic from a generator, labels from the scenario

`python -m aegis_ml dataset --seed N` (or `dev.py dataset`) generates 14 days of traffic for two tenants. Labels come from the scenario that made each event and are kept in a separate file. No detection rule decides them.

- **Normal clients:** customers on a computer or a phone, business users, support staff, night batch jobs and health checks. Phones change address during a session.
- **Hard cases.** Support staff open many customers' records. Batch jobs are fast, regular and run at night, and on the day their key is rotated they fail a dozen times. Month-end rushes hit rate limits. People paste old tokens. An old app version calls a removed path. Customers ask for an account they closed or mistype a payment.
- **Attacks in the five classes of the specification**, each in several variants of speed, spread and stealth:
  - authentication abuse (guessing keys, forged tokens);
  - authorization abuse (enumeration in sequence, at random or slowly, and admin functions);
  - flooding, from one address or several;
  - parameter manipulation;
  - scanning, fast or slow.
  Each family attacks three times a day, at any hour. Some attacks use a real customer's account.
- **Withheld family:** key guessing spread over 50 to 200 addresses, each trying only now and then. It is never in training or validation, and is reported on its own.

Every event matches the published event schema. The gateway's own parser checks it while the features are built.

### Features from the gateway's code

The package `gateway/internal/features` turns events into one row per client and minute, with the 10 inputs of the specification (v1) and 4 more (v2): share of schema violations, distinct object IDs, how sequential they are, and how regular the timing is. The dataset build runs this code (`gateway features`), and live scoring will use the same code. A logged-in client is identified by its account, anyone else by address.

For this, events now carry the body size and the start of a SHA-256 of the User-Agent. The text itself is never stored, because the client controls it.

### Splits that do not leak

- **Time:** training covers days 1–8, validation days 9–10, test days 11–14.
- **Clients:** each normal client belongs to one split, chosen by a fixed hash within its kind, and only its rows from that split's days are kept. Each attack run belongs to the split of the day it started.
- **The build fails** if a client or run is in two splits, if validation or test is not later than training, if a split lacks a class, if the withheld family is missing, or if a row has inputs other than the declared features.
- **Warnings in the report:** a single feature that separates a class almost perfectly, and test attacks identical to training rows.

### Versions

A dataset is a folder named by the hash of its files, with a manifest of seed, versions, file hashes and row counts, and a report. The same seed gives the same bytes, which a test checks. Datasets are rebuilt rather than committed.

## Consequences

- **Synthetic data shows that the method works, not how it performs on real traffic.** Every report says so.
- **The attacks are easier than real ones.** Several classes can be separated by one feature with AUC above 0.99, as the report warns. Refusals are the strongest signal, because the gateway already refuses most attacks. The models must be judged against the rules on the same data, and per kind of normal client.
- **Health checks make up most normal rows.** Error rates must be reported per kind of client, so that easy rows do not hide mistakes.
- **About half the generated rows are dropped** to keep clients and days apart.
- **A client identified by address mixes everyone behind one address.**
- **Live features follow in G5c.** Until then, only the shared code links training to live traffic.
