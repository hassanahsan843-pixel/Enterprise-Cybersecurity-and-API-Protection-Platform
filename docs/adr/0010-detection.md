# 0010: Detection reads the event stream beside the traffic

**Status:** accepted (G3)

## Context

Some attacks are invisible in a single request: trying one account after another, guessing tokens, scanning. Finding them needs memory across requests. That memory must not slow a request down, and a mistake in it must not let anyone in or lock anyone out.

## Decision

**A separate detector** reads the same Kafka topic as the processor, independently of it. Nothing waits for it. What a risk score may do is decided in [ADR 0011](0011-risk-and-flow-policies.md).

**Rules are data** in [`rules.json`](../../gateway/internal/detect/rules.json), each with a version, threshold, time window, severity, confidence and cooldown. A tenant can change a threshold, switch a rule off, or suppress it for one cause for at most 30 days. Every such change is audited.

**What is usual** is learned per user, API key, address and endpoint, in intervals of five minutes. Traffic is called unusual only if a Z-score *and* a comparison with the median agree *and* there is enough of it. Endpoints are compared with the same hour of the week once two weeks are known. New identities are compared with others of their kind. A sudden jump changes the baseline only a little, so an attacker cannot quickly make an attack normal.

**Risk, 0 to 100**, is the higher of two values:

- the weighted sum of the specification: authentication 0.30, authorization 0.25, traffic 0.20, request 0.15, reputation 0.10;
- the floor of the strongest single finding. With the sum alone, certain proof of one kind of attack scores 25.

It halves every 15 minutes. Each score stores the rules that caused it.

**Who is blamed** matters as much as what is found:

- Failed logins count against the address, never against the account they name. Anyone can write a name into a forged token.
- Refusals caused by the risk score itself do not count, or nobody could recover.
- A new network alone does nothing. It counts only for an API key that is also being refused.
- Expired tokens are not an attack.

**One alert per cause.** Alerts are joined by tenant, rule and cause, and repeats raise a counter. After the cooldown a new one is made. An alert closed as harmless stays quiet while it goes on; one closed as a real attack returns if the attack continues. At most 200 new alerts per rule, tenant and hour, so a botnet cannot bury the list; the rest are counted.

**No repeats, no gaps.** Alerts, scores and the position in Kafka are saved in one transaction. After a restart the last hour is read again only to refill the time windows. A second detector waits until the first is gone.

## Consequences

- One detector does all the work. It handled about 230,000 events per second on one core in a benchmark without the database, against a target of 10,000.
- Thresholds are starting values, chosen by judgement. G5 measures them with labelled data.
- Many people behind one address share its risk. Decisions therefore never use the risk of an address against a caller who is logged in.
- An attacker who stays below every threshold, or uses a new address for each attempt, is not found by these rules.
- A wrong password is seen by the identity provider, not by us. The platform sees only refused tokens and keys. Our own Keycloak locks operators after repeated attempts; customers are up to the provider of each tenant.
- The detector shares a database account with the processor. Neither can read events, credentials or policies.
- Findings, risk and settings live in PostgreSQL. The topics `signals.v1` and `alerts.v1` and the outbox in the plan are left out until something needs to read them.
