# 0009: Events go through Kafka, at least once

**Status:** accepted (G3)

## Context

Gateways wrote events straight into PostgreSQL. A long database outage lost them, and detection needs the same stream without slowing the gateway.

## Decision

- Gateways send events to Kafka. A separate processor checks and stores them, and is the only process besides the control plane with database access.
- The processor confirms its position only after the write. A crash repeats work, and the event ID makes repeats harmless. We promise *at least once*, not *exactly once*.
- While Kafka is away, events about blocked or monitored requests go to a file on disk, up to 256 MB. Events about allowed requests wait in memory and are lost first. Every loss is counted in `aegis_events_lost_total`.
- A message that can never be stored moves to `events.raw.v1.dlq` with the reason, so it cannot hold up the others. `dev.py dlq` lists them, and `dev.py dlq-replay` sends them through again.
- Kafka has its own network. The gateway may only write events, and the processor may only read them.

## Consequences

- A gateway that is killed, not stopped, can lose the events of its last few seconds during an outage.
- If the database refuses nothing but is down, the processor waits. Kafka keeps events for 7 days, or 1 GB per partition.
- One Kafka server is enough for the lab; production needs three. TLS was added after G7 ([ADR 0023](0023-tls-everywhere.md)).
- Events about allowed requests are still stored in PostgreSQL, because the dry run and the event list need them. They move to OpenSearch in G6.
- The plan's separate raw archive is not built. Kafka's 7 days cover replay until then.
