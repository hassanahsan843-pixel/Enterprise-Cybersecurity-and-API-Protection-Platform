# ADR 0003: Apache Kafka instead of Redpanda

Status: accepted, 17 December 2026.

Redpanda's main repository was archived in November 2026. From version 26.3.1 it ships as binaries under a community licence limited to 50 cores per organization. Kafka is Apache-2.0 and runs without ZooKeeper. Clients use the standard protocol, so the choice is reversible.

Cost: Kafka runs on the JVM and needs roughly 1 GB of memory (estimate).
