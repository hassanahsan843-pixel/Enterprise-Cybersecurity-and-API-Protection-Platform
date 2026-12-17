# G0 experiments

Four questions the architecture depends on, answered before building on them. Run on 17 December 2026 with Envoy 1.40.2, Go 1.27.5 and PostgreSQL 18.7.

S1–S3 run in CI on every change:

```powershell
uv run --no-project scripts/dev.py experiments
```

## Results

| ID | Question | Answer |
|---|---|---|
| S1 | Does the backend receive anything before the verdict? | **No, in buffered mode:** zero bytes, counted at the TCP layer. Streamed mode does leak |
| S1 | Can the body mode be chosen per request? | Yes |
| S2 | Which Envoy replies skip our processor? | Those created while parsing. Replies for missing routes and dead backends do reach it |
| S3 | Does tenant context stay isolated in a connection pool? | Yes, with transaction-local settings and forced RLS |
| S4 | What does the `ext_proc` hop cost? | About 1 ms at p50 |

## Findings that changed the design

**Envoy's body limit is unreliable.** With a 64 KB buffer limit, results depended on whether the body arrived before the processor's header verdict:

| Body | Arrives after the verdict | Arrives before the verdict |
|---|---|---|
| Up to 64 KB | 200 | 200 |
| 66–80 KB | 413 | **200, limit ignored** |
| 131 KB and above | 413 | **Request hangs** |

Fast clients hit the right-hand column. The processor now checks `Content-Length` itself (413), refuses undeclared lengths on inspected routes (411), and `request_timeout` ends anything left (408). See [ADR 0001](../../docs/adr/0001-envoy-ext-proc.md).

**Protocol errors get no reply.** For conflicting lengths, oversized headers, underscore headers and non-HTTP input, Envoy closed the connection without sending a response, while its access log recorded 400 or 431. Events for these must come from the access log.

**Three ways to lose tenant isolation** are kept as tests: session-level settings, default views, and direct grants on partitions. See [ADR 0002](../../docs/adr/0002-tenant-isolation.md).

## S4 latency

1,000 requests/s at a constant arrival rate, 15 seconds per run. Median of three rounds, in milliseconds. No errors in any run.

| Path | p50 | p95 | p99 |
|---|---|---|---|
| Direct to backend | 0.78 | 1.43 | 1.81 |
| Envoy only | 1.08 | 1.81 | 2.28 |
| Envoy + processor (TCP), headers | 1.78 | 2.62 | 3.61 |
| Envoy + processor (Unix socket), headers | 1.71 | 2.53 | 3.40 |
| Envoy + processor (TCP), 1 KB body | 2.07 | 3.08 | 5.13 |
| Envoy + processor (Unix socket), 1 KB body | 2.02 | 3.11 | 6.56 |

The full hop adds about 1.0 ms at p50 and 1.2 ms at p95 for headers, and 1.3 ms and 1.7 ms with a small body. The Unix socket shows no clear benefit, so the design keeps TCP.

**Limits.** One laptop (6-core Xeon W-11855M, Docker Desktop) ran the load generator, proxy and backend together, alongside unrelated containers. One TCP body run showed a p99 of 24 ms. The processor does no real security work yet. This measures the cost of the mechanism, not the product's performance.

To repeat it, from `experiments/g0/extproc`:

```powershell
docker compose up -d --build
```

```powershell
docker compose run --rm runner /bin/runner bench
```
