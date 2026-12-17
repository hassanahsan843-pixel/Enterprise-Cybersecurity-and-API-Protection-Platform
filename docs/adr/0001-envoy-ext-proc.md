# ADR 0001: Envoy with a Go external processor is the enforcement point

Status: accepted, 17 December 2026. Evidence: [experiments/g0](../../experiments/g0/README.md).

## Decision

Envoy owns TLS, HTTP parsing and connections. Every security decision is made by one Go service over Envoy's `ext_proc` gRPC stream.

`ext_authz` was rejected because it never sees responses. A Go reverse proxy was rejected because it adds a second HTTP parser and its mismatch risks. It remains the fallback.

## Rules that follow

1. `failure_mode_allow` is never `true`. CI enforces this.
2. Body-inspected routes use `BUFFERED`. `STREAMED` forwards data before the verdict, as the experiment shows.
3. **The gateway enforces body size itself at the header stage.** Envoy's buffer limit is unreliable when a body arrives before the header verdict: bodies slightly over the limit passed, and larger ones hung.
4. **Inspected routes require `Content-Length`**; otherwise the reply is 411. This refuses some legitimate chunked clients. Revisit if a real client needs it.
5. Every listener sets `request_timeout` as a backstop against held connections.
6. Requests Envoy rejects while parsing never reach the processor. Their events come from Envoy's access log.

## Consequences

Envoy must be patched quickly, since flaws in this filter affect every request. A response verdict can withhold data but cannot undo work the backend already did.
