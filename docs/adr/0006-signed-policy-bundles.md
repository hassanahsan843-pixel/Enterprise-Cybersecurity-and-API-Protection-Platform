# 0006: Signed bundles carry policies and revocations

**Status:** accepted (G2)

## Context

Gateways fetch their policies from the control plane. Whoever can alter or replay that reply controls every decision. Revoked tokens must also be refused quickly, and the plan put that list in Redis.

## Decision

- The control plane signs each bundle with Ed25519. Gateways hold only the public key.
- Bundles have an increasing number. A gateway refuses a lower one, even if its signature is valid. Numbers follow the clock, so they still increase after a database restore.
- Every reply, including "not modified", carries a signed statement of the bundle number and time. Without one for `AEGIS_POLICY_MAX_AGE` (1 hour), critical routes close and the others continue.
- **Revocations travel in the bundle, not in Redis.** Our Redis holds only counters and may lose them. A restart would silently make stolen tokens valid again.
- Tokens may live at most 24 hours, so a revocation is needed for little more than a day.

## Consequences

- Revocation takes as long as a poll, about 2 seconds, and works while Redis is down.
- It costs nothing per request.
- Gateway and control plane clocks must agree within 5 minutes.
- A gateway that loses its disk accepts any validly signed bundle with a current statement, so the signing key is the most valuable secret in the platform.
