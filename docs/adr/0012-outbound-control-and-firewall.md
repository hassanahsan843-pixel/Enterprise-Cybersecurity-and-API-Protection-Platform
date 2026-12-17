# 0012: Backends leave through a proxy, and the firewall only watches

**Status:** accepted (G3)

## Context

A gateway for incoming requests does not see a backend that calls out: because someone forged a request through it, or because it was taken over. And signature rules such as the OWASP Core Rule Set find known attack patterns, but also flag harmless JSON.

## Decision

### Outbound connections

Backends sit on a network without a route to the outside. Their only way out is Envoy as an HTTP proxy, on an address that exists on that network alone. An `egress` policy lists names and ports per backend. Without one, nothing is allowed.

- **The address is checked, then used.** The route server resolves the name, and Envoy connects to exactly that address. If Envoy resolved the name again, its owner could answer differently the second time.
- **Internal addresses are never allowed**, whatever a policy lists: private, loopback, link-local with cloud metadata, shared, reserved. One such address among several refuses them all.
- **Names only.** Addresses are refused in every notation, because a list of names could otherwise be avoided.
- **The backend is known by its address** on the internal network, not by something it says. An unknown machine is refused.
- **The decision travels as Envoy metadata**, not as a header. A backend cannot forge it, and outsiders do not see it.
- **Three refused attempts raise an alert** about the backend.
- **If the route server is away, nothing gets out.**

### Firewall

A `waf` policy runs the Core Rule Set (through Coraza) over requests that were already allowed, since those are the ones where a match says something new. It can only watch:

- It works beside the traffic. No request waits for it, and if it cannot keep up, it skips requests and counts them.
- Matches become events with rule numbers. What matched is not recorded, because it may be secret.
- Matches do not raise risk or alerts. Schemas, not patterns, decide what is valid.

Enforcing it needs a false-positive rate from real traffic. Until then the API refuses `enforce`.

## Consequences

- With HTTPS only the name and port are visible. What is sent to an allowed server is not checked, and an allowed server that forwards requests is a way out.
- Data can also leave through name lookups, if the backend's network lets it ask outside name servers. Docker's does for networks with a route out; the lab's has none.
- Backends must support an HTTP proxy. Other protocols do not work.
- Backends on the same internal network can still reach each other directly. Separating them comes with Kubernetes network policies (G7).
- IPv4 only.
- A container that takes over an address is treated as the previous backend for up to two seconds.
- The firewall costs about 1 ms of processor time per inspected request, on the gateway's machine.
- Documentation networks can be opened with `AEGIS_EGRESS_LAB_NETWORKS`, because the lab uses one as its internet. No other special network can.
