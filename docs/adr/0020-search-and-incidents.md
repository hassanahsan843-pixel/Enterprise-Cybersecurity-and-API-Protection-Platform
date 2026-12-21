# 0020: Search through the control plane only; incidents with chained evidence; responses a second person approves

**Status:** accepted (G6)

## Context

Analysts need to search events quickly over weeks. They need to gather alerts and evidence into one case, and to act against an attacker: block an address, refuse a user's tokens, revoke a key.

Each of these is a way to hurt the platform:
- A search across tenants would show one bank another bank's traffic.
- Query language typed by a user can widen a query, or reach other indices.
- Evidence that can be edited later proves nothing.
- A response is a change to enforcement. Made by one person, from a compromised or careless account, it can lock customers out.

## Decision

### OpenSearch behind the control plane

- **Indexer.** `gateway indexer` reads the event stream with its own consumer group and Kafka user, which may only read events. It writes daily indices (`events-YYYY.MM.DD`) in bulk:
  - Each event's ID is its document ID, so a retried batch adds nothing.
  - Offsets are committed after OpenSearch accepts the batch.
  - When OpenSearch is overloaded, the batch is retried.
  - An event the index refuses is counted and skipped, because the database still has it.
  - Platform events, which have no tenant, are not indexed.
- **Template.** The index template maps every field and refuses unknown ones (`dynamic: strict`). OpenSearch creates no indices except system indices and ours.
- **Retention.** An index state management policy deletes indices older than 30 days. The database remains the record.
- **Access.** OpenSearch runs on an internal network shared only with the indexer and the control plane. Nothing else, including the browser, can reach it.
  - Since G7f its security plugin is on (`search/`): TLS on the HTTP and transport ports with certificates from the lab authority (`dev.py env`), no anonymous access, and one user per client. `indexer` may write `events-*` and manage their template and retention; `reader`, the control plane, may only read them; `tester` may touch only `test-*`. Nobody can change users through the API, and refused access is recorded in OpenSearch's audit log.
  - The users and roles are loaded into the security index on first start only: changing them means a new volume.
  - The control plane still adds the tenant filter to every query. The plugin limits what each service can do; it does not separate tenants, because the control plane reads for all of them.
  - Found while turning it on: whoever creates an index needs `indices:admin/opensearch/ism/managedindex`, or the retention policy silently never attaches. A test now checks that it does.

### Every query built in one place, with the tenant first

`app/search.py` is the only code that talks to OpenSearch:
- Queries are built from named fields. The caller's tenant is always the first filter clause.
- Before sending, `check()` refuses any query whose first filter is not the caller's tenant, that has any other top-level clause, that has top-level keys outside a short list, or that has a global aggregation.
- Free text becomes a `multi_match` over a few fields, so `*`, `OR` and `tenant_id:...` are only words.
- The time range is limited to 31 days. Pages use `search_after` cursors, not offsets.

### Incidents and evidence

- **Incidents** have a severity, a status (`open`, `investigating`, `contained`, `resolved`, `closed`), an assignee and a summary. Closing one needs a result, and a closed incident must be reopened before it can change.
- **Linked alerts** are copied into the evidence when they are linked.
- **Evidence** is a chain:
  - A trigger gives each entry the SHA-256 of the previous entry, its own kind, content, author and time, under a lock on the incident.
  - Another trigger refuses every update and delete, and the application role has no such grants either.
  - `GET /incidents/{id}/evidence/verify` recomputes the chain.
  - Status changes and responses are recorded in the same chain.
  - An event added as evidence is copied in full, so it outlives the event's own retention.

### Responses: proposed by one person, approved by another

- **Who may act.** Analysts and administrators may propose a response. Only an administrator who did not propose it may approve or reject it, and only after logging in within the last ten minutes. The proposer may withdraw it.
- **Enforced twice.** The API and the database both enforce this. A decided response cannot change, a proposal cannot be edited, and an IP block needs an approver who is not its creator.
- **Approval executes.** Approval carries out the response in the same transaction:
  - **Block an address:** one address, or a network no larger than /24 (IPv4) or /64 (IPv6), for 5 minutes to 7 days. Blocks are kept in their own table and sent to gateways in the signed bundle as an `ip` deny policy for that tenant until they expire. An administrator can end one early, and the next bundle drops it. Larger blocks are policies, with the policy approval process.
  - **Refuse a user's tokens, a session, or one token:** a revocation, as with `POST /revocations`.
  - **Revoke an API key.**
- **No new enforcement path.** Gateways already enforce IP policies, revocations and revoked keys, and they keep their last bundle if the control plane is away.

## Consequences

- The lab gains about 1.2 GB of memory for OpenSearch, limited to 1.5 GB, with 512 MB of heap.
- In the lab, events become searchable about a second after the gateway decides. An approved block is enforced at both gateways within about a second, as fast as they fetch the bundle.
- If OpenSearch or the indexer stops, search fails with 503 or falls behind. Enforcement, the database, alerts and incidents carry on.
- Tests mirror the template fields they use. The Go test checks the template itself against a real OpenSearch.
