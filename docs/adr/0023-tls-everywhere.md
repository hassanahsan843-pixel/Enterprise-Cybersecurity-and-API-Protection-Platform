# 0023: TLS on every connection of the platform

**Status:** accepted (after G7)

## Context

After G7f, TLS reached only OpenSearch and the off-site store. Browsers and API
clients used plain HTTP at the edge, and Postgres, Redis, Kafka (SASL passwords
included), Keycloak, the gateways' gRPC, admin and metrics ports, and the
monitoring services all used plaintext on internal networks. Those were the largest gaps in the
[ASVS mapping](../security/asvs.md) (12.2.1, 12.3.1, 12.3.3). Every network was
isolated, but anyone on one of them could read passwords, tokens and events.

## Decision

- **One lab certificate authority** issues every server certificate. `dev.py env`
  creates them (ECDSA P-256, valid 825 days) and stores them (in the vault since [ADR 0025](0025-secrets-vault.md)) as
  base64-encoded PEM. Kubernetes receives the same values as Secrets. The
  authority's key goes in and out of the issuing script through pipes, never on
  a command line. The database certificates also name the operator's services
  (`postgres-rw` and the rest) so that the cluster's clients can check them.
- **Servers take TLS only.** No server keeps a plaintext port beside its TLS one:
  - Envoy (`:18080`), the console (`:18000`), Keycloak (`:18081`), Prometheus,
    Alertmanager and Grafana serve HTTPS only.
  - Postgres refuses every network connection without TLS (`hostnossl … reject`,
    in Compose and through the operator).
  - Redis has its plaintext port off.
  - Kafka offers SASL only inside TLS (`SASL_SSL`).
  - The gateways' gRPC, admin and metrics ports, and the workers' metrics, serve
    TLS.
- **Clients trust the lab authority and nothing else**, check the server's name,
  and never fall back to plaintext:
  - The Go services share `labtls`, which also removes pgx's plaintext fallback.
  - The control plane uses `app/tls.py`.
  - libpq users (migrations, the scoring worker, Keycloak's JDBC driver) use
    `verify-full`.
  - Envoy checks that the gateways' certificate names `gateway`.
  - Prometheus and Grafana use `ca_file`.
  - k6 uses `SSL_CERT_FILE`.
  - The browser tests pin the hashes of the two public keys
    (`--ignore-certificate-errors-spki-list`): Chromium accepts exactly those two
    certificates and nothing else, with no blanket exception for certificate
    errors.
- **Health checks verify like clients.** The images' own checks connect over TLS
  with the authority. In the cluster they replace the kubelet's gRPC and HTTP
  probes, which cannot check a private authority.
- **Certificates and keys reach read-only containers through the environment.**
  Our own code builds its TLS settings in memory. Off-the-shelf servers that read
  only files get a few lines at start that write them to memory-backed storage
  and remove the key from the environment.
- **Browsers are told to stay on HTTPS** (`Strict-Transport-Security`). Over HTTPS,
  the console's cookies are `__Host-` and `Secure`.

## Consequences

- Every lab client changed address scheme: the simulator, the scanner, the load
  suite, the browser tests and `dev.py`. Raw-socket attack probes now send their
  bytes inside TLS, which is what an attacker on the internet would have to do.
- What remained in plaintext was closed later, see below.
- The lab authority is private: browsers outside the tests do not trust it. A
  deployment replaces the three edge certificates (Envoy, console, Keycloak) with
  publicly trusted ones (ASVS 12.2.2).
- Certificates are not rotated automatically. To renew one, run
  `dev.py rotate` with its `_CERT` and `_KEY` names, and recreate the services that use it.

## Later: backends, issuers, ZAP

The first version left some connections in plaintext, and missed one:

- **Tenants' issuers.** The gateway fetched the keys that decide which tokens are genuine
  over plain HTTP in the lab, and the API accepted `http://` addresses for them. Neither
  this record nor the ASVS mapping mentioned it. Now the API refuses such an address and
  the gateway accepts keys only from a server with a trusted certificate.
- **Envoy to the tenants' backends** uses TLS and checks that the certificate names the
  registered host. There is no option for plain HTTP, because requests carry customers'
  tokens. The scanner connects to an address it has checked, and still demands the
  certificate of the name.
- **ZAP** makes itself a new authority at every start. It writes the public half to a small
  volume in memory, the scanner trusts that one for ZAP and nothing else, and ZAP reaches
  the scanner over TLS in return. ZAP does not check that certificate: it is built to
  accept any, on a network with only the two of them.
- **Keycloak's health port** listens inside its container only.

Backends and issuers here have certificates from the lab authority. A deployment gives
Envoy (`/tls/ca.pem`), the gateway and the scanner the authorities its tenants use; one
bundle for both the platform and the tenants would let a tenant's authority stand in for
a platform service, so those should become two settings first.

Plain HTTP on purpose: the lab's simulated internet, and the request a scanned backend
makes to the scanner's callback address, which carries a random word.
