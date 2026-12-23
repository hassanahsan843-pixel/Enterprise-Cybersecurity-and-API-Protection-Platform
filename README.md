# Enterprise Cybersecurity & API Protection Platform

An inline security platform for APIs. It sits between clients and backend services, decides whether each request is allowed, blocked or challenged, and gives security teams the tools to investigate.

> **Status: gateway, policies and operator login working, attacks detected and answered, backends scanned for weaknesses with reports (G4).** It blocks real attacks against a bundled, deliberately vulnerable bank. It has had no independent review. Not for use with real systems; see [SECURITY.md](SECURITY.md).

| Generation | Scope | State |
|---|---|---|
| G0 | Foundation and risk experiments | Complete |
| G1 | Core gateway | Complete |
| G2 | Identity, tenancy and policies | Complete |
| G3 | Threat detection | Complete |
| G4 | Vulnerability assessment | Complete |
| G5 | Machine learning | Complete: data, models, and scoring in shadow, then as a capped signal |
| G6 | SOC dashboard | Complete: overview, live traffic, events and threats (G6a); search, incidents and approved responses (G6b); policies, inventory, scanner, identity, audit, settings and platform pages (G6c); attack graph and browser tests (G6d) |
| G7 | Production engineering | In progress: load suite, backend connection cap, identity provider, database and search outage drills (G7a); zero-error rolling gateway restart, backend circuit breaker, clock drift and disk-full warnings (G7b); backups and a restore drill with integrity checks (G7c) |

## Try it

Requires Docker and [uv](https://docs.astral.sh/uv/). The first start builds the images.

```powershell
uv run --no-project scripts/dev.py up
```

```powershell
uv run --no-project scripts/dev.py attack
```

`up` starts the platform and registers two fictional banks. `attack` sends every attack twice, straight to the vulnerable bank and through the gateway, then repeats the checks with Redis, Kafka, the detector, the control plane, a backend and the gateway stopped. Results measured so far are in [testing](docs/testing.md).

| Address | Service |
|---|---|
| `https://127.0.0.1:18080` | Gateway (hosts `bank-a.lab.test`, `bank-b.lab.test`) |
| `https://127.0.0.1:18000/docs` | Control plane API |
| `https://127.0.0.1:18000/api/v1/auth/login` | Operator login, for example as `bank-a-admin` |
| `https://127.0.0.1:18300` | Grafana dashboards: user `admin`, password from `dev.py secret GRAFANA_ADMIN_PASSWORD` ([operations](docs/operations.md)) |
| `https://127.0.0.1:18093` | Alertmanager |

Every address uses TLS with a certificate from the lab's own authority ([ADR 0023](docs/adr/0023-tls-everywhere.md)). To have a browser or client trust it, import the authority: `dev.py secret AEGIS_CA_CERT` prints it base64-encoded.

Secrets are in a vault ([ADR 0025](docs/adr/0025-secrets-vault.md)), so use `dev.py compose …` in place of `docker compose …`. The password of every lab operator is printed by `dev.py secret AEGIS_LAB_PASSWORD`. This prints the current one-time code, which works once:

```powershell
uv run --no-project scripts/dev.py code
```

```powershell
uv run --no-project scripts/dev.py down
```

`down` stops everything and deletes its data.

## Documents

- [Architecture](docs/architecture.md)
- [Testing and results](docs/testing.md)
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md)
- [Threat model](docs/security/threat-model.md)
- [OWASP ASVS 5.0 Level 2 mapping, with evidence and gaps](docs/security/asvs.md)
- [Deploying to Kubernetes](docs/deployment.md)
- [Operations: objectives, alerts, dashboards](docs/operations.md) and [runbooks](docs/runbooks.md)
- [Backup and recovery](docs/backup-recovery.md)
- [Decision records](docs/adr)
- [G0 experiments and results](experiments/g0/README.md)

## Development

Requires Docker, [uv](https://docs.astral.sh/uv/) and [Gitleaks](https://github.com/gitleaks/gitleaks). Go runs in a container.

```powershell
uv run --no-project scripts/dev.py setup
```

```powershell
uv run --no-project scripts/dev.py check
```

`setup` enables the secret-scanning commit hook. `check` runs everything CI runs.

## Licence

[Apache-2.0](LICENSE)
