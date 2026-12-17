# Enterprise Cybersecurity & API Protection Platform

An inline security platform for APIs. It sits between clients and backend services, decides whether each request is allowed, blocked or challenged, and gives security teams the tools to investigate.

> **Status: foundation complete (G0).** The architecture is tested by experiments. The product is not built yet. Not for use with real systems; see [SECURITY.md](SECURITY.md).

| Generation | Scope | State |
|---|---|---|
| G0 | Foundation and risk experiments | Complete |
| G1 | Core gateway | Next |
| G2 | Identity, tenancy and policies | |
| G3 | Threat detection | |
| G4 | Vulnerability assessment | |
| G5 | Machine learning | |
| G6 | SOC dashboard | |
| G7 | Production engineering | |

## Documents

- [Implementation plan](docs/IMPLEMENTATION_PLAN.md)
- [Threat model](docs/security/threat-model.md)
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
