# 0025: Secrets in a vault

**Status:** accepted (after G7)

## Context

Every secret of the platform was in one plain file, `.env`: readable by any program of
the same user, without a record of who read it, and with old values gone or left behind
in copies. The [ASVS mapping](../security/asvs.md) listed it as the largest gap (13.3.1).

## Decision

**OpenBao** (`vault/`) keeps them. It is the open-source fork of HashiCorp Vault (MPL 2.0).
It runs as a Compose project of its own, so `dev.py down`, which deletes the platform's
data, does not touch it. It answers on this machine's loopback, over TLS 1.3 only, and
`scripts/vault.py` accepts its certificate and no other.

- **Two roles.** `deploy` reads what the platform runs with, and nothing else. `issue`
  creates and replaces secrets, and alone reads the key of the certificate authority.
  Their tokens last two minutes at most and are revoked after use. The root token is
  revoked once the roles exist.
- **`dev.py` hands them out.** It reads the secrets when it starts Compose, or writes the
  cluster's Secret, and gives them to that program only, in memory. Services start as
  before, each with its own secrets.
- **Everything is recorded.** Each request goes to an audit log with values as keyed
  hashes. Without the log the vault refuses requests.
- **Encrypted at rest.** The storage is encrypted with a key kept outside its volume.
- **Replacing.** `dev.py rotate NAME…` writes a new value and destroys the old versions.
  It refuses the backup keys: existing backups need them.

What opens the vault is `.vault/bootstrap.json`: the storage key, the certificate, the
recovery key and the two roles' credentials. Git and the image builds ignore it.

## Moving from `.env`

The next `dev.py` command that needs secrets moves them: written to the vault, read back,
compared, and only then removed from the file. Other lines stay. If the file and the
vault disagree, nothing changes and the names are printed.

Plain `docker compose` no longer has the secrets. `dev.py compose …` takes the same
arguments and has them.

## Alternatives

**Each service fetches its own secrets** at start, with a credential of its own. The
vault would then know which service read what, and a stolen deploy login would not open
everything. It needs a program inside images we do not build (Postgres, Kafka, Redis,
Envoy, Grafana), a way from every isolated network to the vault, and one more thing that
must be up for enforcement to start. Not now: in the lab, all of these credentials would
sit on the same disk. In a cluster, where a service account can be the credential, it is
the next step.

**A cloud provider's secret manager** needs an account and a network the lab does not have.

## Consequences

- On one laptop the key and the vault share a disk. Whoever can read the user's files can
  open the vault, as with `.env`, but no longer silently or by reading one file. In a
  deployment the storage key belongs in a key management service (`seal` in `vault.hcl`),
  and the roles' credentials with whoever deploys.
- Running containers still have their secrets in their environment, which administrators
  of Docker can see. In the cluster they are Kubernetes Secrets, encrypted at rest only if
  the cluster is set up to do so; kind is not.
- `.vault` and the vault's volume belong together, and losing either loses the secrets.
  Keep the backup keys elsewhere ([backup and recovery](../backup-recovery.md)).
- Changing a database or Kafka password in the vault does not change it in a running
  server: replace it there too, or start from empty volumes.
