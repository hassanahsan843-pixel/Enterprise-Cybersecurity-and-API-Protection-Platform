# Deploying to Kubernetes

Compose stays the development environment. This is the staging deployment: the same
images, on a Kubernetes cluster, delivered the way a production cluster would get
them. It runs on kind (Kubernetes in Docker) on one machine, so it shows that the
platform can be deployed, upgraded and rolled back, not how it performs.

Every tool (kind, kubectl, Helm, cosign, Syft) runs from a pinned image,
`deploy/tools/Dockerfile`; nothing is installed on the host.

## From an empty machine

```powershell
uv run --no-project scripts/dev.py kube-up
```
Creates a three-node cluster (control plane, one node for the platform, one for the
lab's backends), a registry at `127.0.0.1:18500`, the CloudNativePG operator and
metrics-server. Takes about two minutes.

```powershell
uv run --no-project scripts/dev.py kube-deploy
```
Builds the images once with Compose, then for every image the cluster runs, ours
and third-party alike:

1. pushes it to the staging registry and records its digest;
2. writes an SPDX SBOM with Syft (`deploy/out/sbom/`);
3. scans the SBOM with Trivy for critical vulnerabilities that have a fix
   (`deploy/out/scan/`). A finding in one of our images stops the deployment;
   findings in third-party images are printed, to be dealt with by updating them;
4. signs it and attaches the SBOM as a signed attestation, with cosign and a key of
   this staging environment (`deploy/out/cosign.key`, its password `COSIGN_PASSWORD`
   in `.env`). Nothing is sent to a public transparency log;
5. verifies every signature again, then installs or upgrades the Helm release with
   the digests (`deploy/out/images.json`) and waits until every workload is ready
   and both jobs (migrations, Kafka topics) have finished.

```powershell
uv run --no-project scripts/dev.py kube-smoke
```
`helm test`: the attack simulator runs inside the cluster, registers the fictional
banks, then runs the attack suite against the gateway.

```powershell
uv run --no-project scripts/dev.py kube-rollback
```
Releases a bad version (the gateway container pointed at the wrong image), shows
that it never becomes ready while the old gateways keep answering, rolls back to the
last good revision, and checks that the gateways run the last good digest again. A
pod sends requests through the gateway the whole time and counts those that got no
decision. Last run: the autoscaler had grown the gateways to four; the bad release
replaced only the last one, which never became ready, while the other three kept
answering. The rollback took 19 s, and 0 of 3,222 requests went undecided.

`dev.py kube-gate` runs all of the above in order, with an upgrade before the attacks.
CI runs it for every pull request, on a machine of its own.

`dev.py kube-status` lists pods, volumes, autoscalers and the release history;
`dev.py kube-down` deletes the cluster and the registry. Stop the Compose stack
first (`docker compose stop`) on a laptop: both together need more memory than
Docker has.

## What the chart does

`deploy/helm/aegis`. What runs and with which settings is **written from
compose.yaml** by `deploy/kube_values.py` into `values-services.yaml` (and a copy of
`envoy.yaml` with the two addresses that differ). `dev.py lint` fails if either is
out of date, so the two descriptions cannot drift apart. Secrets are never in it:
every `${NAME}` Compose fills from `.env` becomes a reference to the key `NAME` of
the Secret `aegis-secrets`, which `kube-deploy` writes from `.env` through standard
input. The lab authority's private key is left out: it stays on the machine that
issues certificates.

| Concern | How |
|---|---|
| Edge | Envoy, the gateway and the route server in one pod, as they share Unix sockets (ADR 0008). A StatefulSet of two, each with its own volume for the last signed bundle; autoscaled from two to four on CPU; a disruption budget keeps one at all times. Envoy only uses its own pod's gateway, so a gateway without a policy fails closed. |
| Pod security | The namespace enforces the `restricted` Pod Security level. Every container runs as a fixed non-root user, with no capabilities, no privilege escalation and the default seccomp profile; every one of our containers and Redis and Envoy have a read-only root file system (Kafka, OpenSearch and Keycloak need to write to theirs). No service account tokens are mounted. |
| Network | Default deny, both directions. Each Compose network becomes a label; pods with the same label may talk to each other, and nothing else may. DNS is allowed; the database pods may also reach the operator and the API server. kind's network plugin enforces policies (checked by `kube-up`'s author, not assumed). |
| Images | By digest only, from the staging registry only: a ValidatingAdmissionPolicy in the chart refuses any other pod in the namespace. The database operator's image, which it injects into database pods, is mirrored and pinned too. |
| Databases | CloudNativePG. The roles of `database/init/10-roles.sh` (owner, app, platform, ingest), with passwords from Secrets; nobody may connect or use the schema without a grant, as with Compose. Keycloak has its own cluster. |
| Lab backends | On their own node, so "backends live in this address range" holds: the route server is given that node's pod range, as it is given the lab network with Compose. |
| Probes | Readiness from Compose's health checks (gRPC health for the gateway); liveness only checks that the process listens, so a pod whose dependencies are down stays and says so instead of restarting. |
| Migrations | A Job per release revision, which runs `alembic upgrade head`. On a rollback across a schema change it fails, and so does the rollback: migrations go forward only, and must be written expand-then-contract so that the previous version works with the new schema. |

## Limits

- One machine. Three nodes on one Docker host are not three failure domains, and the
  measurements are not capacity.
- Signatures are verified by `kube-deploy` before every release, and admission checks
  that each image is the digest that was signed. A cluster-side signature check
  (Sigstore policy-controller or Kyverno) would also stop someone who has cluster
  access but not the deployment script; that is the next step for a real cluster.
- The staging signing key is a file on this machine. A real pipeline keeps it in a
  KMS or signs keylessly.
- No backups in the cluster yet: CloudNativePG backs up to object storage, which this
  environment does not have. Compose's backup and restore drill is in
  [backup and recovery](backup-recovery.md).
- ZAP, the attacker and the partner on the lab's "internet" stay with Compose; the
  attack cases that need them do not apply in the cluster.
- OpenSearch runs with its security plugin, as with Compose: the certificates and
  users' passwords reach it as secrets from `.env`.
- The off-site backup copy runs with Compose only.
- Monitoring (Prometheus, Alertmanager, Grafana) runs with Compose only; see
  [operations](operations.md#limits).
- The autoscaler counts CPU against small requests (50m for most containers), so on
  this laptop it scales the gateways up readily. Requests and the target need tuning
  on real hardware.
- Keycloak and the console are reached only from inside the cluster (or with
  `kubectl port-forward`); there is no ingress controller. Every connection inside
  uses TLS as with Compose ([ADR 0023](adr/0023-tls-everywhere.md)): the databases
  get the lab's certificates through the operator and refuse plaintext.
