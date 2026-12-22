# Backup and recovery

What is backed up, how to restore it, and what the last drill measured. Targets from the plan: at most **15 minutes** of data lost, service back within **1 hour**.

## What holds data

| Store | Backed up | Why |
|---|---|---|
| PostgreSQL (`postgres` volume) | Yes: base backups and continuous WAL archive | Tenants, policies, audit and evidence chains, alerts, incidents, events |
| Keycloak database (`identity` volume) | Yes: the same way, separately | Operators' accounts, passwords and one-time codes. Without them every operator would have to enrol again |
| Kafka | No | A buffer. Events not yet stored are replayed from it or from the gateways' event directories |
| OpenSearch | No | Rebuilt from PostgreSQL by the indexer |
| Redis | No | Counters only |
| Gateway policy file (`bundle` volume) | No | Signed copy of what the control plane serves; fetched again |

## How PostgreSQL is backed up

- **WAL archive.** `archive_command` copies every finished WAL segment to `/backup/wal`, at least once a minute (`archive_timeout=60`). A crash loses at most the segment being written: up to a minute of changes.
- **Base backups.** `dev.py backup` runs `pg_basebackup` (plain format, WAL included) and then `pg_verifybackup` against the backup's manifest. The three newest are kept, and `pg_archivecleanup` removes WAL that only older backups needed.
- **Where.** The `backups` volume, on the same machine as the database, and a copy off the machine (below).

Keycloak's database (`identity-db`) is archived and backed up by the same commands to its own `identity-backups` volume.

## The copy off the machine

`backup-ship` copies the whole `backups` volume, base backups and WAL, to the off-site store every minute with [restic](https://restic.net/):

- **Encrypted before it leaves.** restic encrypts and authenticates everything with a key derived from `AEGIS_BACKUP_PASSWORD`. The store holds ciphertext only: the drill checks that no backup file there can be read as plain text.
- **Append-only.** The store (`offsite`, a restic REST server) accepts new data but refuses changes and deletions, so a compromised platform cannot destroy the copies. Old copies are pruned by whoever runs the store, never by the platform. The drill checks that a deletion is refused.
- **Its own login, its own network, TLS 1.3.** The store's certificate comes from the lab authority, which the copier alone trusts.
- **Only the copier reaches it.** `backup-ship` mounts the backups read-only and is on no other network.

**Keep `AEGIS_BACKUP_PASSWORD` somewhere other than this machine** (a password manager, or on paper in a safe). Without it the copies cannot be read; with only the machine's vault, a lost machine takes the key with it. `dev.py secret AEGIS_BACKUP_PASSWORD` prints it. The same goes for `AEGIS_IDENTITY_BACKUP_PASSWORD`.

**The vault itself is not backed up.** Its volume (`aegis-vault_data`) and `.vault/bootstrap.json` belong together: a copy needs both. With the two backup keys kept elsewhere, everything else in it can be made anew ([ADR 0025](adr/0025-secrets-vault.md)).

**What is real and what stands in.** The copy, the encryption, the append-only store and the restore from it are real. The store runs on the same laptop, as a container with its own volume, because the lab has no second machine; in a deployment it runs elsewhere (another host, or object storage with object lock), and only `RESTIC_REPOSITORY` changes.

Keycloak's backups travel apart: `identity-backup-ship`, with its own login at the store (`AEGIS_OFFSITE_IDENTITY_PASSWORD`) and its own key (`AEGIS_IDENTITY_BACKUP_PASSWORD`; keep a copy elsewhere too). The drill checks that neither login can read the other's copies.

Off-site, at most about two minutes of changes are missing: a WAL segment waits up to a minute to be archived, then up to a minute to be copied.

Take a base backup daily, and before every upgrade:

```
uv run --no-project scripts/dev.py backup
```

## Restoring

`dev.py restore-drill` does all of this from the off-site copy and checks the result. By hand, if the local `backups` volume is lost too, first bring the newest copy back:

```
uv run --no-project scripts/dev.py compose run --rm --no-deps --entrypoint sh postgres -c "chown postgres:postgres /backup"
uv run --no-project scripts/dev.py compose run --rm --no-deps backup-restore
```

It reads back and checks every encrypted pack (`restic check --read-data`), restores, and verifies every restored file. Then, with the backups in place:

1. Stop what writes: `uv run --no-project scripts/dev.py compose stop control-plane processor detector featurizer indexer ml-worker scanner`. Gateways keep enforcing from their copy of the policies.
2. Remove the broken database: `uv run --no-project scripts/dev.py compose rm --stop --force postgres`, then `docker volume rm aegis_postgres`.
3. Check the newest base backup against its manifest, copy it into a new data directory, and ask for recovery:
   ```
   uv run --no-project scripts/dev.py compose run --rm --no-deps --entrypoint sh postgres -c "pg_verifybackup -q -n /backup/base/<newest> && mkdir -p /var/lib/postgresql/18/docker && cp -a /backup/base/<newest>/. /var/lib/postgresql/18/docker/ && touch /var/lib/postgresql/18/docker/recovery.signal && chown -R postgres:postgres /var/lib/postgresql && chmod 700 /var/lib/postgresql/18/docker"
   ```
4. Start it: `uv run --no-project scripts/dev.py compose up -d --no-deps --wait postgres`. It replays the archive to the end, then starts a new timeline. Wait until `SELECT pg_is_in_recovery()` is false.
5. Start the rest: `uv run --no-project scripts/dev.py compose up -d --wait --no-recreate`.
6. Check:
   - `GET /api/v1/audit-logs/verify` for every tenant (`first_broken` must be null).
   - `GET /api/v1/incidents/{id}/evidence/verify` for open incidents.
   - The system health page.

Keycloak's database is restored the same way: `identity-db` for `postgres`, `identity-backup-restore` for `backup-restore`, and the volumes `aegis_identity` and `aegis_identity-backups`.

To restore to a point in time instead, before step 4 add `recovery_target_time = '…'` to `postgresql.auto.conf` in the data directory.

## Last drill

Taken on a GitHub Actions runner on 2026-12-22 by `dev.py restore-drill`, which `dev.py e2e` runs every time. Both databases are lost and restored:

- Postgres was killed with SIGKILL while 50 requests a second arrived and a heartbeat row was committed every half second. Then its volume **and the local backup volume** were deleted: everything came back from the encrypted off-site copy.
- Before the loss: the off-site store held no readable backup file, refused a deletion with 403, and a wrong key opened nothing.
- The restore read back and checked every pack of the off-site copies (40 and 43), and restored 139 MiB for the platform and 117 MiB for Keycloak; `pg_verifybackup` then checked each base backup against its manifest.
- **Data lost:** the last **18.2 s** of the platform's writes and **14.9 s** of Keycloak's, against 15 minutes. An earlier drill on the busy laptop lost 34.1 s and 88.8 s.
- **Recovery:** **30 s** from losing the disks to serving again, against 1 hour. The laptop took 68 s.
- Keycloak's accounts and credentials came back unchanged.
- Incidents written before and after the base backup came back with their evidence chains unchanged: the same head hash as when they were written.
- Both tenants' audit chains verified.
- Events from the outage were not lost: Kafka held them until the processor could store them again.
- These databases are small. A larger database takes longer to copy; time the drill again as data grows.
