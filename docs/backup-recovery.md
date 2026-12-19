# Backup and recovery

What is backed up, how to restore it, and what the last drill measured. Targets from the plan: at most **15 minutes** of data lost, service back within **1 hour**.

## What holds data

| Store | Backed up | Why |
|---|---|---|
| PostgreSQL (`postgres` volume) | Yes: base backups and continuous WAL archive | Tenants, policies, audit and evidence chains, alerts, incidents, events |
| Keycloak database (`identity` volume) | Not yet | Operators can be invited again; the realm comes from `identity/`. Planned with the operators in G7d |
| Kafka | No | A buffer. Events not yet stored are replayed from it or from the gateways' event directories |
| OpenSearch | No | Rebuilt from PostgreSQL by the indexer |
| Redis | No | Counters only |
| Gateway policy file (`bundle` volume) | No | Signed copy of what the control plane serves; fetched again |

## How PostgreSQL is backed up

- **WAL archive.** `archive_command` copies every finished WAL segment to `/backup/wal`, at least once a minute (`archive_timeout=60`). A crash loses at most the segment being written: up to a minute of changes.
- **Base backups.** `dev.py backup` runs `pg_basebackup` (plain format, WAL included) and then `pg_verifybackup` against the backup's manifest. The three newest are kept, and `pg_archivecleanup` removes WAL that only older backups needed.
- **Where.** The `backups` volume, on the same machine as the database. **That protects against a lost database volume, not a lost machine.** Production keeps backups elsewhere and encrypted (object storage through the database operator, G7d).

Take a base backup daily, and before every upgrade:

```
uv run --no-project scripts/dev.py backup
```

## Restoring

`dev.py restore-drill` does all of this and checks the result. By hand:

1. Stop what writes: `docker compose stop control-plane processor detector featurizer indexer ml-worker scanner`. Gateways keep enforcing from their copy of the policies.
2. Remove the broken database: `docker compose rm --stop --force postgres`, then `docker volume rm aegis_postgres`.
3. Copy the newest base backup into a new data directory and ask for recovery:
   ```
   docker compose run --rm --no-deps --entrypoint sh postgres -c "mkdir -p /var/lib/postgresql/18/docker && cp -a /backup/base/<newest>/. /var/lib/postgresql/18/docker/ && touch /var/lib/postgresql/18/docker/recovery.signal && chown -R postgres:postgres /var/lib/postgresql && chmod 700 /var/lib/postgresql/18/docker"
   ```
4. Start it: `docker compose up -d --no-deps --wait postgres`. It replays the archive to the end, then starts a new timeline. Wait until `SELECT pg_is_in_recovery()` is false.
5. Start the rest: `docker compose up -d --wait --no-recreate`.
6. Check:
   - `GET /api/v1/audit-logs/verify` for every tenant (`first_broken` must be null).
   - `GET /api/v1/incidents/{id}/evidence/verify` for open incidents.
   - The system health page.

To restore to a point in time instead, before step 4 add `recovery_target_time = '…'` to `postgresql.auto.conf` in the data directory.

## Last drill

Taken on the development laptop by `dev.py restore-drill`, which `dev.py e2e` runs every time:

- Postgres was killed with SIGKILL while 50 requests a second arrived and a heartbeat row was committed every half second. Then its volume was deleted.
- **Data lost:** the last **23 s** of writes, against 15 minutes.
- **Recovery:** **18 s** from losing the disk to serving again, against 1 hour.
- Incidents written before and after the base backup came back with their evidence chains unchanged: the same head hash as when they were written.
- Both tenants' audit chains verified.
- Events from the outage were not lost: Kafka held them until the processor could store them again.
- The restore was 239 MB on this laptop. A larger database takes longer to copy; time the drill again as data grows.
