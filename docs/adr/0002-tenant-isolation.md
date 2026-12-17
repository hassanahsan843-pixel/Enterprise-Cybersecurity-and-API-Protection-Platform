# ADR 0002: Tenant isolation uses forced Row-Level Security

Status: accepted, 17 December 2026. Evidence: [experiments/g0](../../experiments/g0/README.md).

## Decision

Tenant tables carry `tenant_id` and use `FORCE ROW LEVEL SECURITY`. The application role owns nothing and has no `BYPASSRLS`. One transaction wrapper is the only way to reach the database. It sets the tenant with `set_config(..., true)`, which ends with the transaction.

## Rules that follow

1. Never set the tenant at session level. It leaks to the next user of the pooled connection.
2. Read the setting through `NULLIF(..., '')`, so a missing tenant means no rows rather than an error.
3. Never grant access to a partition. The parent's policy does not apply there.
4. Create views with `security_invoker = true`.
5. Tests connect as the application role, never as a superuser.
