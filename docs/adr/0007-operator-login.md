# 0007: Keycloak proves identity, our database grants access

**Status:** accepted (G2)

## Context

Operators need a login with a second factor. Keycloak can hold roles and tenants too, but then whoever administers Keycloak could change who controls each tenant, outside our audit log and outside the two-person rule.

## Decision

- Keycloak checks the password and the one-time code. It knows nothing about tenants or roles.
- `operator_members` in our database grants one role in one tenant. An invitation names an email address. The first verified login claims it for that Keycloak account, permanently.
- Only the platform administrator appoints tenant administrators. A tenant administrator can add analysts only. Otherwise one person could create a second administrator and approve their own changes.
- The control plane handles the tokens. The browser gets a random session ID in an `HttpOnly` cookie, and every change needs a CSRF token as well.
- Approving, activating, overriding, and managing members or tenants need a login from the last 10 minutes.
- In an emergency one administrator can enforce a version for at most 4 hours. It ends by itself, is audited, and the same person cannot repeat it for that policy within 24 hours.

## Consequences

- Removing a member ends their access at once. So does a logout at Keycloak. An account disabled in Keycloak loses access within 5 minutes.
- If Keycloak is down, nobody can log in, and running sessions stop working after 15 minutes. Gateways are not affected.
- An operator belongs to one tenant. Someone who works for two needs two accounts.
- Two accounts still do not prove two people. The platform administrator must check who they appoint.
