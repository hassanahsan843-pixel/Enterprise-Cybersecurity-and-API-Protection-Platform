# 0024: Operators' passwords and sessions

**Status:** accepted (after G7)

## Context

The [ASVS mapping](../security/asvs.md) listed gaps in operators' accounts: Keycloak
accepted leaked and guessable passwords, sessions were unlimited and invisible to their
owner, and an administrator could end them only in Keycloak.

## Decision

**Passwords.** Keycloak refuses a password that

- has fewer than 14 characters, or equals the username or email;
- is in `identity/keycloak/password-blacklists/leaked.txt`, in any case. These are the
  17,074 entries of 14 characters or more in the first million of SecLists' most common
  leaked passwords ([source](https://github.com/danielmiessler/SecLists), commit
  `c205c36a`, MIT licence). Shorter ones are refused by length already. Entries with an
  `@` were left out: they may be somebody's address, and this repository is public;
- contains a word an attacker would try first here: `aegis`, `keycloak`, `gateway`,
  `console`, `operator`, `analyst`, `platform`, `password`, or a tenant's name (`bank-a`,
  `bank-b`, also with a space). A deployment puts its own names in the realm's
  `regexPattern`.

There is still no rule about kinds of characters, and no expiry.

**Sessions.** A person may have **five at a time**. One login more ends the session that
was idle longest. Everyone can see their own on *Your account* (browser, start, last
use), end one, or end all others; the page says to do that after changing the password or
code, which happens in Keycloak. An administrator can log a member of their tenant out
everywhere, and the platform administrator anyone. All of it is audited.

- A session gets a separate identifier for display. The hash that finds a session from a
  cookie is never shown.
- The login at Keycloak ends with the last session that uses it, because two sessions of
  one browser share it. The session here ends first: if Keycloak does not answer, access
  is gone anyway, and a warning is logged.
- The browser's name comes from the browser. It helps its owner recognise a session and
  decides nothing.

## Consequences

- Existing passwords are not checked again; the rules apply to the next change.
- `platform` is refused inside any password, so a phrase such as "platform nine" is too.
- Someone who logs in from a sixth place finds an old session closed.
