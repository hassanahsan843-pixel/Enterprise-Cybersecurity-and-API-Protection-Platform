# 0014: A scanner that proves its findings and needs proof of ownership

**Status:** accepted (G4)

## Context

A vulnerability scanner sends attacks. Pointed at the wrong system it is an attack tool. And a scanner that reports guesses, or stays silent about what it could not test, is worse than none.

## Decision

### Only with permission

- The platform administrator registers a backend, and an administrator of its tenant permits scans. The backend must then show a random token at `/.well-known/aegis-scan.txt`, which only someone who controls it can arrange.
- **Every scan checks the token first**, directly at the backend. Without it, no test is sent.
- The scanner connects only to addresses inside the backends' network, as for [discovery](0013-inventory-without-learning-mode.md).
- A scan sends at most 20 requests per second, 1,000 in total unless set otherwise, for at most 15 minutes. One scan per backend at a time.
- It asks every two seconds whether to continue. A tenant can cancel its scan, and the platform administrator can stop all of them. If the control plane does not answer, the scan stops.

### Little damage

- Only `GET` requests are sent unless the operator permits changes. In production they cannot be permitted.
- Updates write back values that are there already. Where a test must change something, it restores it afterwards.
- `DELETE` is never sent.
- Payments and similar requests do take place. Use test accounts.

### Findings are proven

- Each test starts with a **valid request**. If that is refused, a refused attack says nothing, and the test counts as "not tested".
- A finding is **confirmed** only if the attack works twice and a control fails, such as the same request for an object that does not exist.
- The report lists **what was not tested and why**.
- Who may do what comes from the authorization policies. So the scanner also finds backends that rely on the gateway alone.
- For address parameters, the scanner offers its own address and waits for the backend to call it.

### The scanner is not trusted

It sees replies from strange systems. Reports contain status codes and field names, never values. Titles, severities (CVSS 4.0) and advice come from the control plane, and everything else is checked against strict formats.

Test logins are stored encrypted, handed over once, and deleted when the scan ends.

### Scans look like attacks

The plan foresaw a signed mark on scan traffic, so that detection does not learn from it. Whoever obtained such a mark could hide a real attack. So scans through the gateway raise alerts like any attacker. Use separate test accounts, and suppress their alerts if needed.

## Consequences

- Severities are fixed per test. They do not know how valuable the data is.
- A missing limit on reading is never confirmed, because a limit higher than our 40 requests looks the same.
- Business logic (API6) is tested only for number ranges, and the use of third parties (API10) not at all. Both need a person.
- Parameters without an example, a default or a value from the operator cannot be tested.
- The proof shows control of the server, not the right to test it. That remains the operator's responsibility.
- A scanner that was taken over can read the test logins of scans it is given, and report false results.
- Scans through the gateway count as usage. They can make an unused endpoint look used, and slightly shift what counts as normal traffic for it.
- Two scans at once wait for each other, across tenants.
