# 0015: OWASP ZAP behind our limits, issues across scans, and reports

**Status:** accepted (G4)

## Context

Our scanner finds authorization flaws by comparing identities, which general scanners cannot do. But its author also planted the lab's weaknesses. OWASP ZAP adds tests we do not have (injection, headers, known server flaws) and an independent view. ZAP decides by itself what to send, POST requests included even when the specification lists none, and it keeps every reply.

## Decision

### ZAP reaches nothing but the scanner

- ZAP 2.17.1, pinned by digest, runs in its own container on its own network. The only other member is the scanner. ZAP has no route to the backends, the platform or the internet.
- ZAP is pointed at a **forwarder inside the scanner**. Each request passes through the same session as our own tests. So ownership proof, address checks, the request budget, the pace, cancelling, the emergency stop and the rule "only `GET` unless changes are permitted, never `DELETE`" apply unchanged. When the budget is spent, the scan is stopped and counted as incomplete.
- The forwarder adds the login. ZAP never sees it, and it strips any login, cookie or host that ZAP sets itself. Requests that are not framed plainly are refused. Paths reach the backend exactly as ZAP wrote them, because tidying them up would blunt its path tests.
- ZAP gets the specification with the test account's values as examples, and only the operations it may try. The scanner serves it under a random name, and only during the scan.
- ZAP's session, with every reply, is kept in memory and replaced before and after each scan. Nothing passes between tenants.
- ZAP is started only when needed (`dev.py zap`). It uses about 1.2 GB.

### What is taken from ZAP

Plugin number, a title reduced to plain characters, its risk, its weakness number (CWE), the method and the path. Never its description, evidence or the reply, which come from the backend. A finding is confirmed only if ZAP says "Confirmed", which it seldom does.

### Issues

- Findings of all scans of an API, ours and ZAP's, direct and through the gateway, are joined by **place and weakness**. Each own test has a CWE number; numbers that mean the same weakness are mapped onto one. General numbers stay apart, so unrelated findings are not joined.
- An issue is **fixed** only when a later scan, by the same tool and on the same route, could judge that place and found nothing. For our tests the coverage says so. ZAP does not say what it skipped, so only a complete ZAP scan counts. A scan that could not judge proves nothing, and the issue stays open.
- A person can **accept the risk** or call it a **false alarm**, with a reason, for at most a year. It is audited, and ends by itself. An accepted risk still lowers the score.
- Withdrawing the permission to scan stops running scans but keeps the results. They are evidence.

### Reports

`GET /apis/{id}/report` as HTML, JSON or SARIF 2.1.0, from one set of data. Every report says what was not tested and why; the HTML one also says when an API has never been scanned. The HTML page escapes everything, runs no scripts, loads nothing, and is served with `default-src 'none'` and `sandbox`. SARIF is checked against the official schema in a test. Fixed issues are left out of SARIF, as code hosts expect; accepted ones are marked as suppressed.

### Score

Confirmed open or accepted findings of high or critical severity cost 10 points each, at most 40. Undocumented endpoints are already counted on their own.

## Consequences

- On the lab, ZAP found 1 of the 12 planted weaknesses of the customer API, the stack trace in errors, and a missing header we do not test. That fits its purpose: it does not compare identities. It is no measure of ZAP on other systems.
- One request at a time through the forwarder makes a ZAP scan take about three and a half minutes for 3,000 requests.
- Joining by CWE depends on the numbers tools choose. Two findings of the same weakness with unrelated numbers stay apart. Rarely, two different weaknesses with the same number at one place are joined.
- ZAP's own tests are not reviewed by us, beyond reading its results. A flaw in ZAP stays inside its container, but it could report false results.
- Requests that ZAP builds can still change data when changes are permitted. Use test accounts.
- The score counts severity, not the value of the data.
