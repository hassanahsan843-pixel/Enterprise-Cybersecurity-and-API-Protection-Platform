# Lab

> **Warning: `vulnerable_apis/` is insecure on purpose.** Never deploy it, publish it or expose it beyond this machine. All people, accounts and identifiers are invented.

A fictional bank used to test the platform.

| Folder | Content |
|---|---|
| `vulnerable_apis` | Customer and admin APIs with planted weaknesses |
| `secured_apis` | The same APIs, with their own checks behind the gateway. They also tell the gateway who owns an account |
| `synthetic_data` | Invented customers and accounts |
| `token_issuer.py` | Signs any token it is asked to. Stands in for Keycloak until G2, and for tests after that |
| `specs` | OpenAPI documents registered with the platform |
| `attack_simulator` | Runs attack scenarios and checks response, backend and event |

## Planted weaknesses

[`planted.yaml`](planted.yaml) lists them for scoring the scanner.

| Weakness | Where | OWASP |
|---|---|---|
| Any customer can read any account or profile | `GET /accounts/{id}`, `GET /customers/{id}` | API1 |
| Token signature, expiry and audience are not checked | everywhere | API2 |
| Profile update accepts any field; replies expose national ID and internal score | `/customers/{id}` | API3 |
| No limit on payments | `POST /payments` | API4 |
| Admin functions do not check the role | admin API | API5 |
| Payments may be sent from someone else's account | `POST /payments` | API1, API6 |
| Webhook test fetches any address | `POST /webhooks/test` | API7 |
| Errors include a stack trace | `GET /reports/{id}` | API8 |
| Undocumented endpoint lists all customers | `GET /internal/users` | API9 |
