# Security policy

## Status

This is a project under development. It has had no independent security review and must not be used to protect real systems or real data.

## Intentionally vulnerable code

Code under `lab/vulnerable-apis/`, once added, is insecure on purpose. It exists to test the platform. It binds to localhost, uses synthetic data only, and must never be deployed. Weaknesses there are not vulnerabilities to report.

## Reporting a vulnerability

Report problems in any other part of the repository through **Security → Report a vulnerability** on GitHub. Please do not open a public issue.

## Authorized testing only

The scanner and attack simulator may only be pointed at the bundled lab or at systems you own or have written permission to test.
