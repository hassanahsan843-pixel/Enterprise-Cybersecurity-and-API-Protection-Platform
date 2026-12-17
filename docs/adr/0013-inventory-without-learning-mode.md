# 0013: Undocumented endpoints are found without opening them

**Status:** accepted (G4)

## Context

We want to know which endpoints exist on a backend that no specification mentions. The plan foresaw a learning mode in which the gateway lets unknown requests pass and records them. For its duration, every forgotten endpoint would be open to anyone.

## Decision

**Clients always get 404 for unknown paths.** Discovery looks at the paths they asked for, and a separate worker asks the backend.

- An administrator switches discovery on per API, for at most 30 days.
- The worker sends `OPTIONS` to the path, without credentials, query or body. This method is defined as safe. Most frameworks answer 404 if the path does not exist, and otherwise list the permitted methods.
- It asks for a random path too. If both answers are alike, the result is "unclear", not "exists".
- Identifiers in paths are replaced, so `/users/1` and `/users/2` are one endpoint. At most 500 candidates are kept per API, because attackers can invent paths.
- A path that any API on the same backend documents is not reported.
- A find raises an alert of medium severity. Undocumented does not mean malicious.

**The worker is isolated.** It talks to customers' systems, so we assume that one of them may take it over. It reaches only the control plane and the backends' network, has no database access, and connects only to addresses it checked itself. Its token can fetch and answer this work, nothing else.

**The security score explains itself.** Each API starts at 100. Every deduction names its cause, the affected endpoints and the remedy, and has a maximum per kind. One score is kept per day.

**Sensitive data is recognised by field names** in the specification. Only place and kind are reported, never a value.

## Consequences

- Endpoints that nobody asks for are not found. Nor are those on backends that answer every path alike, or that answer 404 to `OPTIONS`.
- A backend that performs actions on `OPTIONS` breaks the HTTP standard, and discovery could trigger them.
- Someone who controls the worker can report wrong results, for any tenant with discovery switched on, and raise false alerts of this one kind.
- The control plane may now add alerts, but the database accepts only this kind from it.
- "Unused" needs 30 days of events. Younger APIs show "not seen yet".
- The weights of the score are judgement. It compares an API with itself over time, not companies with each other. An API whose specification says little can score well for that reason, so missing descriptions cost points.
- Field names are hints. A field called `data` can hold anything. The scanner will look at real replies (G4b).
