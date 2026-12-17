"""What each test of the scanner means.

The scanner reports only which test, where, and whether it was confirmed. All
wording and severities come from here, so a scanner under someone else's
control cannot put text into reports.
"""

from typing import NamedTuple


class Test(NamedTuple):
    owasp: str
    title: str
    remedy: str
    score: float  # of the vector, by CVSS 4.0
    vector: str | None  # None: for information only

    @property
    def severity(self) -> str:
        bounds = ((9, "CRITICAL"), (7, "HIGH"), (4, "MEDIUM"), (0.1, "LOW"))
        return next((name for least, name in bounds if self.score >= least), "INFO")


def _v(login: str, secrecy: str, integrity: str, availability="N", others="N", user="N") -> str:
    return (
        f"CVSS:4.0/AV:N/AC:L/AT:N/PR:{login}/UI:{user}/VC:{secrecy}/VI:{integrity}/VA:{availability}"
        f"/SC:{others}/SI:N/SA:N"
    )


READ, CHANGE = _v("L", "H", "N"), _v("L", "N", "H")
OWN_ONLY = (
    "Compare the object's owner with the caller in the backend, and add `bind` to the authorization policy"
)
ROLE = "Check the role in the backend too"
DOCUMENT = "Remove it, or document and protect it"
TESTS = {
    "object_read": Test("API1", "A user can read another user's object", OWN_ONLY, 7.1, READ),
    "object_change": Test("API1", "A user can act on another user's object", OWN_ONLY, 7.1, CHANGE),
    "no_login": Test("API2", "Works without a login", "Require a valid token", 8.7, _v("N", "H", "N")),
    "forged_token": Test(
        "API2", "Accepts a token it must refuse", "Verify signature, algorithm, issuer and audience",
        9.3, _v("N", "H", "H"),
    ),
    "sensitive_reply": Test(
        "API3", "Reply contains sensitive fields", "Return only what the client needs, or add a response policy",
        5.3, _v("L", "L", "N"),
    ),
    "undeclared_change": Test(
        "API3", "A user can change a field that the specification does not offer",
        "Accept only listed properties", 7.1, CHANGE,
    ),
    "no_rate_limit": Test(
        "API4", "No limit noticed on repeated requests", "Add a rate limit policy",
        5.3, _v("L", "N", "N", availability="L"),
    ),
    "function_read": Test("API5", "A user can read what is reserved for another role", ROLE, 7.1, READ),
    "function_change": Test("API5", "A user can use a function reserved for another role", ROLE, 7.1, CHANGE),
    "limit_ignored": Test(
        "API6", "Accepts a number below the documented minimum", "Check the range in the backend",
        5.3, _v("L", "N", "L"),
    ),
    "forged_request": Test(
        "API7", "The backend calls any address a user gives it", "Permit only listed destinations",
        6.3, _v("L", "L", "N", others="H"),
    ),
    "error_details": Test(
        "API8", "Error reveals internals", "Return a general message and log the details",
        6.9, _v("N", "L", "N"),
    ),
    "any_origin": Test(
        "API8", "Other websites can use a visitor's login", "List the permitted origins",
        6.9, _v("N", "H", "N", user="A"),
    ),
    "undocumented_data": Test(
        "API9", "Undocumented endpoint returns sensitive data without a login", DOCUMENT, 8.7, _v("N", "H", "N")
    ),
    "undocumented_open": Test(
        "API9", "Undocumented endpoint answers without a login", DOCUMENT, 6.9, _v("N", "L", "N")
    ),
    "undocumented_closed": Test("API9", "Undocumented endpoint exists", "Document it, or remove it", 0, None),
    "public_description": Test(
        "API9", "Anyone can read the backend's own description of the API", "Switch it off in production", 0, None
    ),
}  # fmt: skip


def describe(finding: dict) -> dict:
    t = TESTS[finding["test"]]
    return {
        **{k: finding[k] for k in ("id", "test", "method", "path", "confirmed", "evidence")},
        "owasp": t.owasp, "title": t.title, "severity": t.severity, "score": t.score, "vector": t.vector,
        "remedy": t.remedy,
    }  # fmt: skip
