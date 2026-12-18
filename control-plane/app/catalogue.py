"""What each test of the scanner means.

The scanner reports only which test, where, and whether it was confirmed. All
wording and severities come from here, so a scanner under someone else's
control cannot put text into reports.
"""

import re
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


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CWE = {
    "object_read": 639, "object_change": 639, "no_login": 306, "forged_token": 347, "sensitive_reply": 213,
    "undeclared_change": 915, "no_rate_limit": 770, "function_read": 285, "function_change": 285,
    "limit_ignored": 1284, "forged_request": 918, "error_details": 209, "any_origin": 942,
    "undocumented_data": 1059, "undocumented_open": 1059, "undocumented_closed": 1059, "public_description": 1059,
}  # fmt: skip
# Numbers that different tools use for the same weakness. General ones, such as
# 200 and 20, are left out: they would join things that have little in common.
SAME = {211: 209, 550: 209, 1295: 209, 264: 942, 862: 285, 863: 285, 345: 347}
OWASP = {
    639: "API1",
    306: "API2",
    347: "API2",
    213: "API3",
    915: "API3",
    770: "API4",
    285: "API5",
    918: "API7",
}


def family(finding: dict) -> str:
    """What a finding is about, so that two tools' findings can be joined."""
    if finding["test"] == "public_description":
        return "description"
    cwe = (finding["detail"] or {}).get("cwe") if finding["test"].startswith("zap-") else CWE[finding["test"]]
    cwe = SAME.get(cwe, cwe)
    return f"cwe-{cwe}" if cwe in CWE.values() else finding["test"]


def describe(finding: dict) -> dict:
    kept = {k: finding[k] for k in ("id", "test", "method", "path", "confirmed", "evidence")}
    if finding["test"].startswith("zap-"):
        d, rule = finding["detail"], finding["test"].removeprefix("zap-")
        return {
            **kept, "owasp": OWASP.get(SAME.get(d["cwe"], d["cwe"]), "API8"), "title": d["title"],
            "severity": d["severity"], "score": None, "vector": None, "cwe": d["cwe"],
            "remedy": f"See https://www.zaproxy.org/docs/alerts/{re.sub(r'[^0-9]', '', rule)}/",
        }  # fmt: skip
    t = TESTS[finding["test"]]
    return {
        **kept, "owasp": t.owasp, "title": t.title, "severity": t.severity, "score": t.score, "vector": t.vector,
        "cwe": CWE[finding["test"]], "remedy": t.remedy,
    }  # fmt: skip
