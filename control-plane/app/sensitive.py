"""Recognises sensitive data by the names of fields.

A name is a hint, not proof. Only the place and the kind are ever reported.
"""

import re

KINDS = {
    "secret": r"password|passwd|secret|token|api_?key|private_?key|pin|cvv|cvc|otp",
    "government ID": r"national_?id|ssn|passport(_?(no|number))?|tax_?id|cnic|driving_?licen[cs]e",
    "payment": r"iban|card_?(no|number)|pan|account_?number|routing_?number|sort_?code",
    "health": r"diagnosis|blood_?type|medical_?record|prescription",
    "personal": r"e_?mail|phone|mobile|address|street|postcode|zip_?code|birth_?date|date_?of_?birth|dob|"
    r"(first|last|full)_?name",
    "internal": r"internal_\w+|is_admin|credit_?score",
}
_PATTERNS = {kind: re.compile(rf"(\w+_)?({names})") for kind, names in KINDS.items()}


def kind(name: str) -> str | None:
    """What a field with this name probably holds."""
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower().replace("-", "_")
    return next((k for k, p in _PATTERNS.items() if p.fullmatch(words)), None)
