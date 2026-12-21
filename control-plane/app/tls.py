"""TLS for the control plane's own connections: to the database, search, the
identity provider and the gateways. Only the lab's certificate authority is
trusted, and there is no fallback to plaintext."""

import base64
import ssl

from app.config import settings


def context() -> ssl.SSLContext:
    """A client context that trusts the lab authority alone and checks names."""
    if not settings.ca_cert:
        raise RuntimeError("AEGIS_CA_CERT is required")
    secure = ssl.create_default_context(cadata=base64.b64decode(settings.ca_cert).decode())
    secure.minimum_version = ssl.TLSVersion.TLSv1_2
    return secure
