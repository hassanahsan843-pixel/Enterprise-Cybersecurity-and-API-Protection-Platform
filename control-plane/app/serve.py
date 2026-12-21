"""Runs the control plane over TLS only: browsers, gateways, the scanner and the
identity provider all reach it this way.

uvicorn reads the certificate and key from files only, so they are written to
the container's memory-backed /tmp first and taken out of the environment.
"""

import base64
import os
import ssl
import sys
import tempfile
import urllib.request

import uvicorn


def main() -> None:
    files = {}
    for part in ("CERT", "KEY"):
        value = os.environ.pop(f"AEGIS_CONTROL_PLANE_{part}", "")
        if not value:
            raise SystemExit(f"AEGIS_CONTROL_PLANE_{part} is required")
        with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as f:
            f.write(base64.b64decode(value))
        files[part] = f.name
    uvicorn.run(
        "app.main:app", host="0.0.0.0", port=8000, server_header=False,  # nosec B104: the container's own port
        ssl_certfile=files["CERT"], ssl_keyfile=files["KEY"],
    )  # fmt: skip


def healthcheck() -> int:
    """Asks over TLS, checking the certificate as any client would."""
    secure = ssl.create_default_context(cadata=base64.b64decode(os.environ["AEGIS_CA_CERT"]).decode())
    try:
        # A fixed HTTPS address, verified against the lab authority.
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        urllib.request.urlopen("https://127.0.0.1:8000/healthz", timeout=2, context=secure)  # nosec B310: fixed URL
    except OSError:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(healthcheck()) if sys.argv[1:] == ["healthcheck"] else main()
