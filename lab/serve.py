"""Runs a lab service over TLS only: python -m lab.serve lab.secured_apis.customer:app

Its certificate and key are written to memory-backed /tmp, because uvicorn reads
files only. The lab authority becomes the only one that this process trusts when
it calls others: for its issuer's keys, and for the other backend.
"""

import base64
import os
import sys
import tempfile
from pathlib import Path

import uvicorn


def main(app: str) -> None:
    folder = Path(tempfile.mkdtemp())
    for name in ("AEGIS_TLS_CERT", "AEGIS_TLS_KEY", "AEGIS_CA_CERT"):
        (folder / name).write_bytes(base64.b64decode(os.environ.pop(name)))
    os.environ["SSL_CERT_FILE"] = str(folder / "AEGIS_CA_CERT")
    uvicorn.run(
        app, host="0.0.0.0", port=8000, log_level="warning",  # nosec B104: the container's own port
        ssl_certfile=folder / "AEGIS_TLS_CERT", ssl_keyfile=folder / "AEGIS_TLS_KEY",
    )  # fmt: skip


main(sys.argv[1])
