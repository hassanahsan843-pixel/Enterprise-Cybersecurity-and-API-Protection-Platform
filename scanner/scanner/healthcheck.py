"""Healthy while the loop has come round recently."""

import sys
import time
from pathlib import Path

BEAT = Path("/tmp/beat")  # nosec B108 -- a private in-memory file system

if __name__ == "__main__":
    sys.exit(not BEAT.exists() or time.time() - BEAT.stat().st_mtime > 60)
