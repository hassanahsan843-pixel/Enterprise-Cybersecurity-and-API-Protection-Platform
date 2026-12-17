"""Fetches work from the control plane, talks to backends, returns results.

It holds no database access, no policies and no customer data. A backend that
takes it over gains a token that can fetch and answer this work, no more.
"""

import logging
import os
import time

import httpx

from scanner import discovery
from scanner.healthcheck import BEAT
from scanner.scans import Runner
from scanner.session import Callbacks
from scanner.targets import Refused, Targets

log = logging.getLogger("scanner")


def discover(control: httpx.Client, backends: httpx.Client, targets: Targets) -> int:
    work = control.post("/internal/v1/scanner/paths").raise_for_status().json()
    for item in work:
        try:
            base = f"http://{targets.address(item['host'])}:{item['port']}"
            found = discovery.check(backends, base, item["host"], item["sample_path"])
        except Refused as e:
            log.warning("target refused: %s", e)
            found = {"state": "unreachable"}
        body = {"tenant_id": item["tenant_id"], "id": item["id"], **found}
        reply = control.post("/internal/v1/scanner/results", json=body)
        if reply.status_code != 404:  # removed in the meantime
            reply.raise_for_status()
        BEAT.touch()
        time.sleep(0.05)  # at most about 20 paths a second
    return len(work)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    targets = Targets(
        os.environ["AEGIS_UPSTREAM_NETWORKS"].split(), os.environ["AEGIS_RESERVED_HOSTS"].split()
    )
    token = {"Authorization": f"Bearer {os.environ['AEGIS_SCANNER_TOKEN']}"}
    # trust_env is off, so no proxy setting can redirect either connection.
    options = {"trust_env": False, "follow_redirects": False}
    with (
        httpx.Client(
            base_url=os.environ["AEGIS_CONTROL_URL"], headers=token, timeout=10, **options
        ) as control,
        httpx.Client(timeout=discovery.LIMITS, **options) as backends,
    ):
        callbacks = Callbacks(8099, os.environ["AEGIS_CALLBACK_URL"])
        gateway = os.environ["AEGIS_GATEWAY_URL"]
        runner = Runner(control, backends, targets, gateway, callbacks, BEAT.touch)
        while True:
            BEAT.touch()
            try:
                busy = discover(control, backends, targets) or runner.next()
            except (httpx.HTTPError, Refused, ValueError) as e:
                log.warning("round not finished: %s", type(e).__name__)
                busy = 0
            time.sleep(0 if busy else 2)


main()
