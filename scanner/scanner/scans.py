"""Runs one scan from start to report."""

import logging
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from scanner.checks import Scan
from scanner.session import Callbacks, Session, Stop, prove
from scanner.targets import Refused, Targets
from scanner.zap import Zap

log = logging.getLogger("scanner")


@dataclass
class Runner:
    control: httpx.Client
    backends: httpx.Client
    targets: Targets
    gateway: str
    callbacks: Callbacks | None
    beat: Callable[[], None]
    pause: float = 0.05
    zap: Zap | None = None

    def next(self) -> bool:
        job = self.control.post("/internal/v1/scanner/scans").raise_for_status().json()
        if job:
            self.run(job)
        return bool(job)

    def run(self, job: dict) -> None:
        me = f"/internal/v1/scanner/scans/{job['id']}"

        def report(requests: int, proven: bool) -> bool:
            self.beat()
            body = {"tenant_id": job["tenant_id"], "requests": requests, "proven": proven}
            try:
                return self.control.post(f"{me}/progress", json=body).raise_for_status().json()["continue"]
            except (httpx.HTTPError, ValueError, KeyError):
                raise Stop("LOST_CONTACT") from None  # nobody could stop us now

        budget, writes = job["max_requests"], job["allow_writes"]
        session = Session(self.backends, "", job["host"], budget, writes, report, self.pause)
        findings, coverage, state, reason = [], [], "done", None
        try:
            direct = f"https://{self.targets.address(job['host'])}:{job['port']}"
            # Always asked directly: the gateway must not be able to vouch for it.
            prove(self.backends, direct, job["host"], job["token"])
            session.tell(proven=True)
            through = job["route"] == "gateway"
            session.base = self.gateway if through else direct
            session.host = job["virtual_host"] if through else job["host"]
            # The gateway's certificate names the gateway, whatever host is asked for.
            session.server = httpx.URL(self.gateway).host if through else job["host"]
            if job["tool"] == "zap":
                if not self.zap:
                    raise Stop("ZAP_UNAVAILABLE")
                findings, spent = self.zap.run(job, session)
            else:
                scan = Scan(job, session, self.callbacks)
                scan.run()
                findings, coverage, spent = list(scan.findings.values()), scan.coverage, scan.spent
            reason = "BUDGET_SPENT" if spent else None
        except Refused:
            state, reason = "failed", "TARGET_REFUSED"
        except Stop as e:
            if e.args[0] == "CANCELLED":
                return
            state, reason = "failed", e.args[0]
        except Exception as e:  # noqa: BLE001 -- a strange backend must not stop the scanner for everyone
            # Only the type: the message could contain a reply or a login.
            log.error("scan %s failed: %s", job["id"], type(e).__name__)
            state, reason = "failed", "SCANNER_ERROR"
        body = {
            "tenant_id": job["tenant_id"], "state": state, "reason": reason, "requests": session.sent,
            "findings": findings, "coverage": coverage,
        }  # fmt: skip
        reply = self.control.post(f"{me}/finish", json=body)
        if reply.status_code != 404:  # cancelled just now
            reply.raise_for_status()
