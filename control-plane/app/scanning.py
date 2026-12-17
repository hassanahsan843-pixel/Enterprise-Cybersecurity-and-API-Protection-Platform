"""Who may act as the scanner, and whether it may act at all."""

import hmac

from fastapi import HTTPException
from sqlalchemy import select

from app.config import settings
from app.db import platform_tx
from app.tables import scanner_switch


def only_scanner(authorization: str) -> None:
    if not hmac.compare_digest(authorization.encode(), f"Bearer {settings.scanner_token}".encode()):
        raise HTTPException(401)


async def switched_on() -> bool:
    async with platform_tx() as c:
        return (await c.execute(select(scanner_switch.c.enabled))).scalar_one()
