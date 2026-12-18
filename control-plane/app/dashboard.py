"""Serves the dashboard: built files under /assets, and its page for every other
address that is not the API, so that links into the dashboard work.

The page may run only its own scripts and styles, and may talk only to this
origin. Event text is shown as text, never as markup (ADR 0019).
"""

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

STATIC = Path(__file__).parent / "static"
POLICY = (
    "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:", "font-src 'self'",
    "connect-src 'self'", "manifest-src 'self'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'",
)  # fmt: skip
CSP = "; ".join(POLICY)
PAGE_HEADERS = {
    "Content-Security-Policy": CSP,
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}
NOT_PAGES = ("api/", "internal/", "assets/", "healthz", "readyz")

router = APIRouter(include_in_schema=False)


class Assets(StaticFiles):
    """Built files have their hash in their name, so they never change."""

    async def get_response(self, path, scope):
        reply = await super().get_response(path, scope)
        reply.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        reply.headers.update(PAGE_HEADERS)
        return reply


@router.api_route("/{path:path}", methods=["GET", "HEAD"])
async def page(path: str):
    index = STATIC / "index.html"
    if path.startswith(NOT_PAGES) or not index.exists():
        raise HTTPException(404, "Not found")
    return FileResponse(index, media_type="text/html", headers=PAGE_HEADERS)


def mount(app) -> None:
    if (STATIC / "assets").is_dir():
        app.mount("/assets", Assets(directory=STATIC / "assets"), name="assets")
    app.include_router(router)  # last: every other route comes first
