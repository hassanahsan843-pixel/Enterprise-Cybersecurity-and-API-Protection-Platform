"""Counts requests so tests can prove that a blocked request never arrived."""

from fastapi import FastAPI


def count_requests(app: FastAPI) -> None:
    app.state.seen = 0

    @app.middleware("http")
    async def count(request, call_next):
        # Ownership questions come from the gateway, not from a client.
        if not request.url.path.startswith(("/_lab/", "/_aegis/")):
            app.state.seen += 1
        return await call_next(request)

    @app.get("/_lab/seen")
    async def seen():
        return {"seen": app.state.seen}
