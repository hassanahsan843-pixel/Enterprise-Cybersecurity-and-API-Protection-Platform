"""What every lab backend has besides its API: a counter, so that tests can prove
that a blocked request never arrived, and a place to prove who owns it."""

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse


def count_requests(app: FastAPI) -> None:
    app.state.seen, app.state.proof = 0, ""

    @app.middleware("http")
    async def count(request, call_next):
        # Ownership questions come from the gateway, not from a client.
        if not request.url.path.startswith(("/_lab/", "/_aegis/", "/.well-known/")):
            app.state.seen += 1
        return await call_next(request)

    # Not part of the bank's API, so not in its description either.
    @app.put("/_lab/proof", include_in_schema=False)
    async def set_proof(body: dict[str, str]):
        app.state.proof = body["token"]

    @app.get("/.well-known/aegis-scan.txt", include_in_schema=False)
    async def proof():
        return PlainTextResponse(app.state.proof)

    @app.get("/_lab/seen", include_in_schema=False)
    async def seen():
        return {"seen": app.state.seen}
