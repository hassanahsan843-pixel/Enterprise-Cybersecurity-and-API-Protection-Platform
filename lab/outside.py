"""A server outside the company. It remembers what it was sent."""

from fastapi import FastAPI, Request

from lab.counting import count_requests

app = FastAPI()
count_requests(app)


@app.api_route("/{path:path}", methods=["GET", "POST"])
async def anything(request: Request):
    return {"headers": dict(request.headers)}
