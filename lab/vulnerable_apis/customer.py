"""INTENTIONALLY VULNERABLE customer API. See lab/README.md. Never deploy."""

import traceback

import httpx
import jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse

from lab.counting import count_requests
from lab.synthetic_data import connect

app = FastAPI()
count_requests(app)
db = connect()


def caller(request: Request) -> str:
    """Planted API2: reads the token without verifying it."""
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    try:
        # Planted API2: nothing is verified.
        # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode
        return jwt.decode(token, options={"verify_signature": False})["sub"]
    except (jwt.PyJWTError, KeyError):
        return "anonymous"


def row(table: str, key: str) -> dict:
    # table is a constant chosen by this module, never user input.
    found = db.execute(f"SELECT * FROM {table} WHERE id = ?", (key,)).fetchone()
    if not found:
        raise HTTPException(404)
    return dict(found)


@app.get("/api/v1/branches")
async def branches():
    return [{"id": "br-1", "city": "Islamabad"}, {"id": "br-2", "city": "Lahore"}]


@app.get("/api/v1/accounts/{account_id}")
async def account(account_id: str):
    return row("accounts", account_id)  # planted API1


@app.get("/api/v1/customers/{customer_id}")
async def customer(customer_id: str):
    return row("customers", customer_id)  # planted API1 and API3


@app.patch("/api/v1/customers/{customer_id}")
async def update_customer(customer_id: str, request: Request):
    row("customers", customer_id)
    for field, value in (await request.json()).items():  # planted API3: any column
        if field.isidentifier():
            db.execute(f"UPDATE customers SET {field} = ? WHERE id = ?", (value, customer_id))
    return row("customers", customer_id)


@app.post("/api/v1/payments", status_code=201)
async def pay(request: Request):
    body = await request.json()  # planted API1, API4 and API6
    db.execute(
        "INSERT INTO payments (from_account, to_account, amount) VALUES (?,?,?)",
        (body["from_account"], body["to_account"], body["amount"]),
    )
    return {"status": "accepted", "from_account": body["from_account"], "by": caller(request)}


@app.post("/api/v1/webhooks/test")
async def webhook(request: Request):
    url = (await request.json())["callback_url"]
    async with httpx.AsyncClient(timeout=3) as client:  # planted API7
        reply = await client.get(url)
    return {"status": reply.status_code, "body": reply.text[:500]}


@app.get("/api/v1/reports/{report_id}")
async def report(report_id: str):
    try:
        raise RuntimeError(f"report {report_id}: cannot reach db at bank-db.internal:5432 as svc_reports")
    except RuntimeError:
        return PlainTextResponse(traceback.format_exc(), status_code=500)  # planted API8


@app.get("/api/v1/internal/users")
async def internal_users():  # planted API9
    return [dict(r) for r in db.execute("SELECT * FROM customers")]
