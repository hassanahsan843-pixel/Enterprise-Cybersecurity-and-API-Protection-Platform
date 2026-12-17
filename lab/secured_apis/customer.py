"""The same customer API, with ownership enforced in its own queries."""

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from lab.counting import count_requests
from lab.secured_apis.gateway_only import approved_by_gateway
from lab.secured_apis.identity import Claims
from lab.synthetic_data import connect

app = FastAPI(dependencies=[Depends(approved_by_gateway)])
count_requests(app)
db = connect()


class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str | None = Field(None, max_length=254)
    phone: str | None = Field(None, max_length=32)


class Payment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    from_account: str
    to_account: str
    amount: int = Field(gt=0, le=100_000)


def profile(customer_id: str) -> dict:
    found = db.execute(
        "SELECT id, name, email, phone, tier FROM customers WHERE id = ?", (customer_id,)
    ).fetchone()
    if not found:
        raise HTTPException(404)
    return dict(found)


@app.get("/_aegis/owner/accounts/{account_id}")
def account_owner(account_id: str):
    """Tells the gateway whose account this is. Null: there is no such account."""
    found = db.execute("SELECT owner FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return {"owner": found["owner"] if found else None}


@app.get("/api/v1/branches")
async def branches():
    return [{"id": "br-1", "city": "Islamabad"}, {"id": "br-2", "city": "Lahore"}]


@app.get("/api/v1/accounts/{account_id}")
def account(account_id: str, claims: Claims):
    found = db.execute(
        "SELECT id, owner, balance, frozen FROM accounts WHERE id = ? AND owner = ?",
        (account_id, claims["sub"]),
    ).fetchone()
    if not found:
        raise HTTPException(404)
    return dict(found)


@app.get("/api/v1/customers/{customer_id}")
def customer(customer_id: str, claims: Claims):
    if customer_id != claims["sub"]:
        raise HTTPException(404)
    return profile(customer_id)


@app.patch("/api/v1/customers/{customer_id}")
def update_customer(customer_id: str, body: ProfileUpdate, claims: Claims):
    if customer_id != claims["sub"]:
        raise HTTPException(404)
    db.execute(
        "UPDATE customers SET email = coalesce(?, email), phone = coalesce(?, phone) WHERE id = ?",
        (body.email, body.phone, customer_id),
    )
    return profile(customer_id)


@app.post("/api/v1/payments", status_code=201)
def pay(body: Payment, claims: Claims):
    owned = db.execute(
        "SELECT 1 FROM accounts WHERE id = ? AND owner = ?", (body.from_account, claims["sub"])
    ).fetchone()
    if not owned:
        raise HTTPException(404)
    db.execute(
        "INSERT INTO payments (from_account, to_account, amount) VALUES (?,?,?)",
        (body.from_account, body.to_account, body.amount),
    )
    return {"status": "accepted", "from_account": body.from_account, "by": claims["sub"]}
