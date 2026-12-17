"""The same admin API, with its own role check."""

from fastapi import Depends, FastAPI

from lab.counting import count_requests
from lab.secured_apis.gateway_only import approved_by_gateway
from lab.secured_apis.identity import admin
from lab.synthetic_data import connect

app = FastAPI(dependencies=[Depends(approved_by_gateway)])
count_requests(app)
db = connect()


@app.get("/api/v1/admin/users", dependencies=[Depends(admin)])
def users():
    return [dict(r) for r in db.execute("SELECT id, name, email, tier FROM customers")]


@app.post("/api/v1/admin/accounts/{account_id}/freeze", dependencies=[Depends(admin)])
def freeze(account_id: str):
    db.execute("UPDATE accounts SET frozen = 1 WHERE id = ?", (account_id,))
    return {"id": account_id, "frozen": True}
