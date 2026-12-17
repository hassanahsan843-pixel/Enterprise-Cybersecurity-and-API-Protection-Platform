"""INTENTIONALLY VULNERABLE admin API. See lab/README.md. Never deploy."""

from fastapi import FastAPI

from lab.counting import count_requests
from lab.synthetic_data import connect

app = FastAPI()
count_requests(app)
db = connect()


@app.get("/api/v1/admin/users")
async def users():  # planted API5
    return [dict(r) for r in db.execute("SELECT * FROM customers")]


@app.post("/api/v1/admin/accounts/{account_id}/freeze")
async def freeze(account_id: str):  # planted API5
    db.execute("UPDATE accounts SET frozen = 1 WHERE id = ?", (account_id,))
    return {"id": account_id, "frozen": True}
