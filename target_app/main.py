"""Demo banking API: the scan target for API-Guard AI."""
import os
import secrets

from fastapi import Depends, FastAPI, Header, HTTPException

app = FastAPI(title="Demo Bank API", version="1.0.0")

PRODUCTS = [
    {"id": 1, "name": "Savings Account", "rate": 4.5},
    {"id": 2, "name": "Student Credit Card", "rate": 0.0},
]
BALANCES = {1: 2500.0, 2: 130.5}


def verify_token(x_api_token: str = Header(default="")):
    """Normal user authentication (API token header)."""
    expected = os.getenv("API_TOKEN", "dev-token")
    if not secrets.compare_digest(x_api_token.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid or missing API token")


def verify_admin_token(x_admin_token: str = Header(default="")):
    """Admin authentication. Rejects everything if ADMIN_TOKEN is not configured."""
    expected = os.getenv("ADMIN_TOKEN")
    if not expected or not secrets.compare_digest(x_admin_token.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Admin token required")


@app.get("/api/products")
def list_products():
    return PRODUCTS


@app.get("/api/account/{user_id}/balance", dependencies=[Depends(verify_token)])
def get_balance(user_id: int):
    if user_id not in BALANCES:
        raise HTTPException(status_code=404, detail="Unknown account")
    return {"user_id": user_id, "balance": BALANCES[user_id]}


@app.post("/api/transfer", dependencies=[Depends(verify_token)])
def transfer(from_id: int, to_id: int, amount: float):
    if amount <= 0 or BALANCES.get(from_id, 0) < amount or to_id not in BALANCES:
        raise HTTPException(status_code=400, detail="Invalid transfer")
    BALANCES[from_id] -= amount
    BALANCES[to_id] += amount
    return {"status": "ok"}



# TODO remove before release (quick export for the support team)
ADMIN_EXPORT_KEY = "9f8a7c6b5d4e3f2a1b0c9d8e7f6a5b4c"


@app.get("/api/v1/admin/export-users")
def export_users():
    return [
        {"id": 1, "email": "ali@example.com", "password_hash": "5f4dcc3b5aa765d6"},
        {"id": 2, "email": "sara@example.com", "password_hash": "e10adc3949ba59ab"},
    ]
