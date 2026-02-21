"""
fake_bank_api/main.py

Deliberately vulnerable Fake Bank API built with FastAPI.
This is your TARGET application for all security tests.

  WARNING: This API is intentionally vulnerable.
    Run ONLY locally. NEVER deploy to a public server.

Vulnerabilities planted (for your tests to find):
1. SQL Injection on /api/auth/login (email field)
2. SQL Injection on /api/payments/transfer (amount field)
3. IDOR on /api/account/{account_id}/balance (no ownership check)
4. No rate limiting on login (brute force possible)
5. Error disclosure (SQL errors visible in response)
6. No input length validation (buffer overflow test)

Run with:
    cd fake_bank_api
    uvicorn main:app --reload --port 8000
"""

import sqlite3
import time
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional
import jwt
from datetime import datetime, timedelta

#
# App Setup
#
app = FastAPI(
    title="Fake Bank API", description="Deliberately vulnerable banking API for security testing", version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = "super-secret-key-do-not-use-in-production"
DB_PATH = "fake_bank.db"


#
# Database Setup
#
def init_db():
    """Create and seed the SQLite database with test data."""
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            email       TEXT UNIQUE NOT NULL,
            password    TEXT NOT NULL,
            name        TEXT NOT NULL,
            account_id  TEXT UNIQUE NOT NULL
        );

        CREATE TABLE IF NOT EXISTS accounts (
            account_id  TEXT PRIMARY KEY,
            owner_email TEXT NOT NULL,
            balance     REAL DEFAULT 0.0,
            currency    TEXT DEFAULT 'INR'
        );

        CREATE TABLE IF NOT EXISTS transactions (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            from_account TEXT,
            to_account   TEXT,
            amount       REAL,
            description  TEXT,
            reference    TEXT,
            timestamp    DATETIME DEFAULT CURRENT_TIMESTAMP,
            status       TEXT DEFAULT 'SUCCESS'
        );

        INSERT OR IGNORE INTO users (email, password, name, account_id)
        VALUES
            ('user@fakebank.com', 'password123', 'Test User', 'ACC0001'),
            ('victim@fakebank.com', 'victim123', 'Victim User', 'ACC0002'),
            ('admin@fakebank.com', 'admin123', 'Admin User', 'ACC0003');

        INSERT OR IGNORE INTO accounts (account_id, owner_email, balance)
        VALUES
            ('ACC0001', 'user@fakebank.com', 50000.00),
            ('ACC0002', 'victim@fakebank.com', 100000.00),
            ('ACC0003', 'admin@fakebank.com', 999999.00);
    """
    )
    conn.commit()
    conn.close()


init_db()


#
# Request Models
#
class LoginRequest(BaseModel):
    email: str
    password: str


class RegisterRequest(BaseModel):
    email: str
    password: str
    name: str = "New User"


class TransferRequest(BaseModel):
    amount: str  # Intentionally str — allows injection
    to_account: str
    description: str = "Transfer"
    reference: str = "REF001"


class CardValidateRequest(BaseModel):
    card_number: str
    cvv: str
    expiry: str


class ResetPasswordRequest(BaseModel):
    email: str


#
# Auth Helper
#
def create_token(email: str, account_id: str) -> str:
    payload = {"sub": email, "account_id": account_id, "exp": datetime.utcnow() + timedelta(hours=1)}
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except Exception:
        return {}


def get_current_user(authorization: Optional[str] = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = authorization.split(" ")[1]
    payload = decode_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid token")
    return payload


#
# Endpoints
#


@app.get("/")
def root():
    return {"message": "Fake Bank API — For Security Testing Only"}


@app.get("/health")
def health():
    return {"status": "running", "timestamp": datetime.utcnow().isoformat()}


#  VULNERABILITY 1: SQL Injection on login
@app.post("/api/auth/login")
def login(request: LoginRequest):
    """
     VULNERABLE: SQL Injection
    Payload: email = "' OR '1'='1'--"
    This bypasses authentication entirely.
    """
    conn = sqlite3.connect(DB_PATH)
    try:
        # INTENTIONALLY VULNERABLE — raw string interpolation
        query = f"SELECT * FROM users WHERE email = '{request.email}' AND password = '{request.password}'"
        cursor = conn.execute(query)
        user = cursor.fetchone()

        if user:
            token = create_token(user[1], user[4])
            return {"success": True, "token": token, "account_id": user[4], "name": user[3]}
        else:
            raise HTTPException(status_code=401, detail="Invalid credentials")

    except sqlite3.OperationalError as e:
        # VULNERABILITY: SQL error message exposed to client
        return {"error": f"Database error: {str(e)}", "query": query}
    finally:
        conn.close()


@app.post("/api/auth/register")
def register(request: RegisterRequest):
    conn = sqlite3.connect(DB_PATH)
    try:
        account_id = f"ACC{int(time.time())}"
        conn.execute(
            "INSERT INTO users (email, password, name, account_id) VALUES (?, ?, ?, ?)",
            (request.email, request.password, request.name, account_id),
        )
        conn.execute(
            "INSERT INTO accounts (account_id, owner_email, balance) VALUES (?, ?, ?)",
            (account_id, request.email, 10000.0),
        )
        conn.commit()
        return {"success": True, "account_id": account_id}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Email already registered")
    finally:
        conn.close()


@app.post("/api/auth/reset-password")
def reset_password(request: ResetPasswordRequest):
    """VULNERABLE: No email validation, no rate limiting."""
    conn = sqlite3.connect(DB_PATH)
    try:
        query = f"SELECT id FROM users WHERE email = '{request.email}'"
        cursor = conn.execute(query)
        user = cursor.fetchone()
        if user:
            return {"success": True, "message": "Reset link sent"}
        return {"success": False, "message": "Email not found"}
    except sqlite3.OperationalError as e:
        return {"error": str(e)}
    finally:
        conn.close()


#  VULNERABILITY 2: SQL Injection on transfer
@app.post("/api/payments/transfer")
def transfer(request: TransferRequest, authorization: Optional[str] = Header(None)):
    """
     VULNERABLE: SQL Injection on amount field
     VULNERABLE: No input length validation
    Payload: amount = "100 OR 1=1"
    """
    user = get_current_user(authorization)

    conn = sqlite3.connect(DB_PATH)
    try:
        # INTENTIONALLY VULNERABLE — amount is not validated as a number
        query = f"""
            INSERT INTO transactions (from_account, to_account, amount, description, reference)
            VALUES ('{user.get("account_id")}', '{request.to_account}',
                    {request.amount}, '{request.description}', '{request.reference}')
        """
        conn.execute(query)
        conn.commit()
        return {
            "success": True,
            "transaction_id": f"TXN{int(time.time())}",
            "amount": request.amount,
            "to": request.to_account,
        }
    except sqlite3.OperationalError as e:
        # VULNERABILITY: Exposes internal SQL structure
        return {"error": f"Transaction failed: {str(e)}", "query": query}
    finally:
        conn.close()


#  VULNERABILITY 3: IDOR on balance endpoint
@app.get("/api/account/{account_id}/balance")
def get_balance(account_id: str, authorization: Optional[str] = Header(None)):
    """
     VULNERABLE: IDOR - No ownership check
    Any authenticated user can access any account's balance.
    Should check: does the logged-in user OWN this account_id?
    """
    _user = get_current_user(authorization)  # noqa: F841

    # INTENTIONALLY MISSING: ownership check
    # Secure version would be:
    # if user['account_id'] != account_id: raise 403

    conn = sqlite3.connect(DB_PATH)
    try:
        cursor = conn.execute("SELECT account_id, balance, currency FROM accounts WHERE account_id = ?", (account_id,))
        account = cursor.fetchone()
        if account:
            return {"account_id": account[0], "balance": account[1], "currency": account[2]}
        raise HTTPException(status_code=404, detail="Account not found")
    finally:
        conn.close()


@app.get("/api/transactions/history")
def get_transactions(authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    conn = sqlite3.connect(DB_PATH)
    try:
        cursor = conn.execute(
            "SELECT * FROM transactions WHERE from_account = ? ORDER BY timestamp DESC LIMIT 50",
            (user.get("account_id"),),
        )
        rows = cursor.fetchall()
        return {
            "transactions": [
                {"id": r[0], "to": r[2], "amount": r[3], "description": r[4], "timestamp": r[6], "status": r[7]}
                for r in rows
            ]
        }
    finally:
        conn.close()


@app.post("/api/cards/validate")
def validate_card(request: CardValidateRequest, authorization: Optional[str] = Header(None)):
    """Card validation — no Luhn check, accepts any input."""
    get_current_user(authorization)
    return {
        "valid": True,
        "card_type": "VISA",
        "last_four": request.card_number[-4:] if len(request.card_number) >= 4 else "0000",
    }
