"""
Zoom JWT API server (multi-account)

Install:  pip install fastapi uvicorn
Run:      uvicorn zoom_jwt_server:app --host 0.0.0.0 --port 8002

Environment:
  ZOOM_JWT_API_KEY   required; clients must send it in the X-API-Key header
  ZOOM_JWT_DB        optional; SQLite path (default /data/accounts.db)

Accounts (name, client id, client secret, password) are stored in SQLite and
managed with manage_accounts.py.

POST /token[?ttl_seconds=7200]   (header: X-API-Key: <key>)
  {"password": "..."}
-> {"account_name": "...", "client_id": "...", "client_secret": "...",
    "meeting_id": "...", "meeting_password": "...",
    "token": "<jwt>", "issued_at": 1700000000, "expires_at": 1700007200}
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from fastapi import Depends, FastAPI, HTTPException, Query, Response, Security, status
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field

import accounts_db

API_KEY = os.environ.get("ZOOM_JWT_API_KEY", "")
if not API_KEY:
    raise RuntimeError("ZOOM_JWT_API_KEY environment variable must be set")

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_api_key(key: str | None = Security(api_key_header)) -> None:
    # constant-time comparison to avoid timing attacks
    if not key or not secrets.compare_digest(key.encode(), API_KEY.encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )


app = FastAPI(title="Zoom JWT Generator")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def create_zoom_jwt(key: str, secret: str, ttl_seconds: int) -> tuple[str, int, int]:
    iat = int(time.time()) - 30  # small backdate to tolerate clock skew
    exp = iat + ttl_seconds

    header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64(
        json.dumps(
            {"appKey": key, "iat": iat, "exp": exp, "tokenExp": exp},
            separators=(",", ":"),
        ).encode()
    )
    signature = b64(
        hmac.new(secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
    )
    return f"{header}.{payload}.{signature}", iat, exp


class TokenRequest(BaseModel):
    password: str = Field(min_length=1)


class TokenResponse(BaseModel):
    account_name: str
    client_id: str
    client_secret: str
    meeting_id: str
    meeting_password: str
    token: str
    issued_at: int
    expires_at: int


@app.post("/token", response_model=TokenResponse, dependencies=[Depends(require_api_key)])
def issue_token(
    req: TokenRequest,
    response: Response,
    # Zoom requires exp to be between 30 minutes and 48 hours after iat
    ttl_seconds: int = Query(default=2 * 60 * 60, ge=1800, le=48 * 60 * 60),
):
    account = accounts_db.find_by_password(req.password)
    if account is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid password")

    token, iat, exp = create_zoom_jwt(account["client_id"], account["client_secret"], ttl_seconds)
    # the response contains the client secret: make sure nothing caches it
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(
        account_name=account["account_name"],
        client_id=account["client_id"],
        client_secret=account["client_secret"],
        meeting_id=account["meeting_id"],
        meeting_password=account["meeting_password"],
        token=token,
        issued_at=iat,
        expires_at=exp,
    )


@app.get("/health")
def health():
    return {"status": "ok"}
