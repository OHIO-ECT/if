"""Authentication: one shared lab credential, two transports, checked in the backend.

* Browser: form login sets a signed session cookie (HttpOnly yes, Secure NO - a
  Secure cookie is never sent over plain HTTP and would cause a login-bounce loop).
* Script: HTTP Basic on every /api/v1 call.

The cookie is signed with a per-boot secret kept in /run, so cloned VMs get distinct
secrets and a reboot/reset invalidates old cookies.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

from fastapi import APIRouter, Form, HTTPException, Request, Response, status

from ... import config
from ...store import CsvStore

router = APIRouter(tags=["auth"])

COOKIE_NAME = "izzy_session"


def _secret() -> bytes:
    f = config.SESSION_SECRET_FILE
    if not f.exists():
        config.RUN_DIR.mkdir(parents=True, exist_ok=True)
        f.write_bytes(secrets.token_bytes(32))
        f.chmod(0o600)
    return f.read_bytes()


def _check_credentials(username: str, password: str) -> bool:
    for u in CsvStore().load_users():
        if hmac.compare_digest(u.username, username) and hmac.compare_digest(u.password, password):
            return True
    return False


def _sign(payload: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    sig = hmac.new(_secret(), raw.encode(), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def _verify(token: str) -> dict | None:
    try:
        raw, sig = token.rsplit(".", 1)
    except ValueError:
        return None
    expected = hmac.new(_secret(), raw.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        return json.loads(base64.urlsafe_b64decode(raw.encode()))
    except (ValueError, json.JSONDecodeError):
        return None


async def require_auth(request: Request) -> str:
    """Dependency: accept a valid session cookie OR valid HTTP Basic. Returns user."""
    token = request.cookies.get(COOKIE_NAME)
    if token:
        payload = _verify(token)
        if payload and payload.get("user"):
            return payload["user"]

    header = request.headers.get("Authorization", "")
    if header.startswith("Basic "):
        try:
            user, _, pw = base64.b64decode(header[6:]).decode().partition(":")
        except (ValueError, UnicodeDecodeError):
            user, pw = "", ""
        if _check_credentials(user, pw):
            return user

    # Intentionally NO WWW-Authenticate header: that challenge is what makes the
    # browser pop its native Basic-auth dialog. The SPA renders its own in-page login
    # form on a bare 401, and scripts send `Authorization: Basic` preemptively
    # (e.g. curl -u), so omitting the challenge keeps both transports working.
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
    )


@router.post("/auth/login")
def login(response: Response, username: str = Form(...), password: str = Form(...)):
    if not _check_credentials(username, password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password.")
    token = _sign({"user": username, "iat": int(time.time())})
    response.set_cookie(
        COOKIE_NAME, token, httponly=True, secure=False, samesite="lax", path="/"
    )
    return {"ok": True, "user": username}


@router.post("/auth/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/auth/me")
async def me(request: Request):
    user = await require_auth(request)
    return {"user": user}
