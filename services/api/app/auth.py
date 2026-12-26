"""Login, roles and signed access tokens.

Two roles:

* ``admin``: security administrator. Full console: response & prevention,
  audit logs, attack simulation, packet capture, user management, settings.
* ``user``: security analyst / end user. Monitoring, alerts, file scanning and
  negotiation training; cannot run response actions or manage users.

Users live in ``data/users.json`` with PBKDF2-SHA256 password hashes. Tokens are
HMAC-SHA256 signed and expire after 12 hours. Enforcement is on when
``RDP_AUTH_REQUIRED=1`` (the one-click launcher sets it); the distributed
developer setup keeps its previous behaviour unless that variable is set.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

Role = Literal["admin", "user"]
TOKEN_TTL_SECONDS = 12 * 3600
PBKDF2_ROUNDS = 200_000
DEFAULT_USERS = (
    ("admin", "Admin@123", "admin", "Security Administrator"),
    ("analyst", "User@123", "user", "Security Analyst"),
)

_lock = threading.Lock()
router = APIRouter(prefix="/api/auth", tags=["auth"])


def auth_required() -> bool:
    return os.environ.get("RDP_AUTH_REQUIRED", "") == "1"


def _data_dir() -> Path:
    configured = os.environ.get("RDP_DATA_DIR")
    path = Path(configured) if configured else Path(__file__).resolve().parents[3] / "data"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _users_file() -> Path:
    return _data_dir() / "users.json"


def _secret() -> bytes:
    env = os.environ.get("RDP_AUTH_SECRET")
    if env:
        return env.encode()
    path = _data_dir() / ".auth_secret"
    with _lock:
        if not path.exists():
            path.write_text(secrets.token_hex(32), encoding="utf-8")
        return path.read_text(encoding="utf-8").strip().encode()


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ROUNDS).hex()
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _algo, rounds, salt, digest = stored.split("$")
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(rounds)).hex()
        return hmac.compare_digest(candidate, digest)
    except (ValueError, TypeError):
        return False


def load_users() -> dict[str, dict[str, str]]:
    path = _users_file()
    with _lock:
        if not path.exists():
            users = {
                name: {"password": hash_password(os.environ.get(f"RDP_{name.upper()}_PASSWORD", pw)), "role": role, "display_name": display}
                for name, pw, role, display in DEFAULT_USERS
            }
            path.write_text(json.dumps(users, indent=2), encoding="utf-8")
            return users
        return json.loads(path.read_text(encoding="utf-8"))


def save_users(users: dict[str, dict[str, str]]) -> None:
    with _lock:
        _users_file().write_text(json.dumps(users, indent=2), encoding="utf-8")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue_token(username: str, role: str) -> tuple[str, int]:
    expires = int(time.time()) + TOKEN_TTL_SECONDS
    payload = _b64(json.dumps({"sub": username, "role": role, "exp": expires}).encode())
    signature = _b64(hmac.new(_secret(), payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{signature}", expires


def decode_token(token: str) -> dict[str, object] | None:
    try:
        payload, signature = token.split(".", 1)
        expected = _b64(hmac.new(_secret(), payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, signature):
            return None
        claims = json.loads(_unb64(payload))
        if int(claims.get("exp", 0)) < time.time():
            return None
        if claims.get("sub") not in load_users():
            return None
        return claims
    except (ValueError, json.JSONDecodeError):
        return None


def token_from_request(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() == "bearer" and value and "." in value:
        return value
    # EventSource cannot send headers, so the stream endpoint accepts a query parameter.
    return request.query_params.get("access_token")


# Paths and the minimum role needed. Checked in order; first match wins.
PUBLIC_PATHS = ("/api/auth/login", "/api/auth/config")
ADMIN_RULES: tuple[tuple[str, str | None], ...] = (
    ("/api/auth/users", None),
    ("/api/audit-logs", None),
    ("/api/scanner/simulate", None),
    ("/api/response/center/cases/", "POST"),
    ("/api/response/center/evaluate", None),
    ("/api/network/packet-capture/start", None),
    ("/api/network/packet-capture/stop", None),
    ("/api/system/", "POST"),
    ("/api/live/folders", "PUT"),
    ("/api/protection/mode", "PUT"),
    ("/api/protection/threats/", "POST"),
    ("/api/protection/paused/", "POST"),
    ("/api/protection/always-on", "PUT"),
    ("/api/backups/snapshot", "POST"),
    ("/api/backups/restore", "POST"),
    ("/api/backups/recover-all", "POST"),
    ("/api/backups/external", None),
    ("/api/live/decoys/", "POST"),
    ("/api/notify/", None),
    ("/api/ml/retrain", "POST"),
    ("/api/reports/incident/", None),
)


def required_role(path: str, method: str) -> str | None:
    """Return None for public paths, 'user' or 'admin' otherwise (API paths only)."""
    if not path.startswith("/api/") or path.startswith(PUBLIC_PATHS):
        return None
    for prefix, only_method in ADMIN_RULES:
        if path.startswith(prefix) and (only_method is None or method == only_method):
            return "admin"
    return "user"


async def auth_middleware(request: Request, call_next):
    if not auth_required():
        return await call_next(request)
    needed = required_role(request.url.path, request.method)
    if needed is None:
        return await call_next(request)
    token = token_from_request(request)
    claims = decode_token(token) if token else None
    if claims is None:
        return JSONResponse(status_code=401, content={"available": False, "error": "unauthenticated", "detail": "Please sign in."})
    if needed == "admin" and claims.get("role") != "admin":
        return JSONResponse(status_code=403, content={"available": False, "error": "forbidden", "detail": "This action needs an administrator account."})
    request.state.user = claims
    return await call_next(request)


# --------------------------------------------------------------------------- endpoints

class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class NewUser(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
    role: Role = "user"
    display_name: str = Field(default="", max_length=80)


class PasswordChange(BaseModel):
    password: str = Field(min_length=8, max_length=128)


def current_user(request: Request) -> dict[str, object]:
    claims = getattr(request.state, "user", None)
    if claims is None:
        token = token_from_request(request)
        claims = decode_token(token) if token else None
    if claims is None:
        raise HTTPException(status_code=401, detail="Please sign in.")
    return claims


def require_admin(user: dict[str, object] = Depends(current_user)) -> dict[str, object]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="This action needs an administrator account.")
    return user


_failed: dict[str, list[float]] = {}


@router.get("/config")
def auth_config() -> dict[str, object]:
    return {"auth_required": auth_required(), "roles": ["admin", "user"]}


@router.post("/login")
def login(body: LoginRequest, request: Request) -> dict[str, object]:
    key = f"{request.client.host if request.client else '?'}:{body.username.lower()}"
    window = [t for t in _failed.get(key, []) if time.time() - t < 300]
    if len(window) >= 5:
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again in 5 minutes.")
    users = load_users()
    record = users.get(body.username)
    if record is None or not verify_password(body.password, record["password"]):
        _failed[key] = window + [time.time()]
        raise HTTPException(status_code=401, detail="Incorrect username or password.")
    _failed.pop(key, None)
    token, expires = issue_token(body.username, record["role"])
    return {
        "token": token,
        "expires_at": expires,
        "user": {"username": body.username, "role": record["role"], "display_name": record.get("display_name") or body.username},
    }


@router.get("/me")
def me(user: dict[str, object] = Depends(current_user)) -> dict[str, object]:
    record = load_users().get(str(user["sub"]), {})
    return {"username": user["sub"], "role": user["role"], "display_name": record.get("display_name") or user["sub"]}


@router.get("/users")
def list_users(_admin: dict[str, object] = Depends(require_admin)) -> dict[str, object]:
    return {"items": [{"username": name, "role": rec["role"], "display_name": rec.get("display_name", "")} for name, rec in sorted(load_users().items())]}


@router.post("/users")
def create_user(body: NewUser, _admin: dict[str, object] = Depends(require_admin)) -> dict[str, object]:
    users = load_users()
    if body.username in users:
        raise HTTPException(status_code=409, detail="That username already exists.")
    users[body.username] = {"password": hash_password(body.password), "role": body.role, "display_name": body.display_name or body.username}
    save_users(users)
    return {"username": body.username, "role": body.role}


@router.post("/users/{username}/password")
def set_password(username: str, body: PasswordChange, user: dict[str, object] = Depends(current_user)) -> dict[str, object]:
    if user.get("role") != "admin" and user.get("sub") != username:
        raise HTTPException(status_code=403, detail="You can only change your own password.")
    users = load_users()
    if username not in users:
        raise HTTPException(status_code=404, detail="Unknown user.")
    users[username]["password"] = hash_password(body.password)
    save_users(users)
    return {"username": username, "updated": True}


@router.delete("/users/{username}")
def delete_user(username: str, admin: dict[str, object] = Depends(require_admin)) -> dict[str, object]:
    users = load_users()
    if username not in users:
        raise HTTPException(status_code=404, detail="Unknown user.")
    if username == admin.get("sub"):
        raise HTTPException(status_code=400, detail="You cannot delete the account you are signed in with.")
    if users[username]["role"] == "admin" and sum(1 for rec in users.values() if rec["role"] == "admin") <= 1:
        raise HTTPException(status_code=400, detail="At least one administrator must remain.")
    del users[username]
    save_users(users)
    return {"deleted": username}
