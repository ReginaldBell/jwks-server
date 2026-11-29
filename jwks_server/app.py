"""FastAPI application: JWKS, /auth and /register endpoints, backed by SQLite."""

import base64
import binascii
import json
import time
from collections.abc import Callable

import jwt
from argon2 import PasswordHasher
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from .db import Database, UserExistsError
from .keys import ensure_key, seed_keys, to_jwk
from .passwords import generate_password, make_password_hasher
from .ratelimit import RateLimiter

TOKEN_SUBJECT = "userABC"
AUTH_RATE_LIMIT = 10  # requests ...
AUTH_RATE_WINDOW_SECONDS = 1.0  # ... per second, per client IP


class RegisterRequest(BaseModel):
    """Body of POST /register."""

    username: str = Field(min_length=1)
    email: str | None = None


def _basic_auth_username(header: str | None) -> str | None:
    """Username from an `Authorization: Basic base64(user:pass)` header, if well formed."""
    scheme, _, value = (header or "").partition(" ")
    if scheme.lower() != "basic" or not value:
        return None
    try:
        decoded = base64.b64decode(value, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    return decoded.partition(":")[0] or None


async def requested_username(request: Request) -> str | None:
    """Username sent to /auth, from a JSON body {"username": ...} or HTTP Basic auth."""
    raw = await request.body()
    if raw:
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("username"), str):
            return data["username"]
    return _basic_auth_username(request.headers.get("authorization"))


def create_app(
    db: Database | None = None,
    clock: Callable[[], float] = time.time,
    rate_limiter: RateLimiter | None = None,
    password_hasher: PasswordHasher | None = None,
) -> FastAPI:
    """Build the app. Dependencies can be injected so tests control keys, time and limits."""
    db = db or Database()
    rate_limiter = rate_limiter or RateLimiter(AUTH_RATE_LIMIT, AUTH_RATE_WINDOW_SECONDS)
    hasher = password_hasher or make_password_hasher()
    seed_keys(db, int(clock()))  # guarantee one expired and one valid key at startup
    app = FastAPI(title="JWKS Server")

    # Only GET is registered, so FastAPI answers other methods with 405.
    @app.get("/.well-known/jwks.json")
    def jwks() -> dict:
        """Public JWKs for every key in the DB that has not expired."""
        keys = db.get_unexpired_keys(int(clock()))
        return {"keys": [to_jwk(k) for k in keys]}

    @app.post("/register", status_code=status.HTTP_201_CREATED)
    def register(body: RegisterRequest) -> dict[str, str]:
        """Create a user with a generated UUIDv4 password; return that password once."""
        password = generate_password()
        try:
            db.create_user(body.username, hasher.hash(password), body.email)
        except UserExistsError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        return {"password": password}

    # Presence of ?expired (even with no value) selects the expired key.
    @app.post("/auth")
    def auth(
        request: Request,
        expired: str | None = Query(default=None),
        username: str | None = Depends(requested_username),
    ) -> PlainTextResponse:
        """Mock login: sign a JWT with a valid key, or an expired key if ?expired is present.

        Over 10 requests/second from one IP get 429 Too Many Requests (RFC 6585).
        Only requests that are not rate limited are written to auth_logs.
        """
        client_ip = request.client.host if request.client else "unknown"
        if not rate_limiter.allow(client_ip):
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                "Too Many Requests",
                headers={"Retry-After": str(rate_limiter.retry_after_seconds)},
            )
        now = int(clock())
        record = ensure_key(db, expired=expired is not None, now=now)
        claims = {"sub": username or TOKEN_SUBJECT, "iat": now, "exp": record.exp}
        token = jwt.encode(
            claims,
            record.pem,
            algorithm="RS256",
            headers={"kid": str(record.kid)},
        )
        user_id = db.get_user_id(username) if username else None
        db.log_auth_request(client_ip, user_id)
        return PlainTextResponse(token)

    return app
