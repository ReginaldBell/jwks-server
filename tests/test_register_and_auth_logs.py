"""Tests for POST /register, auth request logging and rate limiting on POST /auth."""

import base64
import uuid

import jwt
from argon2 import PasswordHasher

from jwks_server.app import _basic_auth_username

from .conftest import count_rows, fetch_all

# --- /register ----------------------------------------------------------------


def test_register_returns_uuid4_password_and_stores_argon2_hash(db, client):
    resp = client.post("/register", json={"username": "alice", "email": "alice@example.com"})
    assert resp.status_code == 201
    password = resp.json()["password"]
    assert uuid.UUID(password).version == 4

    username, password_hash, email = fetch_all(
        db, "SELECT username, password_hash, email FROM users"
    )[0]
    assert (username, email) == ("alice", "alice@example.com")
    assert password_hash.startswith("$argon2id$")
    assert password not in password_hash  # only the hash is stored
    assert PasswordHasher().verify(password_hash, password)


def test_register_without_email(db, client):
    resp = client.post("/register", json={"username": "bob"})
    assert resp.status_code == 201
    assert fetch_all(db, "SELECT email FROM users") == [(None,)]


def test_register_uses_production_hasher_by_default(db, clock):
    from fastapi.testclient import TestClient

    from jwks_server.app import create_app

    client = TestClient(create_app(db, clock))
    client.post("/register", json={"username": "carol"})
    assert fetch_all(db, "SELECT password_hash FROM users")[0][0].startswith(
        "$argon2id$v=19$m=65536,t=3,p=4$"
    )


def test_register_duplicate_returns_409(db, client):
    assert (
        client.post("/register", json={"username": "alice", "email": "a@x.io"}).status_code == 201
    )
    assert client.post("/register", json={"username": "alice"}).status_code == 409
    assert client.post("/register", json={"username": "zed", "email": "a@x.io"}).status_code == 409
    assert count_rows(db, "users") == 1


def test_register_rejects_bad_bodies(db, client):
    assert client.post("/register", json={"email": "a@x.io"}).status_code == 422
    assert client.post("/register", json={"username": ""}).status_code == 422
    assert client.post("/register", content=b"not json").status_code == 422
    assert client.get("/register").status_code == 405
    assert count_rows(db, "users") == 0


# --- auth logging ---------------------------------------------------------------


def _register(client, username="alice") -> str:
    return client.post("/register", json={"username": username, "email": None}).json()["password"]


def test_auth_with_json_body_is_logged_with_user_id(db, client):
    password = _register(client)
    resp = client.post("/auth", json={"username": "alice", "password": password})
    assert resp.status_code == 200
    assert jwt.decode(resp.text, options={"verify_signature": False})["sub"] == "alice"
    user_id = db.get_user_id("alice")
    assert fetch_all(db, "SELECT request_ip, user_id FROM auth_logs") == [("testclient", user_id)]
    assert fetch_all(db, "SELECT last_login FROM users")[0][0] is not None


def test_auth_with_basic_auth_is_logged_with_user_id(db, client):
    password = _register(client)
    assert client.post("/auth", auth=("alice", password)).status_code == 200
    assert fetch_all(db, "SELECT user_id FROM auth_logs") == [(db.get_user_id("alice"),)]


def test_auth_for_unknown_or_missing_user_is_logged_without_user(db, client):
    client.post("/auth", json={"username": "ghost", "password": "x"})
    client.post("/auth")
    client.post("/auth", content=b"{not json", headers={"content-type": "application/json"})
    assert fetch_all(db, "SELECT user_id FROM auth_logs") == [(None,), (None,), (None,)]


def test_every_successful_auth_request_gets_its_own_row(db, client):
    _register(client)
    for _ in range(3):
        client.post("/auth", json={"username": "alice"})
    client.post("/auth?expired", json={"username": "alice"})
    assert count_rows(db, "auth_logs") == 4


def test_basic_auth_header_parsing():
    def header(raw: bytes) -> str:
        return "Basic " + base64.b64encode(raw).decode()

    assert _basic_auth_username(header(b"alice:pw")) == "alice"
    assert _basic_auth_username(header(b"alice")) == "alice"
    assert _basic_auth_username(header(b":pw")) is None
    assert _basic_auth_username(header(b"\xff\xfe:pw")) is None  # not UTF-8
    assert _basic_auth_username("Basic !!!notbase64") is None
    assert _basic_auth_username("Bearer abc") is None
    assert _basic_auth_username("Basic") is None
    assert _basic_auth_username(None) is None


# --- rate limiting --------------------------------------------------------------


def test_auth_is_limited_to_10_requests_per_second(db, client):
    statuses = [client.post("/auth").status_code for _ in range(12)]
    assert statuses == [200] * 10 + [429] * 2


def test_429_response_has_retry_after_and_is_not_logged(db, client):
    for _ in range(10):
        client.post("/auth")
    resp = client.post("/auth")
    assert resp.status_code == 429
    assert resp.headers["Retry-After"] == "1"
    assert count_rows(db, "auth_logs") == 10  # only successful requests are logged


def test_requests_succeed_again_after_the_window(db, client, limiter_clock):
    for _ in range(10):
        client.post("/auth")
    assert client.post("/auth").status_code == 429
    limiter_clock.now += 1.0
    assert client.post("/auth").status_code == 200
    assert count_rows(db, "auth_logs") == 11


def test_rate_limit_applies_only_to_auth(client):
    for _ in range(10):
        client.post("/auth")
    assert client.post("/auth").status_code == 429
    assert client.get("/.well-known/jwks.json").status_code == 200
    assert client.post("/register", json={"username": "dave"}).status_code == 201
