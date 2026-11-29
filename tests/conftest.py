"""Shared fixtures: every test gets its own throwaway SQLite file and a test AES key."""

import sqlite3
import time
from contextlib import closing

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

from jwks_server.app import create_app
from jwks_server.crypto import KeyCipher
from jwks_server.db import Database
from jwks_server.ratelimit import RateLimiter

TEST_SECRET = "test-only-secret-not-used-anywhere-real"


class FakeClock:
    """Controllable replacement for time.time / time.monotonic so tests can move time."""

    def __init__(self, start: float | None = None) -> None:
        # Start at the real time so PyJWT (which checks exp against the real clock) agrees.
        self.now = time.time() if start is None else start

    def __call__(self) -> float:
        """Return the current fake time in seconds."""
        return self.now


@pytest.fixture
def cipher() -> KeyCipher:
    """AES cipher built from a fixed test secret."""
    return KeyCipher(TEST_SECRET)


@pytest.fixture
def db(tmp_path, cipher: KeyCipher) -> Database:
    """A fresh, empty database in a temp directory."""
    return Database(tmp_path / "keys.db", cipher)


@pytest.fixture
def clock() -> FakeClock:
    """A controllable wall clock starting at the real current time."""
    return FakeClock()


@pytest.fixture
def limiter_clock() -> FakeClock:
    """A controllable monotonic clock for the rate limiter (starts frozen at 0)."""
    return FakeClock(start=0.0)


@pytest.fixture
def fast_hasher() -> PasswordHasher:
    """Cheap Argon2 settings so the suite stays fast; production settings are tested separately."""
    return PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)


@pytest.fixture
def client(db, clock, limiter_clock, fast_hasher) -> TestClient:
    """HTTP test client for an app wired to the temp DB, fake clocks and a fast hasher."""
    limiter = RateLimiter(10, 1.0, clock=limiter_clock)
    return TestClient(create_app(db, clock, limiter, fast_hasher))


def count_rows(db: Database, table: str = "keys") -> int:
    """Number of rows in a table, read through a separate connection."""
    assert table in {"keys", "users", "auth_logs"}  # table names cannot be bound as `?`
    with closing(sqlite3.connect(db.path)) as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def fetch_all(db: Database, sql: str, params: tuple = ()) -> list[tuple]:
    """Run a read-only query against the DB file through a separate connection."""
    with closing(sqlite3.connect(db.path)) as conn:
        return conn.execute(sql, params).fetchall()
