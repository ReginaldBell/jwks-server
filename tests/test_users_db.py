"""Tests for the users and auth_logs tables and their storage methods."""

import sqlite3
from contextlib import closing

import pytest

from jwks_server.db import UserExistsError

from .conftest import count_rows, fetch_all


def _columns(db, table):
    # (cid, name, type, notnull, default, pk)
    with closing(sqlite3.connect(db.path)) as conn:
        return [(c[1], c[2], c[3], c[4], c[5]) for c in conn.execute(f"PRAGMA table_info({table})")]


def test_users_schema_matches_assignment(db):
    assert _columns(db, "users") == [
        ("id", "INTEGER", 0, None, 1),
        ("username", "TEXT", 1, None, 0),
        ("password_hash", "TEXT", 1, None, 0),
        ("email", "TEXT", 0, None, 0),
        ("date_registered", "TIMESTAMP", 0, "CURRENT_TIMESTAMP", 0),
        ("last_login", "TIMESTAMP", 0, None, 0),
    ]
    sql = fetch_all(db, "SELECT sql FROM sqlite_master WHERE name = 'users'")[0][0]
    assert "AUTOINCREMENT" in sql and "UNIQUE" in sql


def test_auth_logs_schema_matches_assignment(db):
    assert _columns(db, "auth_logs") == [
        ("id", "INTEGER", 0, None, 1),
        ("request_ip", "TEXT", 1, None, 0),
        ("request_timestamp", "TIMESTAMP", 0, "CURRENT_TIMESTAMP", 0),
        ("user_id", "INTEGER", 0, None, 0),
    ]
    with closing(sqlite3.connect(db.path)) as conn:
        fks = conn.execute("PRAGMA foreign_key_list(auth_logs)").fetchall()
    # (id, seq, table, from, to, ...)
    assert [(f[2], f[3], f[4]) for f in fks] == [("users", "user_id", "id")]


def test_create_user_stores_row_with_registration_date(db):
    user_id = db.create_user("alice", "hash", "alice@example.com")
    rows = fetch_all(
        db, "SELECT id, username, password_hash, email, date_registered, last_login FROM users"
    )
    assert rows[0][:4] == (user_id, "alice", "hash", "alice@example.com")
    assert rows[0][4] is not None  # filled by DEFAULT CURRENT_TIMESTAMP
    assert rows[0][5] is None  # never logged in yet
    assert db.get_user_id("alice") == user_id


def test_email_is_optional(db):
    db.create_user("a", "h", None)
    db.create_user("b", "h", None)  # several NULL emails do not violate UNIQUE
    assert count_rows(db, "users") == 2


@pytest.mark.parametrize("username, email", [("alice", "other@example.com"), ("bob", "a@x.io")])
def test_duplicate_username_or_email_is_rejected(db, username, email):
    db.create_user("alice", "h", "a@x.io")
    with pytest.raises(UserExistsError):
        db.create_user(username, "h", email)
    assert count_rows(db, "users") == 1


def test_get_user_id_unknown_user(db):
    assert db.get_user_id("nobody") is None


def test_sql_in_username_is_stored_as_data(db):
    payload = "x'); DROP TABLE users; --"
    user_id = db.create_user(payload, "h", None)
    assert db.get_user_id(payload) == user_id
    assert count_rows(db, "users") == 1


def test_log_auth_request_records_ip_time_and_user_and_updates_last_login(db):
    user_id = db.create_user("alice", "h", None)
    db.log_auth_request("10.0.0.1", user_id)
    ip, timestamp, logged_user = fetch_all(
        db, "SELECT request_ip, request_timestamp, user_id FROM auth_logs"
    )[0]
    assert (ip, logged_user) == ("10.0.0.1", user_id)
    assert timestamp is not None
    assert fetch_all(db, "SELECT last_login FROM users")[0][0] is not None


def test_log_auth_request_without_user(db):
    db.log_auth_request("10.0.0.1", None)
    assert fetch_all(db, "SELECT request_ip, user_id FROM auth_logs") == [("10.0.0.1", None)]


def test_foreign_key_is_enforced(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.log_auth_request("10.0.0.1", 999)
    assert count_rows(db, "auth_logs") == 0
