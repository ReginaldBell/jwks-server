"""SQLite storage: AES-encrypted private keys, registered users and auth logs.

Every statement uses `?` placeholders and passes values separately, so nothing
that reaches the database is ever spliced into SQL text (no SQL injection).
"""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from .crypto import KeyCipher

DB_FILENAME = "totally_not_my_privateKeys.db"

# `key` holds iv || AES-GCM ciphertext of the PEM private key (see crypto.py).
KEYS_SCHEMA = """
CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    exp INTEGER NOT NULL
)
"""

PLAINTEXT_PEM_PREFIX = b"-----BEGIN"  # how an unencrypted Project 2 key starts

USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE,
    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
)
"""

AUTH_LOGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS auth_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ip TEXT NOT NULL,
    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    user_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
)
"""

# Fixed statements (no string building); values are bound to the `?` at run time.
SELECT_VALID = "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY exp DESC LIMIT 1"
SELECT_EXPIRED = "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY exp DESC LIMIT 1"
SELECT_UNEXPIRED = "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid"


@dataclass(frozen=True)
class StoredKey:
    """One key row, decrypted: key ID, PEM-encoded private key, expiry (unix seconds)."""

    kid: int
    pem: bytes
    exp: int


class UserExistsError(Exception):
    """The username or email is already registered."""


class Database:
    """Thin wrapper over the SQLite file.

    Private keys are encrypted with `cipher` on the way in and decrypted on the
    way out, so plaintext keys exist only in memory. A short-lived connection is
    opened per call: SQLite connections cannot be shared across threads by
    default, and FastAPI runs sync routes in a thread pool.
    """

    def __init__(self, path: str | Path = DB_FILENAME, cipher: KeyCipher | None = None) -> None:
        """Open (creating if needed) the file at `path`; the cipher defaults to NOT_MY_KEY."""
        self.path = str(path)
        self.cipher = cipher or KeyCipher.from_env()
        with self._connect() as conn:
            conn.execute(KEYS_SCHEMA)
            conn.execute(USERS_SCHEMA)
            conn.execute(AUTH_LOGS_SCHEMA)
            self._encrypt_legacy_keys(conn)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a connection, commit on success, roll back on error, always close."""
        with closing(sqlite3.connect(self.path)) as conn:
            conn.execute("PRAGMA foreign_keys = ON")  # SQLite leaves this off by default
            with conn:  # transaction: commit / rollback
                yield conn

    def _encrypt_legacy_keys(self, conn: sqlite3.Connection) -> None:
        """Upgrade a Project 2 database: encrypt any key still stored as plaintext PEM."""
        for kid, key in conn.execute("SELECT kid, key FROM keys").fetchall():
            if bytes(key).startswith(PLAINTEXT_PEM_PREFIX):
                encrypted = self.cipher.encrypt(bytes(key))
                conn.execute("UPDATE keys SET key = ? WHERE kid = ?", (encrypted, kid))

    def _decrypt_row(self, row: tuple) -> StoredKey:
        kid, encrypted, exp = row
        return StoredKey(kid, self.cipher.decrypt(bytes(encrypted)), exp)

    # --- keys -------------------------------------------------------------

    def insert_key(self, pem: bytes, exp: int) -> int:
        """Encrypt and store a PEM private key that expires at `exp`; returns its new kid."""
        encrypted = self.cipher.encrypt(pem)
        with self._connect() as conn:
            cursor = conn.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (encrypted, exp))
            return int(cursor.lastrowid)

    def get_key(self, *, expired: bool, now: int) -> StoredKey | None:
        """Newest-expiring key that is expired (exp <= now) or still valid (exp > now)."""
        query = SELECT_EXPIRED if expired else SELECT_VALID
        with self._connect() as conn:
            row = conn.execute(query, (now,)).fetchone()
        return self._decrypt_row(row) if row else None

    def get_unexpired_keys(self, now: int) -> list[StoredKey]:
        """All keys whose expiry is still in the future, oldest kid first."""
        with self._connect() as conn:
            rows = conn.execute(SELECT_UNEXPIRED, (now,)).fetchall()
        return [self._decrypt_row(row) for row in rows]

    # --- users ------------------------------------------------------------

    def create_user(self, username: str, password_hash: str, email: str | None) -> int:
        """Insert a user; returns the new id. Raises UserExistsError on a duplicate."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
                    (username, password_hash, email),
                )
                return int(cursor.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise UserExistsError("username or email is already registered") from exc

    def get_user_id(self, username: str) -> int | None:
        """The id of the user with this username, or None if there is none."""
        with self._connect() as conn:
            row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        return row[0] if row else None

    # --- auth logs --------------------------------------------------------

    def log_auth_request(self, request_ip: str, user_id: int | None) -> int:
        """Record an auth request (timestamp defaults to now); updates the user's last_login."""
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)",
                (request_ip, user_id),
            )
            if user_id is not None:
                conn.execute(
                    "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (user_id,)
                )
            return int(cursor.lastrowid)
