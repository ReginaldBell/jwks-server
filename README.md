# JWKS Server (Project 3: encryption, users, auth logs, rate limiting)

A small RESTful JWKS server written in Python (FastAPI + PyJWT + cryptography + argon2-cffi + SQLite).

| Endpoint | Behavior |
|---|---|
| `GET /.well-known/jwks.json` | Public keys of every unexpired key in the DB (RS256, with `kid`). |
| `POST /register` | Body `{"username": "...", "email": "..."}` (email optional). Generates a UUIDv4 password, stores its Argon2id hash, returns `201 {"password": "<uuid4>"}`. Duplicate username/email returns `409`; a bad body returns `422`. |
| `POST /auth` | Signs a JWT with an unexpired key from the DB and returns it as the response body. `?expired` (any value) uses an expired key and an expired `exp`. The username is read from a JSON body or HTTP Basic auth and used as `sub`; passwords are not checked (mocked login, as in Projects 1–2). Limited to **10 requests/second per client IP**: excess requests get `429 Too Many Requests` with `Retry-After: 1`. Each request that is not rate limited is logged to `auth_logs`. |

Other methods on these paths return `405`.

## Configuration: `NOT_MY_KEY`

The AES key comes from the `NOT_MY_KEY` environment variable. The server refuses to start without it.
Use a long random value, and never commit it:

    # PowerShell
    $env:NOT_MY_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
    # bash
    export NOT_MY_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"

The same value must be used on every start, or the stored keys cannot be decrypted (the server fails loudly instead of returning garbage).

## Database

File: `totally_not_my_privateKeys.db`, created in the current working directory at startup.

    CREATE TABLE IF NOT EXISTS keys(
        kid INTEGER PRIMARY KEY AUTOINCREMENT,
        key BLOB NOT NULL,      -- iv || AES-256-GCM ciphertext of the PKCS#1 PEM private key
        exp INTEGER NOT NULL
    )
    CREATE TABLE IF NOT EXISTS users(...)       -- exactly as given in the assignment
    CREATE TABLE IF NOT EXISTS auth_logs(...)   -- exactly as given in the assignment

### Part 1: private keys encrypted at rest

- `jwks_server/crypto.py`: AES-256-GCM. `NOT_MY_KEY` is hashed with SHA-256 to get a 32-byte key.
- A fresh random 12-byte IV is generated for **every** encryption. The IV is not secret, so it is stored as the first 12 bytes of the `key` blob, followed by the ciphertext. Encrypting the same key twice gives different ciphertext.
- The `keys` table keeps exactly the assignment's three columns (`kid`, `key`, `exp`). Gradebot reads the table with `SELECT *` into a fixed structure, so a separate `iv` column makes its encryption check fail.
- GCM authenticates the data, so a wrong `NOT_MY_KEY` or a tampered row raises an error instead of decrypting to garbage.
- Keys are decrypted only in memory, when signing a JWT or building the JWKS.
- A database left over from Project 2 is upgraded at startup: any key still stored as plaintext PEM is encrypted in place.

### Part 2: `POST /register`

- Password: `uuid.uuid4()`.
- Hash: Argon2id with the RFC 9106 "second recommended" parameters: time cost 3, memory 64 MiB, parallelism 4, 32-byte hash, 16-byte random salt per hash (`jwks_server/passwords.py`). The stored PHC string records the salt and parameters.

### Part 3: auth logging

Each logged `POST /auth` inserts `(request_ip, request_timestamp, user_id)` into `auth_logs`. `request_timestamp` defaults to the current time. `user_id` is the id of the user named in the request, or `NULL` if no username was given or the username is not registered. When a user is found, their `last_login` is also updated.

### Part 4: rate limiter (optional, implemented)

`jwks_server/ratelimit.py` is a sliding-window limiter. Each client IP may make 10 accepted requests in any 1-second window. Rejected requests are not counted, so a client that keeps to the limit is never blocked. Because Part 4 is implemented, only successful (non-429) requests are written to `auth_logs`.

### SQL injection

Every statement in `jwks_server/db.py` uses `?` placeholders with values passed separately. Tests store SQL text as a key and as a username, and check that it is never executed.

## Run

    pip install -r requirements.txt
    # set NOT_MY_KEY as shown above, then:
    python -m jwks_server.main        # serves on http://127.0.0.1:8080

## Test, coverage, lint

    python -m pytest                  # prints coverage (currently 99%)
    python -m ruff check . && python -m ruff format --check .

Tests do not need `NOT_MY_KEY`: they inject a test cipher and use cheap Argon2 settings for speed. The production settings are checked separately.

## Layout

    jwks_server/crypto.py     AES-GCM encryption of private keys, NOT_MY_KEY handling
    jwks_server/db.py         SQLite schema and parameterized queries (keys, users, auth_logs)
    jwks_server/keys.py       RSA key generation, PEM serialization, JWK conversion, DB seeding
    jwks_server/passwords.py  UUIDv4 password generation, Argon2id hasher settings
    jwks_server/ratelimit.py  sliding-window rate limiter
    jwks_server/app.py        FastAPI routes (/auth, /register, /.well-known/jwks.json)
    jwks_server/main.py       uvicorn entry point (port 8080)
    tests/                    test suite

## Screenshots

- Gradebot (test client) against this server: `screenshots/gradebot.png`
- Test suite with coverage: `screenshots/test_coverage.png`

Run Gradebot with: `gradebot project-3 --run "python -m jwks_server.main"` (with `NOT_MY_KEY` set in the same shell). Last run (see screenshot): 99.21%.

If Gradebot reports unexpected 500s, check that no old server is still listening on port 8080. Gradebot can leave the server it started running, and then later runs talk to that old process.
