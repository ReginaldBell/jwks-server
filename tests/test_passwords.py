"""Tests for UUIDv4 password generation and the Argon2id hasher settings."""

import uuid

from argon2 import Type
from argon2.exceptions import VerifyMismatchError

from jwks_server import passwords
from jwks_server.passwords import generate_password, make_password_hasher


def test_generated_password_is_uuid4():
    password = generate_password()
    assert uuid.UUID(password).version == 4
    assert generate_password() != password


def test_hasher_uses_chosen_argon2id_parameters():
    hasher = make_password_hasher()
    assert hasher.type is Type.ID
    assert hasher.time_cost == passwords.TIME_COST == 3
    assert hasher.memory_cost == passwords.MEMORY_COST_KIB == 65536
    assert hasher.parallelism == passwords.PARALLELISM == 4
    assert hasher.hash_len == passwords.HASH_LEN == 32
    assert hasher.salt_len == passwords.SALT_LEN == 16


def test_hash_is_salted_and_verifies():
    hasher = make_password_hasher()
    password = generate_password()
    first, second = hasher.hash(password), hasher.hash(password)
    assert first.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert first != second  # random salt per hash
    assert hasher.verify(first, password)
    try:
        hasher.verify(first, "wrong password")
    except VerifyMismatchError:
        pass
    else:  # pragma: no cover - only reached if verification is broken
        raise AssertionError("wrong password verified")
