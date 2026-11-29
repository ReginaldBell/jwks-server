"""Tests for AES-GCM encryption of private keys and reading NOT_MY_KEY."""

import pytest

from jwks_server.crypto import ENV_VAR, IV_BYTES, DecryptionError, KeyCipher


def test_round_trip(cipher):
    blob = cipher.encrypt(b"secret pem")
    assert b"secret pem" not in blob
    assert len(blob) == IV_BYTES + len(b"secret pem") + 16  # iv + ciphertext + GCM tag
    assert cipher.decrypt(blob) == b"secret pem"


def test_every_encryption_uses_a_fresh_iv(cipher):
    first = cipher.encrypt(b"same plaintext")
    second = cipher.encrypt(b"same plaintext")
    assert first[:IV_BYTES] != second[:IV_BYTES]  # different IVs ...
    assert first[IV_BYTES:] != second[IV_BYTES:]  # ... so different ciphertext for the same input


def test_wrong_key_cannot_decrypt(cipher):
    blob = cipher.encrypt(b"secret pem")
    with pytest.raises(DecryptionError, match=ENV_VAR):
        KeyCipher("a different secret").decrypt(blob)


@pytest.mark.parametrize("position", [0, IV_BYTES, -1])  # in the IV, ciphertext, tag
def test_tampered_data_is_rejected(cipher, position):
    blob = bytearray(cipher.encrypt(b"secret pem"))
    blob[position] ^= 1
    with pytest.raises(DecryptionError):
        cipher.decrypt(bytes(blob))


@pytest.mark.parametrize("blob", [b"", b"short", b"x" * IV_BYTES])
def test_truncated_data_is_rejected(cipher, blob):
    with pytest.raises(DecryptionError):
        cipher.decrypt(blob)


def test_str_and_bytes_secrets_derive_the_same_key():
    assert KeyCipher(b"abc").decrypt(KeyCipher("abc").encrypt(b"x")) == b"x"


def test_empty_secret_is_rejected():
    with pytest.raises(ValueError):
        KeyCipher("")


def test_from_env_reads_not_my_key():
    blob = KeyCipher.from_env({ENV_VAR: "env secret"}).encrypt(b"x")
    assert KeyCipher("env secret").decrypt(blob) == b"x"


@pytest.mark.parametrize("environ", [{}, {ENV_VAR: ""}])
def test_from_env_requires_not_my_key(environ):
    with pytest.raises(RuntimeError, match=ENV_VAR):
        KeyCipher.from_env(environ)
