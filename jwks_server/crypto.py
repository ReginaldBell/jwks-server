"""AES-256-GCM encryption of private keys at rest.

The AES key comes from the NOT_MY_KEY environment variable and is never written
to disk or logged. Each encryption uses a fresh random 96-bit IV (nonce). The IV
is not secret, so it is stored with the ciphertext as its first 12 bytes
(iv || ciphertext). This keeps the keys table at exactly the kid/key/exp columns
the assignment and Gradebot expect.
GCM also authenticates the data, so a tampered row or a wrong key fails loudly
instead of producing garbage.
"""

import hashlib
import os
from collections.abc import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENV_VAR = "NOT_MY_KEY"
IV_BYTES = 12  # 96-bit nonce: the size AES-GCM is designed for


class DecryptionError(Exception):
    """Stored data could not be decrypted (wrong NOT_MY_KEY or tampered row)."""


class KeyCipher:
    """Encrypts and decrypts byte strings with AES-256-GCM."""

    def __init__(self, secret: str | bytes) -> None:
        """Build a cipher from `secret`.

        NOT_MY_KEY can be any length, so it is hashed with SHA-256 to get exactly
        the 32 bytes AES-256 needs. SHA-256 is not a password-stretching function:
        NOT_MY_KEY should be a long random value, not a memorable password.
        """
        if not secret:
            raise ValueError("the AES secret must not be empty")
        raw = secret.encode("utf-8") if isinstance(secret, str) else secret
        self._aesgcm = AESGCM(hashlib.sha256(raw).digest())

    @classmethod
    def from_env(cls, environ: Mapping[str, str] = os.environ) -> "KeyCipher":
        """Build a cipher from the NOT_MY_KEY environment variable."""
        secret = environ.get(ENV_VAR)
        if not secret:
            raise RuntimeError(
                f"The {ENV_VAR} environment variable is not set. Set it to a long random "
                "secret before starting the server; it is used to encrypt private keys."
            )
        return cls(secret)

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt `plaintext`; returns iv || ciphertext. A new IV is drawn every call."""
        iv = os.urandom(IV_BYTES)
        return iv + self._aesgcm.encrypt(iv, plaintext, None)

    def decrypt(self, blob: bytes) -> bytes:
        """Inverse of encrypt. Raises DecryptionError if the key or data is wrong."""
        iv, ciphertext = blob[:IV_BYTES], blob[IV_BYTES:]
        try:
            return self._aesgcm.decrypt(iv, ciphertext, None)
        except (InvalidTag, ValueError) as exc:  # ValueError: blob too short for an IV
            raise DecryptionError(
                f"could not decrypt stored data: is {ENV_VAR} the same value that encrypted it?"
            ) from exc
