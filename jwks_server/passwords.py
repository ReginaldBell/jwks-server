"""Password generation (UUIDv4) and hashing (Argon2id)."""

import uuid

from argon2 import PasswordHasher, Type

# Argon2id parameters from RFC 9106 section 4, "second recommended option",
# for environments that cannot spare 2 GiB of memory per hash.
TIME_COST = 3  # passes over memory
MEMORY_COST_KIB = 64 * 1024  # 64 MiB
PARALLELISM = 4  # lanes
HASH_LEN = 32  # 256-bit derived key
SALT_LEN = 16  # 128-bit random salt, generated fresh for every hash


def make_password_hasher() -> PasswordHasher:
    """Argon2id hasher with the parameters above.

    The output is a PHC string ($argon2id$v=19$m=...,t=...,p=...$salt$hash) that
    records the salt and parameters, so it can be verified later on its own.
    """
    return PasswordHasher(
        time_cost=TIME_COST,
        memory_cost=MEMORY_COST_KIB,
        parallelism=PARALLELISM,
        hash_len=HASH_LEN,
        salt_len=SALT_LEN,
        type=Type.ID,
    )


def generate_password() -> str:
    """A new random password: a UUIDv4 string (122 random bits)."""
    return str(uuid.uuid4())
