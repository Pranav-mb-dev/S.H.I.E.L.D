"""Approver PIN hashing (demo-level approver check; FR-80).

A stored PIN is one self-describing string:

    pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>

PBKDF2-HMAC-SHA256, a random 16-byte salt and a 32-byte derived key. Only this string is
kept (in policy.yaml); the PIN itself is never stored or logged. `verify_pin` compares in
constant time and returns False, never raises, on any malformed input.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os

ALGORITHM = "pbkdf2_sha256"
ITERATIONS = 50_000
SALT_BYTES = 16
DKLEN = 32
MIN_ITERATIONS = 10_000
MAX_ITERATIONS = 10_000_000
MIN_SALT_BYTES = 8


def _derive(pin: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, iterations, DKLEN)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def hash_pin(pin: str, *, salt: bytes | None = None, iterations: int = ITERATIONS) -> str:
    """Return the stored form of `pin` (a fresh random salt unless one is given)."""
    if not isinstance(pin, str) or not pin:
        raise ValueError("PIN must be a non-empty string")
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError(f"iterations must be in [{MIN_ITERATIONS}, {MAX_ITERATIONS}]")
    salt = os.urandom(SALT_BYTES) if salt is None else bytes(salt)
    if len(salt) < MIN_SALT_BYTES:
        raise ValueError(f"salt must be at least {MIN_SALT_BYTES} bytes")
    return f"{ALGORITHM}${iterations}${_b64(salt)}${_b64(_derive(pin, salt, iterations))}"


def parse_stored(stored: object) -> tuple[int, bytes, bytes] | None:
    """(iterations, salt, hash) of a well-formed stored string, else None. Never raises."""
    if not isinstance(stored, str):
        return None
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != ALGORITHM:
        return None
    it_s, salt_s, hash_s = parts[1:]
    if not it_s.isascii() or not it_s.isdigit():
        return None
    iterations = int(it_s)
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        return None
    try:
        salt = base64.b64decode(salt_s, validate=True)
        digest = base64.b64decode(hash_s, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(salt) < MIN_SALT_BYTES or len(digest) != DKLEN:
        return None
    return iterations, salt, digest


def is_well_formed(stored: object) -> bool:
    return parse_stored(stored) is not None


def verify_pin(pin: str, stored: str) -> bool:
    """True only if `pin` matches `stored`. Malformed input of either kind gives False."""
    try:
        parsed = parse_stored(stored)
        if parsed is None or not isinstance(pin, str) or not pin:
            return False
        iterations, salt, digest = parsed
        return hmac.compare_digest(_derive(pin, salt, iterations), digest)
    except Exception:  # fail closed, never raise
        return False
