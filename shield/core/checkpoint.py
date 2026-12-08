"""Ed25519-signed checkpoints of the audit log, kept in a separate witness file (FR-14).

A checkpoint is one JSON line `{index, entry_hash, sig}` appended to the witness file,
where `sig` is Ed25519 over `canonical_json({"index": index, "entry_hash": entry_hash})`.
`write_checkpoint` first logs a CHECKPOINT event, then signs the head of the log, which is
that CHECKPOINT row itself, so each checkpoint also covers its own audit event.

The hash chain alone detects an edited row. Checked against the witness it also detects a
full rewrite (edit a row and recompute every later hash) at the first checkpoint at or
after the edited row, and truncation of the log below a checkpoint's index. It cannot see
rows appended after the last checkpoint and then deleted, and an attacker who holds the
private key can re-sign. Verification uses only the public key.

`shield seed` writes a genesis checkpoint (a CHECKPOINT event with reason GENESIS at
index 0, signed), so every seeded home has a witness and a missing or empty one is reported.

Key material is never logged or printed: errors name the problem, not the key.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from shield.core.audit_log import AuditLog, AuditWriteError
from shield.core.canonical import canonical_json
from shield.core.events import EventType

KEY_ENV = "SHIELD_WITNESS_KEY"
PRIVATE_KEY_FILE = "witness.key"
PUBLIC_KEY_FILE = "witness.pub"
WITNESS_FILE = "witness.jsonl"
ACTOR = "checkpoint"

GENESIS = "GENESIS"  # payload reason of the checkpoint `shield seed` writes at index 0


class CheckpointError(Exception):
    """A checkpoint could not be written (missing/invalid key, log or witness failure)."""


def private_key_path(home: Path) -> Path:
    """`SHIELD_WITNESS_KEY` if set (may be outside the data folder), else home/witness.key."""
    env = os.environ.get(KEY_ENV, "").strip()
    return Path(env) if env else Path(home) / PRIVATE_KEY_FILE


def _public_pem(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo)


def _load_private(path: Path) -> Ed25519PrivateKey:
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        raise CheckpointError(f"witness signing key not found (set {KEY_ENV} or reseed)") \
            from None
    except OSError as e:
        raise CheckpointError(f"witness signing key unreadable ({type(e).__name__})") from None
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except Exception:
        raise CheckpointError("witness signing key invalid") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise CheckpointError("witness signing key is not Ed25519")
    return key


def ensure_keypair(private_path: Path, public_path: Path) -> None:
    """Generate the pair if the private key does not exist; otherwise keep it. Either way
    (re)write the public key from the private key."""
    private_path, public_path = Path(private_path), Path(public_path)
    if private_path.exists():
        key = _load_private(private_path)
    else:
        key = Ed25519PrivateKey.generate()
        private_path.parent.mkdir(parents=True, exist_ok=True)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.write_bytes(_public_pem(key))


def checkpoint_message(index: int, entry_hash: str) -> bytes:
    return canonical_json({"index": index, "entry_hash": entry_hash})


class Signer:
    """Signs with the private key at `private_key_path`. The key is read at each signing,
    so a key removed while running fails the next checkpoint (closed)."""

    def __init__(self, private_key_path: Path) -> None:
        self._path = Path(private_key_path)

    def check(self) -> None:
        _load_private(self._path)

    def sign(self, message: bytes) -> str:
        return _load_private(self._path).sign(message).hex()


def write_checkpoint(log: AuditLog, signer: Signer, witness_path: Path, *,
                     policy_hash: str, payload: dict[str, Any] | None = None) -> None:
    """Log a CHECKPOINT event, then sign the head of the log (that CHECKPOINT row) and
    append `{index, entry_hash, sig}` to the witness file. A missing key raises
    CheckpointError before anything is logged."""
    signer.check()
    try:
        entry = log.append(EventType.CHECKPOINT, ACTOR, dict(payload or {}), policy_hash)
    except AuditWriteError as e:
        raise CheckpointError(f"checkpoint log write failed: {e}") from None
    sig = signer.sign(checkpoint_message(entry.index, entry.entry_hash))
    line = canonical_json({"index": entry.index, "entry_hash": entry.entry_hash, "sig": sig})
    try:
        with Path(witness_path).open("ab+") as f:
            # A torn earlier write (no trailing newline) must not swallow this line.
            f.seek(0, os.SEEK_END)
            if f.tell() > 0:
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":
                    f.seek(0, os.SEEK_END)
                    f.write(b"\n")
            f.seek(0, os.SEEK_END)
            f.write(line + b"\n")
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        raise CheckpointError(f"witness write failed ({type(e).__name__})") from None


@dataclass(frozen=True)
class Checkpointer:
    """The checkpoint writer wired into the executor and run_case."""
    log: AuditLog
    signer: Signer
    witness_path: Path
    policy_hash: str

    def write(self, payload: dict[str, Any]) -> None:
        write_checkpoint(self.log, self.signer, self.witness_path,
                         policy_hash=self.policy_hash, payload=payload)


# --- verification -------------------------------------------------------------------------

VerifyKind = Literal["OK", "BROKEN", "TRUNCATED", "WITNESS_MISSING", "WITNESS_INVALID",
                     "PUBLIC_KEY_MISSING", "PUBLIC_KEY_INVALID", "UNWITNESSED_CHECKPOINT"]


@dataclass(frozen=True)
class VerifyResult:
    kind: VerifyKind
    index: int | None = None
    entries: int = 0
    checkpoints: int = 0
    fingerprint: str | None = None  # SHA-256 of the raw public key, when one was loaded

    @property
    def ok(self) -> bool:
        return self.kind == "OK"

    def line(self) -> str:
        if self.kind == "OK":
            return f"OK ({self.entries} entries, {self.checkpoints} checkpoints)"
        if self.kind == "BROKEN":
            return f"BROKEN at {self.index}"
        if self.kind == "UNWITNESSED_CHECKPOINT":
            return f"UNWITNESSED CHECKPOINT at {self.index}"
        return self.kind.replace("_", " ")


def _load_public(path: Path) -> Ed25519PublicKey | None:
    """The public key (PEM or 32 raw bytes); None if invalid. Raises FileNotFoundError."""
    data = Path(path).read_bytes()
    try:
        key = serialization.load_pem_public_key(data)
        return key if isinstance(key, Ed25519PublicKey) else None
    except Exception:
        pass
    if len(data) == 32:
        try:
            return Ed25519PublicKey.from_public_bytes(data)
        except Exception:
            return None
    return None


def _read_witness(path: Path) -> list[tuple[int, str, str]] | None:
    """Parsed checkpoints, or None if any line is malformed or the indices are not strictly
    increasing (a duplicate or reordered line)."""
    out: list[tuple[int, str, str]] = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        try:
            d = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(d, dict):
            return None
        idx, eh, sig = d.get("index"), d.get("entry_hash"), d.get("sig")
        if (not isinstance(idx, int) or isinstance(idx, bool) or idx < 0
                or not isinstance(eh, str) or not isinstance(sig, str)):
            return None
        if out and idx <= out[-1][0]:
            return None
        out.append((idx, eh, sig))
    return out


def verify_with_witness(log: AuditLog, witness_path: Path,
                        public_key_path: Path) -> VerifyResult:
    """Check the hash chain, then the witness against the log and core.db state.

    Only ever run on a seeded home, which `shield seed` gives a signed genesis checkpoint
    at index 0, so a witness is always required. In order of precedence:
    BROKEN(i): the smallest of the chain's first bad index and the index of any checkpoint
      whose signature is bad or whose entry_hash differs from the log row at that index.
      A chain break is reported before any witness or key problem.
    WITNESS_INVALID / WITNESS_MISSING / PUBLIC_KEY_*: a malformed witness (bad line, or
      indices not strictly increasing); no (or an empty) witness, whatever the log holds;
      no usable public key.
    TRUNCATED: a checkpoint's index is past the end of the log.
    UNWITNESSED_CHECKPOINT(i): a CHECKPOINT log row with no validly signed witness line.
    """
    entries = log.entries()
    n = len(entries)
    chain_bad = log.verify_chain()
    witness_path = Path(witness_path)
    cps = _read_witness(witness_path) if witness_path.is_file() else []

    def broken_or(kind: VerifyKind) -> VerifyResult:
        if chain_bad is not None:
            return VerifyResult("BROKEN", chain_bad, n, len(cps or []))
        return VerifyResult(kind, None, n, len(cps or []))

    if cps is None:
        return broken_or("WITNESS_INVALID")
    if not cps:
        return broken_or("WITNESS_MISSING")
    try:
        pub = _load_public(public_key_path)
    except FileNotFoundError:
        return broken_or("PUBLIC_KEY_MISSING")
    except OSError:
        return broken_or("PUBLIC_KEY_INVALID")
    if pub is None:
        return broken_or("PUBLIC_KEY_INVALID")
    fp = hashlib.sha256(pub.public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)).hexdigest()

    def result(kind: VerifyKind, index: int | None = None) -> VerifyResult:
        return VerifyResult(kind, index, n, len(cps or []), fp)

    by_idx = {e.index: e.entry_hash for e in entries}
    broken = [chain_bad] if chain_bad is not None else []
    truncated = False
    witnessed: set[int] = set()
    for idx, eh, sig in cps:
        try:
            pub.verify(bytes.fromhex(sig), checkpoint_message(idx, eh))
        except (InvalidSignature, ValueError):
            broken.append(idx)
            continue
        if idx >= n or idx not in by_idx:
            truncated = True
        elif by_idx[idx] != eh:
            broken.append(idx)
        else:
            witnessed.add(idx)
    if broken:
        return result("BROKEN", min(broken))
    if truncated:
        return result("TRUNCATED")
    cp_rows = [e for e in entries if e.event_type == EventType.CHECKPOINT.value]
    unwitnessed = [e.index for e in cp_rows if e.index not in witnessed]
    if unwitnessed:
        return result("UNWITNESSED_CHECKPOINT", min(unwitnessed))
    return result("OK")
