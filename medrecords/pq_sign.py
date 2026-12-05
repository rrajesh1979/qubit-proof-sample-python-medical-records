"""Hybrid post-quantum signatures, added by qubit-proof.

Drop-in replacements for pyca/cryptography RSA and ECDSA signatures:

    private_key.sign(data, *args)              ->  pq_sign(private_key, data, *args)
    public_key.verify(signature, data, *args)  ->  pq_verify(public_key, signature, data, *args)

The arguments are the ones the code passed before (padding and hash for RSA,
ec.ECDSA(...) for elliptic curves). New signatures carry both the current signature and
an ML-DSA-65 signature (FIPS 204) bound to the classical key; both must verify. During rollout, verifiers still
accept signatures made the old way, so ship verifiers first. pq_verify raises
cryptography.exceptions.InvalidSignature on failure, like the call it replaces.

Merging this changes nothing until keys are configured: without PQ_SIGN_SECRET,
signatures are made the old way, byte for byte (with a one-time warning). Add the keys to
turn the hybrid path on.

Configuration:
  PQ_SIGN_SECRET               base64 ML-DSA-65 secret key, the 32-byte seed (signers)
  PQ_SIGN_PUBLIC               base64 ML-DSA-65 public key (verifiers)
  PQ_SIGN_MODE=hybrid          require the hybrid path; fail instead of signing the old way
  PQ_SIGN_MODE=classical       rollback: sign the old way only, no redeploy needed
  PQ_SIGN_ACCEPT_LEGACY=false  end of rollout: reject signatures without ML-DSA

Create a key pair once with generate_pq_sign_key_pair() and store it in your secret manager.
The hybrid path needs a cryptography release with ML-DSA support; tested with 51.0.1.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import struct
from typing import Any, Dict, Optional, Set

from cryptography.exceptions import InvalidSignature

# Wire format v1: docs/wire-format.md
MAGIC = b"QPSG\x01"
CONTEXT = b"qubit-proof/sign/v1"
SEED_BYTES = 32

_log = logging.getLogger("qubitproof.sign")
_override: Dict[str, Optional[bytes]] = {}
_warned: Set[str] = set()


def set_pq_sign_keys(public_key: Optional[bytes] = None, secret_key: Optional[bytes] = None) -> None:
    """For tests and key rotation tooling. Call with no arguments to go back to the
    environment variables."""
    _override.clear()
    if public_key is not None:
        _override["public"] = bytes(public_key)
    if secret_key is not None:
        _override["secret"] = bytes(secret_key)


def generate_pq_sign_key_pair() -> Dict[str, str]:
    """PQ_SIGN_SECRET is the 32-byte ML-DSA-65 seed; PQ_SIGN_PUBLIC the 1952-byte public key."""
    from cryptography.hazmat.primitives.asymmetric import mldsa

    seed = os.urandom(SEED_BYTES)
    public = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    return {"public_key": base64.b64encode(public).decode("ascii"), "secret_key": base64.b64encode(seed).decode("ascii")}


def _find_pq_key(kind: str) -> Optional[bytes]:
    if kind in _override:
        return _override[kind]
    env = os.environ.get("PQ_SIGN_PUBLIC" if kind == "public" else "PQ_SIGN_SECRET")
    return base64.b64decode(env, validate=True) if env else None


def _warn_once(message: str) -> None:
    if message not in _warned:
        _warned.add(message)
        _log.warning(message)


def context_for(public_key: Any) -> bytes:
    """ML-DSA context: the label plus SHA-256 of the classical public key's SubjectPublicKeyInfo (DER),
    so an ML-DSA signature made alongside one classical key doesn't verify alongside another."""
    from cryptography.hazmat.primitives import serialization

    spki = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return CONTEXT + hashlib.sha256(spki).digest()


def is_hybrid_signature(signature: bytes) -> bool:
    return len(signature) > len(MAGIC) + 2 and bytes(signature[: len(MAGIC)]) == MAGIC


def pq_sign(private_key: Any, data: bytes, *args: Any, **kwargs: Any) -> bytes:
    """Same arguments as private_key.sign(data, ...)."""
    classical = private_key.sign(data, *args, **kwargs)
    mode = os.environ.get("PQ_SIGN_MODE")
    if mode == "classical":
        return classical
    seed = _find_pq_key("secret")
    if not seed:
        if mode == "hybrid":
            raise RuntimeError("Missing PQ_SIGN_SECRET")
        _warn_once("PQ_SIGN_SECRET is not set, so signatures are made the old way. Set it to add ML-DSA-65.")
        return classical

    from cryptography.hazmat.primitives.asymmetric import mldsa

    if len(seed) != SEED_BYTES:
        raise ValueError("PQ_SIGN_SECRET must be a 32-byte ML-DSA-65 seed")
    if len(classical) > 0xFFFF:
        raise ValueError("Classical signature is too long for the hybrid format")
    pq = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).sign(bytes(data), context_for(private_key.public_key()))
    return MAGIC + struct.pack(">H", len(classical)) + classical + pq


def pq_verify(public_key: Any, signature: bytes, data: bytes, *args: Any, **kwargs: Any) -> None:
    """Same arguments as public_key.verify(signature, data, ...). Returns None or raises
    InvalidSignature."""
    if not is_hybrid_signature(signature):
        if os.environ.get("PQ_SIGN_ACCEPT_LEGACY") == "false":
            raise InvalidSignature("Signatures without ML-DSA-65 are no longer accepted")
        public_key.verify(signature, data, *args, **kwargs)
        return
    buf = bytes(signature)
    start = len(MAGIC) + 2
    (length,) = struct.unpack(">H", buf[len(MAGIC) : start])
    if start + length >= len(buf):
        raise InvalidSignature("Malformed hybrid signature")
    classical = buf[start : start + length]
    pq = buf[start + length :]
    public_key.verify(classical, data, *args, **kwargs)
    pq_public = _find_pq_key("public")
    if not pq_public:
        # Without the ML-DSA key only the old signature can be checked: the same assurance as
        # accepting legacy signatures, so it is allowed only while that is.
        if os.environ.get("PQ_SIGN_ACCEPT_LEGACY") == "false":
            raise InvalidSignature("PQ_SIGN_PUBLIC is not set, so the ML-DSA-65 part can't be checked")
        _warn_once("PQ_SIGN_PUBLIC is not set, so only the classical part of hybrid signatures is checked.")
        return

    from cryptography.hazmat.primitives.asymmetric import mldsa

    mldsa.MLDSA65PublicKey.from_public_bytes(pq_public).verify(pq, bytes(data), context_for(public_key))
