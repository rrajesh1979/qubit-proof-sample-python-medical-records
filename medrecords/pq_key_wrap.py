"""Hybrid post-quantum key wrapping, added by qubit-proof.

Drop-in replacements for pyca/cryptography RSA key wrapping:

    public_key.encrypt(plaintext, padding)    ->  pq_encrypt(public_key, plaintext, padding)
    private_key.decrypt(ciphertext, padding)  ->  pq_decrypt(private_key, ciphertext, padding)

New values use ML-KEM-768 + X25519 (FIPS 203 hybrid) with AES-256-GCM, in the qubit-proof
wire format v1 shared by every language, bound to the RSA key passed in. Values wrapped
earlier with RSA still open, so stored data keeps working during the rollout.

Merging this changes nothing until keys are configured: without PQ_KEY_WRAP_PUBLIC, new
values are still wrapped with RSA, exactly as before (with a one-time warning). Add the
keys to turn the hybrid path on.

Configuration:
  PQ_KEY_WRAP_PUBLIC    base64 ML-KEM-768+X25519 public key (writers)
  PQ_KEY_WRAP_SECRET    base64 ML-KEM-768+X25519 secret key (readers)
  KEY_WRAP_MODE=hybrid  require the hybrid path; fail instead of falling back to RSA
  KEY_WRAP_MODE=rsa     rollback: new values are wrapped with RSA again, no redeploy needed

Create a key pair once with generate_pq_key_pair() and store it in your secret manager.
The hybrid path needs a cryptography release with ML-KEM support; tested with 51.0.1.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from typing import Any, Dict, Optional

# Wire format v1: docs/wire-format.md
HEADER = b"QPKW\x01"
INFO = b"qubit-proof/key-wrap/v1"
EK_BYTES = 1184
SEED_BYTES = 64
X_BYTES = 32
KEM_CT_BYTES = 1088
IV_BYTES = 12
TAG_BYTES = 16
MIN_WRAPPED = len(HEADER) + KEM_CT_BYTES + X_BYTES + IV_BYTES + TAG_BYTES

_log = logging.getLogger("qubitproof.key_wrap")
_override: Dict[str, Optional[bytes]] = {}
_warned = False


def set_pq_key_wrap_keys(public_key: Optional[bytes] = None, secret_key: Optional[bytes] = None) -> None:
    """For tests and key rotation tooling. Keys use the encodings in docs/wire-format.md.
    Call with no arguments to go back to the environment variables."""
    _override.clear()
    if public_key is not None:
        _override["public"] = bytes(public_key)
    if secret_key is not None:
        _override["secret"] = bytes(secret_key)


def generate_pq_key_pair() -> Dict[str, str]:
    """Creates a key pair: store the secret in your secret manager, give the public key to writers."""
    secret = os.urandom(SEED_BYTES + X_BYTES)
    return {
        "public_key": base64.b64encode(public_key_from_secret(secret)).decode("ascii"),
        "secret_key": base64.b64encode(secret).decode("ascii"),
    }


def public_key_from_secret(secret: bytes) -> bytes:
    """Derives PQ_KEY_WRAP_PUBLIC from PQ_KEY_WRAP_SECRET."""
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    if len(secret) != SEED_BYTES + X_BYTES:
        raise ValueError("PQ_KEY_WRAP_SECRET must be 96 bytes")
    ek = mlkem.MLKEM768PrivateKey.from_seed_bytes(secret[:SEED_BYTES]).public_key().public_bytes_raw()
    xpk = x25519.X25519PrivateKey.from_private_bytes(secret[SEED_BYTES:]).public_key().public_bytes_raw()
    return ek + xpk


def _find_pq_key(kind: str) -> Optional[bytes]:
    if kind in _override:
        return _override[kind]
    env = os.environ.get("PQ_KEY_WRAP_PUBLIC" if kind == "public" else "PQ_KEY_WRAP_SECRET")
    return base64.b64decode(env, validate=True) if env else None


def _pq_key(kind: str) -> bytes:
    key = _find_pq_key(kind)
    if not key:
        raise RuntimeError("Missing " + ("PQ_KEY_WRAP_PUBLIC" if kind == "public" else "PQ_KEY_WRAP_SECRET"))
    return key


def key_id(rsa_public_key: Any) -> bytes:
    """SHA-256 of the RSA public key's SubjectPublicKeyInfo (DER): binds a hybrid value to the RSA key the
    caller passed, so code holding several RSA keys keeps them separate."""
    from cryptography.hazmat.primitives import serialization

    spki = rsa_public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).digest()


def _kek(ss_m: bytes, ss_x: bytes, kid: bytes, ct_m: bytes, epk: bytes, xpk: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    if ss_x == bytes(len(ss_x)):
        raise ValueError("Invalid X25519 public key")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"", info=INFO + kid + ct_m + epk + xpk).derive(ss_m + ss_x)


def is_hybrid_wrapped(value: bytes) -> bool:
    return len(value) >= MIN_WRAPPED and bytes(value[: len(HEADER)]) == HEADER


def pq_encrypt(public_key: Any, plaintext: bytes, padding: Any) -> bytes:
    """Same arguments as public_key.encrypt(plaintext, padding). The RSA key and padding are
    used for rollback and until PQ keys are set."""
    global _warned
    mode = os.environ.get("KEY_WRAP_MODE")
    if mode == "rsa":
        return public_key.encrypt(plaintext, padding)
    pq_public = _pq_key("public") if mode == "hybrid" else _find_pq_key("public")
    if not pq_public:
        if not _warned:
            _warned = True
            _log.warning("PQ_KEY_WRAP_PUBLIC is not set, so keys are still wrapped with RSA. Set it to turn on hybrid wrapping.")
        return public_key.encrypt(plaintext, padding)

    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(pq_public) != EK_BYTES + X_BYTES:
        raise ValueError("PQ_KEY_WRAP_PUBLIC must be 1216 bytes")
    ek, xpk = pq_public[:EK_BYTES], pq_public[EK_BYTES:]
    ss_m, ct_m = mlkem.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
    esk = x25519.X25519PrivateKey.generate()
    epk = esk.public_key().public_bytes_raw()
    key = _kek(ss_m, esk.exchange(x25519.X25519PublicKey.from_public_bytes(xpk)), key_id(public_key), ct_m, epk, xpk)
    iv = os.urandom(IV_BYTES)
    body = AESGCM(key).encrypt(iv, bytes(plaintext), HEADER)
    return HEADER + ct_m + epk + iv + body


def pq_decrypt(private_key: Any, ciphertext: bytes, padding: Any) -> bytes:
    """Same arguments as private_key.decrypt(ciphertext, padding). Opens hybrid values and,
    during rollout, RSA ones."""
    if not is_hybrid_wrapped(ciphertext):
        return private_key.decrypt(ciphertext, padding)

    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    secret = _pq_key("secret")
    if len(secret) != SEED_BYTES + X_BYTES:
        raise ValueError("PQ_KEY_WRAP_SECRET must be 96 bytes")
    dk = mlkem.MLKEM768PrivateKey.from_seed_bytes(secret[:SEED_BYTES])
    xsk = x25519.X25519PrivateKey.from_private_bytes(secret[SEED_BYTES:])
    buf = bytes(ciphertext)
    o = len(HEADER)
    ct_m = buf[o : o + KEM_CT_BYTES]
    o += KEM_CT_BYTES
    epk = buf[o : o + X_BYTES]
    o += X_BYTES
    iv = buf[o : o + IV_BYTES]
    o += IV_BYTES
    sealed = buf[o:]
    xpk = xsk.public_key().public_bytes_raw()
    kid = key_id(private_key.public_key())
    key = _kek(dk.decapsulate(ct_m), xsk.exchange(x25519.X25519PublicKey.from_public_bytes(epk)), kid, ct_m, epk, xpk)
    return AESGCM(key).decrypt(iv, sealed, HEADER)
