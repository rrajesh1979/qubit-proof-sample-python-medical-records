"""Per-record data keys, wrapped with the hospital's RSA key before they are stored."""

from __future__ import annotations

from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from .pq_key_wrap import pq_decrypt, pq_encrypt

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class KeyStore:
    """Wraps and unwraps the AES data keys that protect individual records."""

    def __init__(self, private_key_pem: bytes, password: Optional[bytes] = None) -> None:
        self._private_key = serialization.load_pem_private_key(private_key_pem, password=password)
        self._public_key = self._private_key.public_key()

    def wrap(self, data_key: bytes) -> bytes:
        return pq_encrypt(self._public_key, data_key, _OAEP)

    def unwrap(self, wrapped: bytes) -> bytes:
        return pq_decrypt(self._private_key,
            wrapped,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
