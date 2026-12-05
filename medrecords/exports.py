"""Signed bulk exports sent to insurers and research partners."""

from __future__ import annotations

import json
from typing import Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from .pq_sign import pq_sign, pq_verify


def export_bundle(records: Iterable[dict]) -> bytes:
    return json.dumps({"records": list(records)}, sort_keys=True).encode()


class ExportSigner:
    def __init__(self, private_key_pem: bytes) -> None:
        self._key = serialization.load_pem_private_key(private_key_pem, password=None)

    def sign(self, bundle: bytes) -> bytes:
        return pq_sign(self._key,
            bundle,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )


def verify_export(public_key_pem: bytes, bundle: bytes, signature: bytes) -> bool:
    public_key = serialization.load_pem_public_key(public_key_pem)
    try:
        pq_verify(public_key, signature, bundle, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
    except InvalidSignature:
        return False
    return True
