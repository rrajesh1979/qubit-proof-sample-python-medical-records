"""Imports records exported by the previous records system."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def unwrap_legacy_key(private_key_pem: bytes, wrapped: bytes) -> bytes:
    return serialization.load_pem_private_key(private_key_pem, password=None).decrypt(
        wrapped,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )
