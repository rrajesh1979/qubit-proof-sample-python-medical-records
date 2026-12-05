from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from medrecords.legacy_import import unwrap_legacy_key


def test_keys_from_the_old_system_open(rsa_key, rsa_pem):
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None)
    wrapped = rsa_key.public_key().encrypt(b"k" * 32, oaep)
    assert unwrap_legacy_key(rsa_pem, wrapped) == b"k" * 32
