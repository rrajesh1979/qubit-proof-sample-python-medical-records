from medrecords.exports import ExportSigner, export_bundle, verify_export


def test_signed_export_verifies(rsa_pem, rsa_public_pem):
    bundle = export_bundle([{"patient": "p-1"}, {"patient": "p-2"}])
    signature = ExportSigner(rsa_pem).sign(bundle)
    assert verify_export(rsa_public_pem, bundle, signature)


def test_changed_export_is_rejected(rsa_pem, rsa_public_pem):
    bundle = export_bundle([{"patient": "p-1"}])
    signature = ExportSigner(rsa_pem).sign(bundle)
    assert not verify_export(rsa_public_pem, bundle + b" ", signature)


def test_signature_from_another_key_is_rejected(rsa_pem, rsa_public_pem):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_pem = other.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    bundle = export_bundle([{"patient": "p-1"}])
    assert not verify_export(rsa_public_pem, bundle, ExportSigner(other_pem).sign(bundle))
