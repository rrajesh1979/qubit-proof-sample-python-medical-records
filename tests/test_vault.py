import pytest
from cryptography.exceptions import InvalidTag

from medrecords.keystore import KeyStore
from medrecords.vault import RecordVault, SealedRecord

RECORD = {"name": "Jane Doe", "dob": "1980-02-29", "allergies": ["penicillin"]}


def test_records_round_trip(rsa_pem):
    vault = RecordVault(KeyStore(rsa_pem))
    vault.put("p-1", RECORD)
    assert vault.get("p-1") == RECORD


def test_each_record_has_its_own_data_key(rsa_pem):
    vault = RecordVault(KeyStore(rsa_pem))
    a = vault.put("p-1", RECORD)
    b = vault.put("p-2", RECORD)
    assert a.wrapped_key != b.wrapped_key
    assert a.ciphertext != b.ciphertext


def test_wrapped_key_round_trip(rsa_pem):
    keystore = KeyStore(rsa_pem)
    key = bytes(range(32))
    wrapped = keystore.wrap(key)
    assert key not in wrapped
    assert keystore.unwrap(wrapped) == key


def test_records_survive_a_restart(rsa_pem):
    sealed = RecordVault(KeyStore(rsa_pem)).put("p-1", RECORD)
    restarted = RecordVault(KeyStore(rsa_pem))
    restarted.load(sealed)
    assert restarted.get("p-1") == RECORD


def test_tampered_record_is_rejected(rsa_pem):
    vault = RecordVault(KeyStore(rsa_pem))
    sealed = vault.put("p-1", RECORD)
    vault.load(SealedRecord(sealed.patient_id, sealed.wrapped_key, sealed.nonce, sealed.ciphertext[:-1] + bytes([sealed.ciphertext[-1] ^ 1])))
    with pytest.raises(InvalidTag):
        vault.get("p-1")
