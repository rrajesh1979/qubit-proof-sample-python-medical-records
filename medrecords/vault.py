"""Stores patient records encrypted with AES-256-GCM under a fresh data key per record."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keystore import KeyStore


@dataclass(frozen=True)
class SealedRecord:
    patient_id: str
    wrapped_key: bytes
    nonce: bytes
    ciphertext: bytes


class RecordVault:
    def __init__(self, keystore: KeyStore) -> None:
        self._keystore = keystore
        self._records: Dict[str, SealedRecord] = {}

    def put(self, patient_id: str, record: dict) -> SealedRecord:
        data_key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        body = json.dumps(record, sort_keys=True).encode()
        sealed = SealedRecord(
            patient_id=patient_id,
            wrapped_key=self._keystore.wrap(data_key),
            nonce=nonce,
            ciphertext=AESGCM(data_key).encrypt(nonce, body, patient_id.encode()),
        )
        self._records[patient_id] = sealed
        return sealed

    def get(self, patient_id: str) -> dict:
        sealed = self._records[patient_id]
        data_key = self._keystore.unwrap(sealed.wrapped_key)
        body = AESGCM(data_key).decrypt(sealed.nonce, sealed.ciphertext, patient_id.encode())
        return json.loads(body)

    def load(self, sealed: SealedRecord) -> None:
        self._records[sealed.patient_id] = sealed
