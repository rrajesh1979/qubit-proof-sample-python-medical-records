"""Append-only audit trail: every access to a record is signed with the service's ECDSA key."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import List

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from .pq_sign import pq_sign, pq_verify


@dataclass(frozen=True)
class AuditEntry:
    body: bytes
    signature: bytes


class AuditLog:
    def __init__(self, private_key_pem: bytes) -> None:
        self._key = serialization.load_pem_private_key(private_key_pem, password=None)
        self.public_key = self._key.public_key()
        self.entries: List[AuditEntry] = []

    def record(self, actor: str, action: str, patient_id: str) -> AuditEntry:
        body = json.dumps({"actor": actor, "action": action, "patient": patient_id, "at": time.time()}, sort_keys=True).encode()
        entry = AuditEntry(body=body, signature=pq_sign(self._key, body, ec.ECDSA(hashes.SHA256())))
        self.entries.append(entry)
        return entry

    def verify(self) -> bool:
        for entry in self.entries:
            try:
                pq_verify(self.public_key, entry.signature, entry.body, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                return False
        return True
