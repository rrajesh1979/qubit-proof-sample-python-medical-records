# medrecords (sample)

A small medical records service used to exercise qubit-proof's Python fixers. It is sample code, not a
real system.

| File | Cryptography | What qubit-proof does |
|---|---|---|
| `medrecords/keystore.py` | RSA-OAEP wraps each record's AES data key (`encrypt` with a module constant, multi-line `decrypt`) | Rule fix: hybrid ML-KEM-768 + X25519 key wrap |
| `medrecords/exports.py` | RSA-PSS signs bulk exports (multi-line `sign`, single-line `verify`) | Rule fix: RSA-PSS + ML-DSA-65 |
| `medrecords/audit.py` | ECDSA P-256 signs audit entries | Rule fix: ECDSA + ML-DSA-65 |
| `medrecords/tls.py` | `minimum_version = TLSv1_2` | Rule fix: TLS 1.3 minimum, `TLS_MIN_VERSION=TLSv1.2` rolls back |
| `medrecords/legacy_import.py` | Loads a key and decrypts in one expression | Refused on purpose: the receiver is a call, not a key variable, so it goes to Claude or a manual task |

Run the tests with Python 3.9+:

```sh
pip install -r requirements-dev.txt
pytest
```
