"""TLS settings for the records API."""

import ssl
import os


def server_context(cert_file: str, key_file: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # TLS 1.3 enables hybrid post-quantum key exchange (X25519MLKEM768 with OpenSSL 3.5+). TLS_MIN_VERSION=TLSv1.2 rolls back.
    context.minimum_version = ssl.TLSVersion.TLSv1_2 if os.environ.get("TLS_MIN_VERSION") == "TLSv1.2" else ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert_file, key_file)
    return context
