import ssl

import pytest

from medrecords.tls import server_context


def handshake(server: ssl.SSLContext, client: ssl.SSLContext) -> str:
    """Runs a TLS handshake in memory and returns the negotiated version."""
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    c = client.wrap_bio(c_in, c_out, server_hostname="records.local")
    s = server.wrap_bio(s_in, s_out, server_side=True)
    done = {"c": False, "s": False}
    for _ in range(20):
        for name, conn in (("c", c), ("s", s)):
            if not done[name]:
                try:
                    conn.do_handshake()
                    done[name] = True
                except ssl.SSLWantReadError:
                    pass
        s_in.write(c_out.read())
        c_in.write(s_out.read())
        if all(done.values()):
            return c.version()
    raise AssertionError("handshake did not finish")


@pytest.fixture
def client(tls_files):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=tls_files[0])
    return ctx


def test_modern_clients_connect(tls_files, client):
    assert handshake(server_context(*tls_files), client) == "TLSv1.3"


def test_old_protocols_are_refused(tls_files):
    assert server_context(*tls_files).minimum_version >= ssl.TLSVersion.TLSv1_2
