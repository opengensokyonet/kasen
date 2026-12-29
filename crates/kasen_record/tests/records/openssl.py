"""OpenSSL peer for the in-memory record tests."""
import base64
import pathlib
import ssl
import sys
import tempfile


def read():
    size = int.from_bytes(sys.stdin.buffer.read(4), "big")
    data = sys.stdin.buffer.read(size)
    assert size and len(data) == size
    return data


def write(data):
    sys.stdout.buffer.write(len(data).to_bytes(4, "big") + data)
    sys.stdout.buffer.flush()


root, leaf, key = read(), read(), read()
server = sys.argv[1] == "server"
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.set_alpn_protocols(["h2"])
if server:
    with tempfile.TemporaryDirectory() as directory:
        path = pathlib.Path(directory) / "test.pem"
        path.write_text(ssl.DER_cert_to_PEM_cert(leaf) +
                        "-----BEGIN PRIVATE KEY-----\n" +
                        base64.encodebytes(key).decode() +
                        "-----END PRIVATE KEY-----\n")
        ctx.load_cert_chain(path)
else:
    ctx.load_verify_locations(cadata=root)
incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
tls = ctx.wrap_bio(incoming, outgoing, server_side=server,
                   server_hostname=None if server else "example.com")


def drive(operation):
    while True:
        try:
            return operation()
        except ssl.SSLWantReadError:
            write(outgoing.read())
            incoming.write(read())


drive(tls.do_handshake)
assert tls.selected_alpn_protocol() == "h2"
assert tls.write(b"ping") == 4
assert drive(lambda: tls.read(4)) == b"pong"
assert drive(lambda: tls.read(1)) == b""
drive(tls.unwrap)
last = outgoing.read()
sys.stdout.buffer.write((len(last) | (1 << 31)).to_bytes(4, "big") + last)
