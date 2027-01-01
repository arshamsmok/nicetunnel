#!/usr/bin/env python3
"""NiceTunnel TLS front - carry the bridge inside a normal-looking TLS (HTTPS)
connection.

Why: during an ISP disruption the bridge port is often filtered because its
traffic does not look like TLS/HTTPS (or is dropped as an "unknown protocol").
This wrapper runs the *existing* nicetunnel bridge protocol inside an ordinary
TLS 1.3 session on port 443 with a normal-looking SNI, so on the wire it is
indistinguishable from any HTTPS site. Nothing in the tunnel protocol changes.

Two modes (standard library only):

  server   (run on the tunnel server / Iran side):
      nicetunnel-tls.py server --listen 443 --forward 127.0.0.1:7000
      Every TLS client is decrypted and forwarded to the local bridge port.

  client   (run on the tunnel client / outside side):
      nicetunnel-tls.py client --listen 127.0.0.1:17000 --connect 1.2.3.4:443
      Listens locally; every local connection is wrapped in TLS and sent to
      the server's TLS port.

Then point the nicetunnel client at the local TLS front:
      nicetunnel.py client --server 127.0.0.1 --bridge 17000 ...
(or nicetunnel-rs client --server 127.0.0.1 --bridge 17000 ...)
and leave the nicetunnel server's bridge port as it is.

The TLS certificate is self-signed (any client accepts it, the tunnel's own
HMAC still authenticates), so no certificate authority is needed.
"""
import argparse
import asyncio
import os
import socket
import ssl
import sys
import tempfile

BUF = 262144

DEFAULT_CERT = """-----BEGIN CERTIFICATE-----
MIIDMjCCAhqgAwIBAgIUPEM+T3hkFj4Q9KGaugbEJkeaJFgwDQYJKoZIhvcNAQEL
BQAwFzEVMBMGA1UEAwwMd3d3LmJpbmcuY29tMB4XDTI3MDEwMTExMDEwM1oXDTM2
MTIyOTExMDEwM1owFzEVMBMGA1UEAwwMd3d3LmJpbmcuY29tMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwEeVR+YlNDK0UPA0SNaMHMvY/TRfE7KLlpQD
wcS6Y9lLWwPP8SjHxf2ZW2itBOLt9Ah7MqVCY6SUOWmGXO0ixayBxVpiEkBqvjpA
iBdBrO8TS1sEMATJxs5DKFiaZN31TYCrDjAM4fZTVTgTF/KM2eWtmS1/NFh9phRv
/ftG02zuCl0BOEF2CR1C7C2IzRPJBiT141dtBRLTdS7FRr9saE0B12ymvg9Lk29L
9JmRqtJjqu4fiT7mG2k0ChmH2crBU/gOvwNdzfIc1I6fV885wVCcQwxcyrMqyYvZ
5goI4RPTW7sXdCLjJQZBZrD0GvUHqACdcwgPzKjy0lClELodLQIDAQABo3YwdDAd
BgNVHQ4EFgQUwqBzHTFgBSpBYnY0E3DBHFGfIrUwHwYDVR0jBBgwFoAUwqBzHTFg
BSpBYnY0E3DBHFGfIrUwDwYDVR0TAQH/BAUwAwEB/zAhBgNVHREEGjAYggx3d3cu
YmluZy5jb22CCGJpbmcuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQAbxoNbbLYIqQ4u
ZwWWop/0wb69E4k1SO0RSPgWz3n9WLkj1Xd7HJZJM7zmVKVjuYI3AE8YH+3+u3xp
+l7lQc3WQtXe8ArM2MobnmYglEctdseD8/Ut5MUx/iCM6H9FpYdEHU+eeb52nt9L
8KZAiw0TkooEpxPfDp6Lwid/8MjpaBtD56bM4GKGsI1o4ilLc7HT4xd8VYi5RhdO
nuZ+WYidP4KqPRTtASneP2V6soyraPs6c8sq/tqQdI5icl/6zJlbOuM6/yDoe+sr
XC96JjjEWvOhTjU1ebBYjaGdvPmqzpBWxVfPNH7LN8Bo3GkLbd28SzlW8dA4t5wL
xitGDZIT
-----END CERTIFICATE-----
"""

DEFAULT_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDAR5VH5iU0MrRQ
8DRI1owcy9j9NF8TsouWlAPBxLpj2UtbA8/xKMfF/ZlbaK0E4u30CHsypUJjpJQ5
aYZc7SLFrIHFWmISQGq+OkCIF0Gs7xNLWwQwBMnGzkMoWJpk3fVNgKsOMAzh9lNV
OBMX8ozZ5a2ZLX80WH2mFG/9+0bTbO4KXQE4QXYJHULsLYjNE8kGJPXjV20FEtN1
LsVGv2xoTQHXbKa+D0uTb0v0mZGq0mOq7h+JPuYbaTQKGYfZysFT+A6/A13N8hzU
jp9XzznBUJxDDFzKsyrJi9nmCgjhE9Nbuxd0IuMlBkFmsPQa9QeoAJ1zCA/MqPLS
UKUQuh0tAgMBAAECggEAVW34l49brEty7hsrP8mDSzAO4sEoFRpZBrgQy0DbB439
+xxAgYd66y73ujNR3D/vNWOnSSM/0gHHkZKfDh6WOnmg1syHklBonMhI765Vkb5P
NkXkIGmgNOJj2EM1pecwHBU06wLSVnsZH13grd0oU4/Gh649PEas3ONrts6z8y9H
BaN97EiJ+o10XLSfdg6d4lK8XFn5SHZbeJiQYs3Qd69nCdQJ0KvW24k+yDXVp1zC
gQuiGwigmOCzLb21MDJDgz02dzQ6sAWB2ECN7bVG4pdjM1XDnmtPk0DIbBckzv54
FIMaciNecd3gcT258/2f+HCq3O7nPN+4RPgAadq/SQKBgQDvQOZ7CO2kcNWcEOlO
rb5lR29+me/O9vLpO7po89/6bgNm5jzksOGlcZFRaeE45BTLgSYnN4YBSmjna6Ju
RcE2bUneozTtvOdmp8sT7Q2pKqwZikhtuerwGzvbAY5TJegLg+UUaC8UumAIewHo
us1BbfQa4eAgebKhkglEAW5ScwKBgQDNvPleJiCK5imp5aZXmqoXKPYUbAqjbpLy
lfqw3xC4kBDkRcocNs1CeUq/iThW1ORMECAbSYWWidiu0dY4GrKPFyJvlPOTSMw8
+RmCZPFjFUuKELpOpgYWpah/NcsyktutgwUOqJbEJ4wgIq8RsMwuesBBh1is16PJ
kd1NdIzJ3wKBgD5ASLfijtKmeS3uSIYsNsnrWFs8emUDZBjDbbE5IyHp1gDEDzwB
ufRuJD1mqy8+SRraM68ohzl2vuzX2J+QjsE2lm3TUUY6TIstRW2d1FwbukO68zV5
lmN68ov9T6bayhGU89nncbiW9b2/I7QGRrmrfkQwWTyZ7ZyUfsyvAqF5AoGAA0CV
gJOBuDBjQDhNJN1hCvSuzyvWDzdUQ1lzmRAtp30/hxxDUabcH8zjDZwRs+2xnjIz
D7tdzT9omXrftAtX/0MSXEkygIWKFPyrFpCZ8EMJ6qjRCSU+u2TrAPfMuoPvzRJh
JhYsK/WkFW327oSo9aMjHuYQ1Mqj4C/aG7tX7mkCgYAvbz0EWDAvwhpba4TZa9Dw
1jmcSxfBy2sF8KpOIqMu+RjYFpmSwL6WYdRJ+e3IT2nFPkJDNp3Slw50eb3eCsSt
DNYIVGvaDaU5meSXh2QBC8TvuUpvhe+E78y4NtyYNfXwIxOTDnYS8GZsx8tQ61Ca
LeDf2q854PDNleltFOgVUA==
-----END PRIVATE KEY-----
"""


def tune(writer):
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 4 * 1024 * 1024)
        except OSError:
            pass
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


async def pump(reader, writer):
    try:
        while True:
            data = await reader.read(BUF)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    try:
        if writer.can_write_eof():
            writer.write_eof()
    except Exception:
        pass


async def relay(r1, w1, r2, w2):
    t1 = asyncio.ensure_future(pump(r1, w2))
    t2 = asyncio.ensure_future(pump(r2, w1))
    try:
        await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in (t1, t2):
            t.cancel()
        for w in (w1, w2):
            try:
                w.close()
            except Exception:
                pass


def default_cert_files():
    """Writes the embedded self-signed cert+key to temp files; returns paths."""
    d = os.path.join(tempfile.gettempdir(), "nicetunnel-tls")
    os.makedirs(d, exist_ok=True)
    cert = os.path.join(d, "cert.pem")
    key = os.path.join(d, "key.pem")
    if not os.path.exists(cert):
        with open(cert, "w") as fh:
            fh.write(DEFAULT_CERT)
    if not os.path.exists(key):
        with open(key, "w") as fh:
            fh.write(DEFAULT_KEY)
        try:
            os.chmod(key, 0o600)
        except OSError:
            pass
    return cert, key


async def run_server(args):
    cert, key = (args.cert, args.key) if args.cert and args.key else default_cert_files()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    except Exception:
        pass
    host, _, port = args.forward.rpartition(":")
    forward = (host, int(port))

    async def handle(reader, writer):
        try:
            tune(writer)
            fr, fw = await asyncio.wait_for(asyncio.open_connection(*forward), 10)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            return
        tune(fw)
        await relay(reader, writer, fr, fw)

    srv = await asyncio.start_server(handle, args.bind, args.listen, ssl=ctx, backlog=512)
    print("nicetunnel-tls server: TLS on %s:%d -> %s:%d" % (args.bind, args.listen, forward[0], forward[1]),
          flush=True)
    async with srv:
        await srv.serve_forever()


async def run_client(args):
    host, _, port = args.connect.rpartition(":")
    target = (host, int(port))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    async def handle(reader, writer):
        try:
            tune(writer)
            sr, sw = await asyncio.wait_for(
                asyncio.open_connection(target[0], target[1], ssl=ctx, server_hostname=args.sni), 15)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass
            return
        tune(sw)
        await relay(reader, writer, sr, sw)

    srv = await asyncio.start_server(handle, args.listen_host, args.listen, backlog=512)
    print("nicetunnel-tls client: local %s:%d -> TLS %s:%d (sni %s)" % (
        args.listen_host, args.listen, target[0], target[1], args.sni), flush=True)
    async with srv:
        await srv.serve_forever()


def main():
    p = argparse.ArgumentParser(description="NiceTunnel TLS front (carries the bridge inside TLS/HTTPS)")
    p.add_argument("--version", action="version", version="NiceTunnel TLS front 1.0")
    sub = p.add_subparsers(dest="role", required=True)

    s = sub.add_parser("server", help="run on the tunnel server side")
    s.add_argument("--listen", type=int, default=443, help="TLS port to listen on (default 443)")
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--forward", default="127.0.0.1:7000", help="local bridge host:port to forward to")
    s.add_argument("--cert", help="TLS certificate PEM (default: built-in self-signed)")
    s.add_argument("--key", help="TLS private key PEM (default: built-in self-signed)")

    c = sub.add_parser("client", help="run on the tunnel client side")
    c.add_argument("--listen", type=int, default=17000, help="local port the nicetunnel client connects to")
    c.add_argument("--listen-host", default="127.0.0.1")
    c.add_argument("--connect", required=True, help="server TLS host:port, e.g. 1.2.3.4:443")
    c.add_argument("--sni", default="www.bing.com", help="TLS server name to send")

    args = p.parse_args()
    try:
        if args.role == "server":
            asyncio.run(run_server(args))
        else:
            asyncio.run(run_client(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
