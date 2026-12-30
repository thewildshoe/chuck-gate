"""The real connection out of the gate: one HTTPS request, straight to the
named host.

- The host's certificate is checked against the system's list (or one given
  file, for the made-up provider in tests).
- A redirect is never followed. The answer "go elsewhere" is handed back as
  it is, and the gate counts it like any other answer it did not expect.
- An answer larger than the limit, or one that takes longer than the time
  allowed in total, ends the call.
- No proxy named in the environment is used.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
import urllib.parse

MAX_ANSWER_BYTES = 5_000_000


class TransportError(Exception):
    """The call did not end with an answer the gate can use."""


class NotSent(TransportError):
    """The connection was never made: not one byte of the request, and so not
    the key either, left the gate. Nothing can have been charged."""


USER_AGENT = "chuck-gate"


class _Connection(http.client.HTTPSConnection):
    """An HTTPS connection that may be dialled at another address than its
    name (tests only). The certificate is always checked against the name.
    Finding the address, connecting and the secure handshake all draw on the
    one time allowed for the whole call."""

    def __init__(self, host, port, context, deadline, dial):
        super().__init__(host, port, context=context)
        self._ctx, self._dial, self._deadline = context, dial, deadline

    def _left(self) -> float:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise NotSent("no connection in the time allowed")
        return left

    def connect(self):
        host, port = self._dial or (self.host, self.port)
        sock, failed = None, OSError("no address")
        try:
            addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            raise NotSent(f"no connection: {type(e).__name__}") from None
        for family, kind, proto, _, address in addresses:
            left = self._left()
            try:
                sock = socket.socket(family, kind, proto)
                sock.settimeout(left)
                sock.connect(address)
                break
            except OSError as e:
                if sock is not None:
                    sock.close()
                sock, failed = None, e
        if sock is None:
            raise NotSent(f"no connection: {type(failed).__name__}") from None
        try:
            sock.settimeout(self._left())
        except NotSent:
            sock.close()
            raise
        try:
            self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)
        except OSError as e:        # includes a certificate that is not accepted
            sock.close()
            raise NotSent(f"no secure connection: {type(e).__name__}") from None
        except BaseException:
            sock.close()
            raise


class Transport:
    def __init__(self, ca_file: str | None = None, max_answer_bytes: int = MAX_ANSWER_BYTES,
                 dial: dict | None = None):
        """`ca_file` and `dial` are for the made-up provider only: a
        certificate list of our own, and "this name is at this address"."""
        self.context = ssl.create_default_context(cafile=ca_file)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.set_alpn_protocols(["http/1.1"])
        self.max_answer_bytes = max_answer_bytes
        self.dial = {k: tuple(v) for k, v in (dial or {}).items()}
        self.test_mode = bool(ca_file or dial)

    def __call__(self, method: str, url: str, headers: dict, body: bytes | None,
                 timeout: float) -> tuple[int, bytes]:
        deadline = time.monotonic() + timeout
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or not u.hostname or u.username is not None:
            raise TransportError("only https addresses are called")
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        conn = _Connection(u.hostname, u.port or 443, self.context, deadline,
                           self.dial.get(u.netloc))
        # The time allowed is for the whole call. Each wait below has its own
        # limit, but a host that sends one byte just inside every limit would
        # stretch them without end: at the deadline the connection is cut,
        # whatever it is waiting for.
        cut = threading.Timer(timeout, self._cut, (conn,))
        cut.daemon = True
        cut.start()
        try:
            send = {"User-Agent": USER_AGENT, **headers}
            send["Connection"] = "close"
            send["Accept-Encoding"] = "identity"
            conn.request(method, path, body=body, headers=send)
            sock = conn.sock        # kept: the connection lets go of it on the last answer
            sock.settimeout(self._left(deadline))
            resp = conn.getresponse()
            expected = resp.getheader("Content-Length")
            chunks, size = [], 0
            while not resp.isclosed():      # closed: the whole answer has been read
                sock.settimeout(self._left(deadline))
                chunk = resp.read1(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > self.max_answer_bytes:
                    raise TransportError("the answer is larger than the limit")
                chunks.append(chunk)
            if method != "HEAD" and expected is not None and expected.strip().isdigit() \
                    and size != int(expected):
                # the host said how long its answer is and hung up before the end
                raise TransportError("the answer was cut off")
            return resp.status, b"".join(chunks)
        except (OSError, http.client.HTTPException) as e:
            if time.monotonic() >= deadline:
                raise TransportError("the call took longer than the time allowed") from None
            raise TransportError(f"the connection failed: {type(e).__name__}") from None
        finally:
            cut.cancel()
            conn.close()

    @staticmethod
    def _cut(conn):
        sock = conn.sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    @staticmethod
    def _left(deadline: float) -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TransportError("the call took longer than the time allowed")
        return left


def certificate_end(host: str, port: int = 443, ca_file: str | None = None,
                    dial: tuple | None = None, timeout: float = 10.0) -> float:
    """When the certificate served at this address stops being valid, as a
    time in seconds. Raises if the certificate is not valid now."""
    ctx = ssl.create_default_context(cafile=ca_file)
    with socket.create_connection(dial or (host, port), timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return float(ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]))
