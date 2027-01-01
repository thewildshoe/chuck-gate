"""The laptop's door over HTTP. It serves the requests of `LaptopDoor` and
nothing else. The page is a different server on a different address."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_REQUEST_BYTES = 2_000_000
MAX_CONNECTIONS = 16


def make_laptop_server(gate, host: str, port: int, tls=None) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "gate"
        sys_version = ""
        timeout = 30            # a caller that sends nothing does not hold the door

        def log_message(self, *a):  # the gate's own log is the record
            pass

        def _send(self, out: dict):
            data = json.dumps(out).encode()
            self.send_response(200 if out.get("ok") else 403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            try:
                self.wfile.write(data)
            except OSError:
                pass            # the caller hung up; the gate's log has the record

        def _token(self):
            auth = self.headers.get("Authorization", "")
            return auth[7:] if auth.startswith("Bearer ") else None

        def do_GET(self):
            self._send(gate.refuse("laptop", "no_such_request", request=self.path[:60]))

        do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_GET

        def do_POST(self):
            if not self.path.startswith("/laptop/"):
                return self._send(gate.refuse("laptop", "no_such_request",
                                              request=self.path[:60]))
            name = self.path[len("/laptop/"):]
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_REQUEST_BYTES:
                return self._send(gate.refuse("laptop", "bad_request", request=name[:60]))
            try:
                payload = json.loads(self.rfile.read(length) or b"{}",
                                     parse_constant=_not_a_number)
            except (ValueError, RecursionError):
                return self._send(gate.refuse("laptop", "bad_request", request=name[:60]))
            try:
                out = gate.laptop.handle(name, self._token(), payload)
            except Exception as e:      # never leave a request without an answer
                out = gate.refuse("laptop", "internal_error",
                                  request=name[:60], fault=type(e).__name__)
            self._send(out)

    server = _Door((host, port), Handler)
    if tls is not None:
        # the handshake happens in the caller's own thread (see http_page.py)
        server.socket = tls.wrap_socket(server.socket, server_side=True,
                                        do_handshake_on_connect=False)
    return server


def _not_a_number(name):
    raise ValueError(f"{name} is not a number a request may carry")


class _Door(ThreadingHTTPServer):
    """At most MAX_CONNECTIONS callers are served at once. One more is hung up
    on at once, so a laptop program cannot use up the server's memory by
    opening connections."""
    daemon_threads = True

    def __init__(self, *args):
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        # The port the gate's own question at start comes from, while it is
        # asked (serve.own_page_answers). That one caller takes none of the
        # places, so callers who fill them cannot keep the gate from seeing
        # that it is up.
        self.own_caller_port: int | None = None
        self._beside = set()
        super().__init__(*args)

    def _is_own_caller(self, client_address) -> bool:
        # from this machine itself: its own address, or the one it listens on
        port = self.own_caller_port
        return port is not None and client_address[1] == port and client_address[0] in (
            "127.0.0.1", "::1", "::ffff:127.0.0.1", self.server_address[0])

    def process_request(self, request, client_address):
        if self._is_own_caller(client_address):
            self.own_caller_port = None         # one connection, once
            self._beside.add(client_address)
        elif not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # No thread could be started for this caller (the service's limit
            # on tasks, say): its place at the door is given back, or sixteen
            # such moments would shut the door until the gate is restarted.
            if client_address in self._beside:
                self._beside.discard(client_address)
            else:
                self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            if client_address in self._beside:
                self._beside.discard(client_address)
            else:
                self._slots.release()
