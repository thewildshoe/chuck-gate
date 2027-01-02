"""The page over HTTP: what the phone's browser talks to.

It serves four fixed files (the page itself) and the requests of `Phone`.
A different server, on a different address, from the laptop's door.

Another web site open in the phone's browser must not be able to use the
page. So a request is served only if:

- it names this page's own address as the place it is going to (`Host`);
- for anything but fetching the page's files, the browser says the request
  comes from this page itself (`Origin`, and `Sec-Fetch-Site` when present),
  and it is sent as JSON, which a browser never does across sites unasked.

The page's files are sent with rules for the browser: run only this page's
own script, talk only to this address, never show the page inside another.
"""
from __future__ import annotations

import inspect
import json
import os
from http.server import BaseHTTPRequestHandler

from .http_laptop import _Door, _not_a_number

MAX_REQUEST_BYTES = 200_000
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/page.js": ("page.js", "text/javascript; charset=utf-8"),
    "/page.css": ("page.css", "text/css; charset=utf-8"),
    "/bell.js": ("bell.js", "text/javascript; charset=utf-8"),
}
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
BROWSER_RULES = {
    "Content-Security-Policy":
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=31536000",
    "Cache-Control": "no-store",
}


def page_requests(phone) -> dict:
    """The requests the page can make, by name."""
    return {name: getattr(phone, name) for name in dir(phone)
            if getattr(getattr(phone, name, None), "is_page_request", False)}


def make_page_server(gate, host: str, port: int, tls=None) -> _Door:
    """`tls` is an ssl.SSLContext when the gate itself holds the certificate.
    Without it, the private network's own program holds the certificate and
    passes requests on to this server on the same machine."""
    requests = page_requests(gate.phone)
    netloc = gate.page_origin[len("https://"):]

    class Handler(BaseHTTPRequestHandler):
        server_version = "gate"
        sys_version = ""
        timeout = 30
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status: int, data: bytes, ctype: str):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            for name, value in BROWSER_RULES.items():
                self.send_header(name, value)
            self.end_headers()
            self.close_connection = True
            try:
                if self.command != "HEAD":
                    self.wfile.write(data)
            except OSError:
                pass

        def _json(self, out: dict, status: int | None = None):
            self._send(status or (200 if out.get("ok") else 403), json.dumps(out).encode(),
                       "application/json")

        def _outside(self, why: str):
            """A request that did not come from the page itself. Counted like
            refusals at the laptop's door, so it cannot fill the log."""
            if gate._may_list("page, from outside", "not_from_the_page"):
                out = gate.refuse("page", "not_from_the_page", _always=True, why=why)
            else:
                out = {"ok": False, "error": "not_from_the_page", "log_seq": None,
                       "counted": True}
            self._json(out, 403)

        def _host_ok(self) -> bool:
            return self.headers.get("Host", "").lower() in (netloc, netloc + ":443")

        def do_GET(self):
            if not self._host_ok():
                return self._outside("wrong address")
            entry = STATIC.get(self.path)
            if entry is None:
                return self._send(404, b"not found\n", "text/plain; charset=utf-8")
            with open(os.path.join(STATIC_DIR, entry[0]), "rb") as f:
                self._send(200, f.read(), entry[1])

        do_HEAD = do_GET

        def _refuse_method(self):
            self._send(405, b"not allowed\n", "text/plain; charset=utf-8")

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse_method

        def do_POST(self):
            if not self._host_ok():
                return self._outside("wrong address")
            if self.headers.get("Origin") != gate.page_origin:
                return self._outside("sent by another site")
            if self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
                return self._outside("sent by another site")
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                return self._outside("not sent as JSON")
            name = self.path[len("/page/"):] if self.path.startswith("/page/") else ""
            fn = requests.get(name)
            if fn is None:
                return self._json(gate.refuse("page", "no_such_request", request=name[:60]))
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_REQUEST_BYTES:
                return self._json(gate.refuse("page", "bad_request", request=name))
            try:
                args = json.loads(self.rfile.read(length) or b"{}",
                                  parse_constant=_not_a_number)
                if not isinstance(args, dict):
                    raise ValueError
                inspect.signature(fn).bind(**args)
            except (ValueError, TypeError, RecursionError):
                return self._json(gate.refuse("page", "bad_request", request=name))
            try:
                out = fn(**args)
            except Exception as e:
                out = gate.refuse("page", "internal_error", request=name,
                                  fault=type(e).__name__)
            self._json(out)

    server = _Door((host, port), Handler)
    if tls is not None:
        # the handshake happens in the caller's own thread, not in the one
        # that accepts connections, so a silent caller holds nobody up
        server.socket = tls.wrap_socket(server.socket, server_side=True,
                                        do_handshake_on_connect=False)
    return server
