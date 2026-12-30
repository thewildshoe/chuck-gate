"""A made-up provider as a small web server, for trying the gate's real
connection without any real provider, key or money. It is used by the tests,
and on the server while the gate is in test mode.

    python3 -m chuck_gate.fakeprov CONFIG.json

CONFIG.json: {"listen": ["127.0.0.1", 8444], "cert": "...", "key": "...",
"name": "api.fake-provider.example", "fake_key": "fk-test-..."}
"""
from __future__ import annotations

import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 2_000_000


class MadeUpProvider:
    """Answers like the provider in gate/operations.example.json."""

    def __init__(self, key: str, name: str = "api.fake-provider.example"):
        self.key, self.name = key, name

    def __call__(self, method, url, headers, body, timeout=None) -> tuple[int, bytes]:
        if headers.get("Authorization", "") != "Bearer " + self.key:
            return 401, b'{"error": "invalid key"}'
        try:
            sent = json.loads(body or b"{}")
        except ValueError:
            return 400, b'{"error": "not JSON"}'
        limit = sent.get("max_tokens", 50) if isinstance(sent, dict) else None
        if type(limit) is not int or limit < 0:
            return 400, b'{"error": "not a request"}'
        path = url.split(self.name, 1)[-1]
        if path == "/v1/embeddings":
            tokens = max(1, len(str(sent.get("input", ""))) // 4)
            return 200, json.dumps({"data": [0.1, 0.2],
                                    "usage": {"total_tokens": tokens}}).encode()
        if path == "/v1/write":
            return 200, json.dumps({"text": "made-up answer", "usage": {
                "input_tokens": max(1, len(str(sent.get("prompt", ""))) // 4),
                "output_tokens": min(50, limit)}}).encode()
        return 404, b"{}"


def make_provider_server(answer, host: str, port: int, tls: ssl.SSLContext,
                         name: str = "api.fake-provider.example") -> ThreadingHTTPServer:
    """`answer(method, url, headers, body, timeout)` decides each answer, the
    same way the tests' provider does."""
    class Handler(BaseHTTPRequestHandler):
        server_version = "made-up-provider"
        sys_version = ""
        timeout = 30

        def log_message(self, *a):
            pass

        def _serve(self):
            try:
                length = max(0, min(int(self.headers.get("Content-Length", "0")), MAX_BODY))
            except ValueError:
                length = 0
            body = self.rfile.read(length) if length else None
            status, data = answer(self.command, f"https://{name}{self.path}",
                                  dict(self.headers.items()), body, None)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _serve

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.socket = tls.wrap_socket(server.socket, server_side=True,
                                    do_handshake_on_connect=False)
    return server


def main(argv) -> int:
    with open(argv[1], "r", encoding="utf-8") as f:
        cfg = json.load(f)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cfg["cert"], cfg["key"])
    name = cfg.get("name", "api.fake-provider.example")
    server = make_provider_server(MadeUpProvider(cfg["fake_key"], name), *cfg["listen"],
                                  tls, name)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
