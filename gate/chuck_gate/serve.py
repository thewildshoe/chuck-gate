"""The program that runs the gate on the server.

    python3 -m chuck_gate.serve /etc/chuck-gate/gate.json

It opens the two doors on two different addresses, and keeps the gate's
housekeeping going (the hourly heartbeat, expiry, the certificate check).
Every setting comes from the one file named on the command line:

    data_dir          the gate's own folder (keys, state, log)
    page_origin       the page's web address, https://name
    page_listen       [address, port] for the page
    laptop_listen     [address, port] for the laptop's door
    operations        the operation list (default: the one in the release)
    setup_code_file   read at the very first start; removed once the gate has
                      started and keeps the code's hash
    page_tls, laptop_tls   {"cert": ..., "key": ...} when the gate itself
                      holds the certificate (leave out when the private
                      network's program holds it and passes requests on)
    certificate_check {"host": ..., "port": 443}: where to look at the
                      page's certificate, as the phone sees it
    release_source    {"url": "https://.../{fingerprint}.tar.gz", "headers": {}}
    install_result    where the installer writes what it did
    doorbell_contact  optional contact address named to the notification service
    test_provider     ONLY for the made-up provider: {"ca_file": ..., "dial":
                      {"name": ["127.0.0.1", 8445]}}. The status page
                      then says TEST MODE.
"""
from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import ssl
import sys
import threading
import time

from .core import Gate
from .http_laptop import make_laptop_server
from .http_page import make_page_server
from .oplist import OperationList
from .transport import Transport, certificate_end
from .updates import HttpFetcher

TICK_SECONDS = 30
PROGRAM_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tls(cfg: dict | None):
    if not cfg:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg["cert"], cfg["key"])
    return ctx


def _setup_code(path: str | None) -> str | None:
    """The setup code is handed over in a file. It is removed by `build`,
    once the gate has started and keeps the code's hash."""
    if not path or not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip("\n")


def build(cfg: dict, program_dir: str = PROGRAM_DIR):
    """Make the gate and its two servers from the settings."""
    test = cfg.get("test_provider") or {}
    transport = Transport(ca_file=test.get("ca_file"), dial=test.get("dial"))
    fetcher = None
    if cfg.get("release_source"):
        fetcher = HttpFetcher(Transport(max_answer_bytes=20_000_000),
                              cfg["release_source"]["url"],
                              cfg["release_source"].get("headers"))
    check = cfg.get("certificate_check")
    gate = Gate(
        cfg["data_dir"],
        OperationList.from_file(cfg.get("operations") or
                                os.path.join(program_dir, "operations.json")),
        transport, page_origin=cfg["page_origin"],
        setup_code=_setup_code(cfg.get("setup_code_file")),
        program_dir=program_dir, fetcher=fetcher,
        install_result=cfg.get("install_result"),
        certificate_end=(lambda: certificate_end(
            check["host"], check.get("port", 443), check.get("ca_file"),
            tuple(check["dial"]) if check.get("dial") else None)) if check else None,
        push_transport=Transport(max_answer_bytes=100_000),
        doorbell_contact=cfg.get("doorbell_contact"),
        test_mode=transport.test_mode, host_id_file=cfg.get("host_id_file"))
    # Only now, with the gate built and the code's hash in its state: a start
    # that failed before this point finds the code again at the next try.
    code_file = cfg.get("setup_code_file")
    if code_file and os.path.exists(code_file):
        os.unlink(code_file)
    page = make_page_server(gate, *cfg["page_listen"], tls=_tls(cfg.get("page_tls")))
    laptop = make_laptop_server(gate, *cfg["laptop_listen"], tls=_tls(cfg.get("laptop_tls")))
    return gate, page, laptop


READY_SECONDS = 30


def own_page_answers(cfg: dict, seconds: float = READY_SECONDS, sleep=time.sleep,
                     door=None) -> bool:
    """Does the gate's own page answer, asked the way the private network's
    program asks it? This is what "the gate has started" means.

    The page's door serves a fixed number of callers at once, and whoever
    reaches it can fill those places by opening connections and sending
    nothing. The gate's own question must not wait behind them, or a
    stranger could make a good release count as "did not start" and have it
    put back. So the gate tells its door, just before it connects, from
    which address and port its own question will come; that one caller is
    served beside the others. Nobody else can come from that port while the
    gate's own connection holds it."""
    host, port = cfg["page_listen"]
    name = cfg["page_origin"][len("https://"):]
    end = time.monotonic() + seconds
    while True:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET,
                                 socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.bind(("", 0))                  # any free port: now it is known
            if door is not None:
                door.own_caller_port = sock.getsockname()[1]
            sock.connect((host, port))
            if cfg.get("page_tls"):
                # the gate asks itself: this is about being up, not about who answers
                sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=name)
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.sock = sock
            conn.request("GET", "/", headers={"Host": name})
            answer = conn.getresponse()
            answer.read()
            if answer.status == 200:
                return True
        except (OSError, http.client.HTTPException):
            pass
        finally:
            if door is not None:
                door.own_caller_port = None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        if time.monotonic() >= end:
            return False
        sleep(0.5)


def tell_the_system_ready(environ=os.environ) -> bool:
    """Tell the system that started the gate that it is up (the service file
    says Type=notify). Started any other way, there is nobody to tell."""
    path = environ.get("NOTIFY_SOCKET")
    if not path:
        return False
    if path.startswith("@"):
        path = "\0" + path[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(path)
        s.sendall(b"READY=1")
    return True


def main(argv) -> int:
    with open(argv[1], "r", encoding="utf-8") as f:
        cfg = json.load(f)
    gate, page, laptop = build(cfg)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    signal.signal(signal.SIGINT, lambda *a: stop.set())
    threading.Thread(target=page.serve_forever, daemon=True).start()
    # "Started" means: the page answers. Only then is the system told, only
    # after that does this release put its mark on the data (the data's
    # version, and "this is the approved release"), and only then is the
    # laptop's door served: its port is taken from the first moment, and a
    # caller waits there until this release has fully started. A gate that
    # does not get here ends with an error, has changed nothing and has
    # answered no app, so that the installer can put the release from before
    # back.
    if not own_page_answers(cfg, door=page):
        gate._safe_log("alert", what="own_page_does_not_answer")
        page.shutdown()
        laptop.server_close()       # never served: there is nothing to wait for
        gate.close()
        return 1
    tell_the_system_ready()
    try:
        gate.updates.mark_started()
    except Exception as e:
        # The system has been told that the gate is up, so ending here would
        # start it again and again, with the installer long gone. The gate
        # stays up, makes no paid call, and says so on the page.
        gate.updates.start_not_marked(type(e).__name__)
    threading.Thread(target=laptop.serve_forever, daemon=True).start()
    while not stop.wait(TICK_SECONDS):
        try:
            gate.tick()
        except Exception as e:      # housekeeping must never stop the gate
            gate._safe_log("alert", what="tick_failed", fault=type(e).__name__)
    page.shutdown()
    laptop.shutdown()
    gate.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
