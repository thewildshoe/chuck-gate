"""The doorbell: a notification on the phone that says only "look at the page".

It uses the browser's own notification service (Web Push). The message has
no content at all: no app, no amount, no text. What the gate sends to the
browser maker's service is an empty request, signed with a key made for this
purpose only (the VAPID standard).

Where to send it is set on the page, with the approver, and only addresses of
the known browser notification services are accepted.
"""
from __future__ import annotations

import json
import os
import stat
import threading
import time
import urllib.parse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .errors import Refused
from .util import b64u, fsync_dir, sha256_hex

SCHEMA = """
CREATE TABLE IF NOT EXISTS doorbells (
    id TEXT PRIMARY KEY, endpoint TEXT NOT NULL, added REAL NOT NULL);
"""
# The notification services of the browser makers. Nothing else is called.
PUSH_HOSTS = ("fcm.googleapis.com", "updates.push.services.mozilla.com",
              ".push.apple.com", ".notify.windows.com")
MAX_DOORBELLS = 5
ENDPOINT_MAX = 1000
TOKEN_SECONDS = 12 * 3600
SEND_TIMEOUT = 15.0
RING_GAP_SECONDS = 20.0
RINGS_KEPT = 5      # the last rings and what became of them, for the page


def endpoint_ok(endpoint) -> bool:
    if not isinstance(endpoint, str) or not 10 <= len(endpoint) <= ENDPOINT_MAX \
            or any(not "!" <= c <= "~" for c in endpoint):
        return False
    try:
        u = urllib.parse.urlsplit(endpoint)
        port = u.port
    except ValueError:
        return False
    host = u.hostname or ""
    return u.scheme == "https" and u.username is None and port in (None, 443) and any(
        host == h or (h.startswith(".") and host.endswith(h)) for h in PUSH_HOSTS)


class Doorbell:
    def __init__(self, gate, transport, contact: str | None = None):
        self.g = gate
        self.transport = transport
        self.contact = contact
        self.key_path = os.path.join(gate.data_dir, "doorbell-key.pem")
        self._threads: list[threading.Thread] = []
        self._failed: dict = {}     # doorbell -> the hour its last failure was logged
        self._last_ring = None      # when the bells were last rung
        self._ring_owed = False     # a ring that came too soon after it
        # What became of the last rings: kept in memory only and shown on the
        # page. An accepted ring writes no log line (a program that asks all
        # the time must not fill the log), so without this nobody could tell
        # a ring that was sent from one that was not. Found at the server trial.
        self._rings: list[dict] = []
        self._rings_lock = threading.Lock()
        self._key_lock = threading.Lock()
        gate.db.executescript(SCHEMA)

    def _key(self):
        """The signing key for the doorbell, made the first time it is needed.
        It can ring the bell and nothing else. One at a time: a ring is sent
        from its own thread, and two that both found no key would both make
        one."""
        with self._key_lock:
            return self._key_unlocked()

    def _key_unlocked(self):
        try:
            st = os.stat(self.key_path)
        except FileNotFoundError:
            key = ec.generate_private_key(ec.SECP256R1())
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
                f.flush()
                os.fsync(f.fileno())
            fsync_dir(self.g.data_dir)
            return key
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise PermissionError("the doorbell key is readable by other users")
        with open(self.key_path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), None)

    def public_key(self) -> str:
        """What the phone's browser needs to accept our rings."""
        return b64u(self._key().public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))

    def add(self, endpoint) -> dict:
        if not endpoint_ok(endpoint):
            raise Refused("bad_doorbell_address")
        g = self.g
        bell_id = sha256_hex(endpoint.encode())[:16]
        # a phone that turns its doorbell on again replaces its own entry
        if g.db.execute("SELECT COUNT(*) FROM doorbells WHERE id<>?",
                        (bell_id,)).fetchone()[0] >= MAX_DOORBELLS:
            raise Refused("too_many_doorbells")
        g.db.execute("INSERT OR REPLACE INTO doorbells(id,endpoint,added) VALUES(?,?,?)",
                     (bell_id, endpoint, g.clock()))
        return {"doorbell_id": bell_id}

    def remove(self, bell_id) -> dict:
        if self.g.db.execute("DELETE FROM doorbells WHERE id=?", (bell_id,)).rowcount != 1:
            raise Refused("unknown_doorbell")
        return {}

    def listed(self) -> list[dict]:
        return [{"id": r[0], "service": urllib.parse.urlsplit(r[1]).hostname, "added": r[2]}
                for r in self.g.db.execute("SELECT id, endpoint, added FROM doorbells "
                                           "ORDER BY added")]

    def _token(self, key, endpoint: str) -> str:
        u = urllib.parse.urlsplit(endpoint)
        # the service's address as a browser writes it: small letters, no ":443"
        claims = {"aud": f"https://{u.hostname}", "exp": int(time.time()) + TOKEN_SECONDS}
        if self.contact:
            claims["sub"] = self.contact
        head = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
        body = b64u(json.dumps(claims, separators=(",", ":")).encode())
        r, s = decode_dss_signature(key.sign(f"{head}.{body}".encode(),
                                             ec.ECDSA(hashes.SHA256())))
        return f"{head}.{body}." + b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    def ring(self):
        """Ring every registered doorbell, without holding anything up. Rings
        that come within RING_GAP_SECONDS of the last one are sent as one, a
        little later (see ring_again): the bell says only "look at the page",
        and a program that makes the gate ring all the time must not get the
        gate's bell switched off by the notification service."""
        if self.transport is None:
            return
        now = self.g.monotonic()
        if self._last_ring is not None and now - self._last_ring < RING_GAP_SECONDS:
            self._ring_owed = True
            return
        self._last_ring, self._ring_owed = now, False
        try:
            bells = self.g.db.execute("SELECT id, endpoint FROM doorbells").fetchall()
        except Exception:
            return
        if not bells:
            return
        record = {"at": self.g.clock(), "doorbells": {b[0]: ("sending", None) for b in bells}}
        with self._rings_lock:
            self._rings = (self._rings + [record])[-RINGS_KEPT:]
        t = threading.Thread(target=self._send, args=(bells, record), daemon=True)
        self._threads = [x for x in self._threads if x.is_alive()] + [t]
        t.start()

    def ring_again(self):
        """From the gate's tick: the one ring that stands for those held back."""
        if self._ring_owed and self.g.monotonic() - self._last_ring >= RING_GAP_SECONDS:
            self.ring()

    def recent(self) -> list[dict]:
        """The last rings, oldest first, and for each doorbell what the
        notification service answered: accepted, refused (with its number),
        gone (the phone's browser dropped the doorbell), not_reached, not_sent,
        or sending. Never an address."""
        with self._rings_lock:
            return [{"at": r["at"], "doorbells": [
                {"id": bell_id, "result": result, "detail": detail}
                for bell_id, (result, detail) in r["doorbells"].items()]} for r in self._rings]

    def _became(self, record, bell_id, result, detail=None):
        with self._rings_lock:
            record["doorbells"][bell_id] = (result, detail)

    def _send(self, bells, record):
        try:
            key = self._key()
            public = self.public_key()
        except Exception as e:
            for bell_id, _ in bells:
                self._became(record, bell_id, "not_sent", type(e).__name__)
            return
        for bell_id, endpoint in bells:
            try:
                headers = {"TTL": "900", "Urgency": "high", "Content-Length": "0",
                           "Authorization": f"vapid t={self._token(key, endpoint)}, k={public}"}
                status, _ = self.transport("POST", endpoint, headers, None, SEND_TIMEOUT)
            except Exception as e:
                self._became(record, bell_id, "not_reached", type(e).__name__)
                self._not_delivered(bell_id, type(e).__name__)
                continue
            if not isinstance(status, int) or isinstance(status, bool):
                status = 0
            self._became(record, bell_id, "accepted" if 200 <= status < 300 else
                         "gone" if status in (404, 410) else "refused", status)
            if not 200 <= status < 300 and status not in (404, 410):
                self._not_delivered(bell_id, status)
            if status in (404, 410):
                # the phone's browser has dropped this doorbell
                try:
                    self.g.db.execute("DELETE FROM doorbells WHERE id=?", (bell_id,))
                    self.g._safe_log("doorbell_gone", doorbell=bell_id)
                except Exception:
                    pass

    def _not_delivered(self, bell_id, why):
        """One line per doorbell and hour, so a bell that never arrives shows
        in the log without filling it."""
        hour = int(time.time() // 3600)
        if self._failed.get(bell_id) != hour:
            self._failed[bell_id] = hour
            try:
                self.g._safe_log("doorbell_not_delivered", doorbell=bell_id, why=why)
            except Exception:
                pass

    def wait(self, seconds: float = 5.0):
        for t in self._threads:
            t.join(seconds)
