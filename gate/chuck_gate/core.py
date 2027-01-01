"""The gate core: rules, operation list, per-app tokens and the log.

Two doors lead in. The laptop's door (`Gate.laptop`) takes paid calls and
nothing that changes the gate. The page (`Gate.phone`) is where every change
starts. The private network decides which device reaches which door; this
module keeps the two apart so that it can.
"""
from __future__ import annotations

import fcntl
import ipaddress
import json
import math
import os
import re
import shutil
import stat
import secrets
import sqlite3
import threading
import time
import urllib.parse

from .auditlog import AuditLog
from .budgets import Budgets
from .doorbell import Doorbell
from .errors import LogUnavailable, Refused
from .keys import KeyFile
from .oplist import OperationList
from .page import Phone
from .transport import NotSent
from .updates import Updates
from .util import sha256_hex

NOTE_MAX = 500
# Refusals that get their own log line, per minute. Past this they are counted
# in one line a minute, so nobody can fill the disk by being refused.
LINES_PER_MINUTE_NO_TOKEN = 20
LINES_PER_MINUTE_PER_APP = 60
LINES_PER_MINUTE_PAGE = 60
CERTIFICATE_NOTICE_SECONDS = 14 * 86400

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS apps (
    app_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, private INTEGER NOT NULL,
    token_hash TEXT, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS pairing (
    code_hash TEXT PRIMARY KEY, app_id TEXT NOT NULL, expires REAL NOT NULL,
    used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS grants (
    app_id TEXT NOT NULL, operation TEXT NOT NULL, PRIMARY KEY (app_id, operation));
CREATE TABLE IF NOT EXISTS owed_lines (
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, data TEXT NOT NULL);
"""


def _plain(value, limit: int = 60):
    """Words a caller chose, made safe to keep: short, and plain characters
    only, so a refusal line stays small whatever was sent."""
    if isinstance(value, str):
        return "".join(c if " " <= c <= "~" else "?" for c in value[:limit])
    if isinstance(value, (list, tuple)):
        return [_plain(v, limit) for v in value[:5]]
    return value


def _page_origin(page_origin) -> tuple[str, str]:
    """The page's address exactly as a browser reports it, and the name
    passkeys are tied to. Anything a browser would spell differently is
    refused at start, where it is noticed, instead of failing every approval."""
    bad = ValueError("page_origin must look like https://name.example")
    if not isinstance(page_origin, str):
        raise bad
    try:
        parts = urllib.parse.urlsplit(page_origin)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise bad from None
    if parts.scheme != "https" or not host or parts.path not in ("", "/") \
            or parts.query or parts.fragment or parts.username is not None \
            or parts.password is not None:
        raise bad
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("page_origin must be a name, not a number address: "
                         "passkeys do not work with number addresses")
    origin = f"https://{host}" + (f":{port}" if port not in (None, 443) else "")
    if page_origin.rstrip("/") != origin:
        raise ValueError(f"page_origin must be written the way a browser reports it: {origin}")
    return origin, host


# how many further reasons for a hold are kept beside the first
HOLD_REASONS_MORE = 4

class _Result:
    def __init__(self, cur):
        self.rows = cur.fetchall()
        self.rowcount = cur.rowcount
        self.lastrowid = cur.lastrowid

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows

    def __iter__(self):
        return iter(self.rows)


class DB:
    """The gate's state. One connection, and every use of it holds the gate's
    lock, so two requests at once can never mix."""

    def __init__(self, path: str, lock):
        self.lock = lock
        self.con = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.con.execute("PRAGMA synchronous=FULL")
        self.con.execute("PRAGMA secure_delete=ON")   # deleted rows are wiped, not just unlinked

    def execute(self, sql: str, args: tuple = ()) -> _Result:
        with self.lock:
            return _Result(self.con.execute(sql, args))

    def executescript(self, sql: str):
        with self.lock:
            self.con.executescript(sql)

    def close(self):
        with self.lock:
            self.con.close()


# what the system may say about which server this is: a short plain name
HOST_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")

class Gate:
    def __init__(self, data_dir: str, operations: OperationList, transport, *,
                 page_origin: str, setup_code: str | None = None, clock=time.time,
                 timeout: float = 60.0, approval_seconds: float = 900.0, doorbell=None,
                 disk_floor_bytes: int = 500_000_000, free_bytes=None,
                 heartbeat_seconds: float = 3600.0, gap_seconds: float | None = 9000.0,
                 program_dir: str | None = None, fetcher=None,
                 install_result: str | None = None, certificate_end=None,
                 push_transport=None, doorbell_contact: str | None = None,
                 test_mode: bool = False, monotonic=time.monotonic,
                 host_id_file: str | None = None):
        """`page_origin` is the page's web address, for example
        https://name.example. Passkeys are tied to it, so it is chosen once.
        `setup_code` is needed only the first time a new gate starts.

        `program_dir` is the folder of the installed release; with it the gate
        checks its own files at start. `fetcher` brings a release by its
        fingerprint. `certificate_end` says when the page's certificate ends.
        `push_transport` sends the doorbell. `test_mode` is shown on the status
        page: the provider connection is set up for the made-up provider.
        `host_id_file` is a file, written by the system and not by the gate,
        that names the server the gate runs on. The gate does not care what
        the name is, only whether it is the one it saw last."""
        self.host_id_file = host_id_file
        self.host_not_known = False
        self.heartbeat_seconds, self.gap_seconds = heartbeat_seconds, gap_seconds
        # a clock that only counts running time, never set by anyone: beside
        # the real clock it shows when the real clock was moved
        self.monotonic = monotonic
        self.certificate_end = certificate_end
        self.test_mode = test_mode
        self._start_options = (program_dir, fetcher, install_result, push_transport,
                               doorbell_contact)
        self.page_origin, self.rp_id = _page_origin(page_origin)
        self.approval_seconds = approval_seconds
        self.doorbell = doorbell
        self.data_dir = data_dir
        self.ops = operations
        self.transport = transport
        self.clock = clock
        self.timeout = timeout
        self.lock = threading.RLock()
        # Everything the gate writes is for the gate's own user only.
        os.umask(0o077)
        os.makedirs(data_dir, mode=0o700, exist_ok=True)
        st = os.stat(data_dir)
        if stat.S_IMODE(st.st_mode) & 0o077 or st.st_uid != os.geteuid():
            raise PermissionError("the gate's data folder is open to other users; "
                                  "refusing to start")
        for name in ("state.sqlite", "log.jsonl"):
            p = os.path.join(data_dir, name)
            if os.path.isfile(p) and stat.S_IMODE(os.stat(p).st_mode) & 0o077:
                raise PermissionError(f"{name} is readable by other users; refusing to start")
        # One gate per data folder: two would each keep their own place in the log.
        self._lockfile = open(os.path.join(data_dir, "gate.lock"), "w")
        try:
            fcntl.flock(self._lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._lockfile.close()
            raise RuntimeError("another gate is already running on this data folder") from None
        try:
            self._open(data_dir, operations, setup_code, clock, disk_floor_bytes, free_bytes)
        except BaseException:
            self._lockfile.close()
            raise

    def _open(self, data_dir, operations, setup_code, clock, disk_floor_bytes, free_bytes):
        self.disk_floor_bytes = disk_floor_bytes
        self.free_bytes = free_bytes or (lambda: shutil.disk_usage(data_dir).free)
        self.disk_low = False
        self._minute = None
        self._lines_this_minute = {}
        self._not_listed = {}
        self.keys = KeyFile(os.path.join(data_dir, "keys.json"))
        self.db = DB(os.path.join(data_dir, "state.sqlite"), self.lock)
        self.db.executescript(SCHEMA)
        self.log = AuditLog(os.path.join(data_dir, "log.jsonl"),
                            os.path.join(data_dir, "bodies"), clock, self.keys.secret_forms)
        saved = self._meta("log_at")
        if saved is not None:
            lines, head = saved.split(":")
            self.log.check_saved_head(head, int(lines))
        program_dir, fetcher, install_result, push_transport, contact = self._start_options
        self.budgets = Budgets(self)
        self.laptop = LaptopDoor(self)
        self.phone = Phone(self, setup_code)
        self.push = Doorbell(self, push_transport, contact)
        self.updates = Updates(self, program_dir, fetcher, install_result)
        self._started()

    def _started(self):
        unclear = self.budgets.recover_after_start()
        # an approved request that was running when the gate stopped did not finish
        stuck = [r[0] for r in self.db.execute("SELECT id FROM requests WHERE state='running'")]
        self.db.execute("UPDATE requests SET state='unclear' WHERE state='running'")
        # Looked at before this start writes its own first line: how long ago
        # was the last line? The gate writes one every hour, so a long silence
        # means it was off, or was brought back from an old backup.
        gap = self.clock() - self.log.last_ts if self.log.seq else 0
        if self.gap_seconds is not None and gap > self.gap_seconds:
            self.put_on_hold("the log was silent for a long time: the gate was off, "
                             "or was restored from a backup",
                             last_line_at=self.log.last_ts, silent_hours=round(gap / 3600, 1))
        self._check_host()
        # These lines are owed: if the log cannot take them now, they are
        # kept and written late, like the end of a paid call.
        if self.log.cut_bytes:
            self._owe("log_tail_cut", bytes=self.log.cut_bytes,
                      why="an unfinished line was found at the end of the log")
        self._owe("gate_started", operations=sorted(self.ops.operations))
        for rid in stuck:
            self._owe("request_ended_unclear", request_id=rid)
        for ledger_id in unclear:
            self._owe("moved_to_review", ledger=ledger_id,
                      why="the gate stopped while this call was running")
        self._write_owed()
        self.updates.check_at_start()
        self._last_heartbeat = self.clock()
        self._last_tick = (self.clock(), self.monotonic())

    def _read_host_id(self) -> str | None:
        try:
            with open(self.host_id_file, "rb") as f:
                raw = f.read(200)
            name = raw.decode("ascii").strip()
        except (OSError, ValueError):
            return None
        return name if HOST_ID.fullmatch(name) else None

    def _check_host(self):
        """A copy of the server's disk that is started as a new server (a
        restore) brings the gate's data along, and with them the name of the
        server they were last used on. The system tells the gate, in a file
        the gate cannot write, which server this is. Another name than last
        time means a restored or moved disk, however short the gap in the
        log: the gate goes on hold, as after a long silence. A name that
        cannot be read, where one was read before, holds as well: it cannot
        be ruled out. The very first name is only noted."""
        if not self.host_id_file:
            return
        seen, now = self._meta("host_id"), self._read_host_id()
        if now is None:
            self.host_not_known = True
            if seen is not None:
                self.put_on_hold("the gate cannot tell which server it runs on, so this "
                                 "may be a restored copy")
        elif seen is None:
            self._set_meta("host_id", now)
        elif seen != now:
            self.put_on_hold("this is not the server the gate last ran on: it was restored "
                             "from a copy, or its disk was moved to a new server")
            self._set_meta("host_id", now)

    def close(self):
        self._flush_not_listed(force=True)
        self.push.wait()
        self.db.close()
        self._lockfile.close()

    # ---- on hold ------------------------------------------------------------

    def hold(self) -> dict | None:
        """Why the gate is on hold, or None. On hold it makes no paid call and
        takes no request for approval. The page works, so the owner can put
        things right and resume."""
        raw = self._meta("hold")
        return json.loads(raw) if raw else None

    def put_on_hold(self, why: str, _from_page: bool = False, **detail):
        """A reason to hold that arrives while the gate is already on hold
        (a backup from the middle of an earlier hold, brought back) moves the
        hold's start to now: figures and recovery papers from before it no
        longer count for resuming. From the page's door, which anyone who
        reaches it can call again and again, that happens once per hold.
        The further reason is kept beside the first, for the page: a long
        silence and another server at one start are two things to know."""
        with self.lock:
            held = self.hold()
            if held is None:
                held = {"since": self.clock(), "why": why, **detail}
            elif _from_page and held.get("phone_said"):
                return
            else:
                held["since"] = self.clock()
                also = held.get("also", [])
                if why != held.get("why") and why not in also and len(also) < HOLD_REASONS_MORE:
                    held["also"] = also + [why]
            if _from_page:
                held["phone_said"] = True
            self._set_meta("hold", json.dumps(held))
            self._safe_log("gate_on_hold", why=why, **detail)
            # Nothing that waited outlives a hold (see the page's "resume"),
            # so it ends here and not only there: until the hold is lifted,
            # which can be days, its content would stay readable on the page
            # and its reminders would ring. After a restore that includes
            # requests that were denied or approved after the copy was made.
            self.phone.end_waiting("the gate is on hold")
        self.ring_doorbell()

    def must_serve(self):
        """Refuse anything that could lead to a paid call while the gate is on
        hold or its own files are not the approved release."""
        if self.updates.problem:
            raise Refused("release_mismatch")
        if self.hold() is not None:
            raise Refused("gate_on_hold")

    # ---- upkeep -------------------------------------------------------------

    def tick(self):
        """Called about twice a minute by the program that runs the gate.
        Each piece of upkeep runs whatever happened to the one before it; the
        first fault is passed on afterwards, for the log."""
        fault = None
        for step in (self._check_clock_jump, self.phone.expire_waiting, self._flush_not_listed,
                     self._heartbeat, self.phone.upkeep, self.updates.read_result,
                     self.push.ring_again):
            try:
                step()
            except Exception as e:
                fault = fault or e
        if fault is not None:
            raise fault

    def _check_clock_jump(self):
        """Since the last tick, half a minute ago, the clock moved on by hours
        more than the time that really passed while the gate ran: the server
        was frozen and woken, or its clock was wrong at start and has been
        set since. Either way the last hours are not known, as after a long
        silence in the log."""
        then, now = self._last_tick, (self.clock(), self.monotonic())
        self._last_tick = now
        jump = (now[0] - then[0]) - (now[1] - then[1])
        if self.gap_seconds is not None and jump > self.gap_seconds:
            self.put_on_hold("the clock jumped ahead: the server was frozen, or started "
                             "with a wrong clock", jump_hours=round(jump / 3600, 1))

    def _heartbeat(self):
        now = self.clock()
        if now - self._last_heartbeat >= self.heartbeat_seconds:
            self._last_heartbeat = now
            self._safe_log("heartbeat")
            self._check_certificate()

    def _check_certificate(self):
        """Once an hour: when does the page's certificate end? Under 14 days
        the phone is told, once a day."""
        if self.certificate_end is None:
            return
        try:
            end = float(self.certificate_end())
            if not math.isfinite(end):
                raise ValueError("not a time")
        except Exception as e:
            self._set_meta("certificate", json.dumps({"problem": type(e).__name__}))
            end = None
        else:
            self._set_meta("certificate", json.dumps({"ends": end}))
        day = int(self.clock() // 86400)
        if (end is None or end - self.clock() < CERTIFICATE_NOTICE_SECONDS) \
                and self._meta("certificate_notice_day") != str(day):
            self._set_meta("certificate_notice_day", day)
            self._safe_log("alert", what="certificate_ends_soon" if end else
                           "certificate_not_valid", ends=end)
            self.ring_doorbell()

    # ---- small helpers ----------------------------------------------------

    def _meta(self, key: str, default=None):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def _set_meta(self, key: str, value):
        self.db.execute("INSERT INTO meta(key,value) VALUES(?,?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))

    def write_log(self, kind: str, **data) -> int:
        with self.lock:
            seq = self.log.append(kind, **data)
            # the count and the fingerprint are saved as ONE value: a stop
            # between two saves would leave a pair that matches no log
            self._set_meta("log_at", f"{self.log.seq}:{self.log.head}")
            return seq

    def ring_doorbell(self):
        """Tell the phone that something is waiting. No details are sent."""
        if self.doorbell is not None:
            try:
                self.doorbell()
            except Exception:
                pass
        push = getattr(self, "push", None)
        if push is not None:
            push.ring()

    def must_log(self, kind: str, **data) -> int:
        """For anything that changes the gate: the line is written first, and
        if it cannot be written the change does not happen."""
        try:
            return self.write_log(kind, **data)
        except LogUnavailable:
            raise Refused("log_unavailable") from None

    def refuse(self, door: str, code: str, _always: bool = False, **detail) -> dict:
        """Every refusal goes through here, so every refusal has a log line.
        One exception: a caller who is refused again and again gets a line for
        the first few each minute, and the rest are counted in one line. That
        holds at both doors. `_always` is for the lines the gate writes on its
        own account (an approval that ran out of time), which no caller can
        multiply."""
        if door == "laptop":
            detail = {k: _plain(v) for k, v in detail.items()}
            source = detail.get("app") or "no token"
            if not self._may_list(source):
                return {"ok": False, "error": code, "log_seq": None, "counted": True}
        elif not _always and not self._may_list("page"):
            return {"ok": False, "error": code, "log_seq": None, "counted": True}
        try:
            seq = self.write_log("refused", door=door, error=code, **detail)
        except LogUnavailable:
            seq = None
        return {"ok": False, "error": code, "log_seq": seq}

    def _may_list(self, source: str) -> bool:
        with self.lock:
            self._flush_not_listed()
            limit = LINES_PER_MINUTE_NO_TOKEN if source == "no token" else \
                LINES_PER_MINUTE_PAGE if source == "page" else LINES_PER_MINUTE_PER_APP
            if self.disk_low and source != "page":
                limit = 0       # what is left of the disk is kept for the page
            used = self._lines_this_minute.get(source, 0)
            if used >= limit:
                self._not_listed[source] = self._not_listed.get(source, 0) + 1
                return False
            self._lines_this_minute[source] = used + 1
            return True

    def _flush_not_listed(self, force: bool = False):
        """Once a minute: one line for the refusals that got none, and a look
        at the free disk space."""
        with self.lock:
            minute = int(self.clock() // 60)
            if minute == self._minute and not force:
                return
            counted, self._not_listed, self._lines_this_minute = self._not_listed, {}, {}
            previous, self._minute = self._minute, minute
            for source, n in sorted(counted.items()):
                self._safe_log("refusals_counted", source=source, count=n, minute=previous)
            self.disk_ok()
            self._write_owed()

    def disk_ok(self) -> bool:
        """Look at the free disk space now. Below the floor, nothing new that
        takes room is accepted from the laptop: what is left is kept so the
        page still works."""
        with self.lock:
            try:
                low = self.free_bytes() < self.disk_floor_bytes
            except OSError:
                low = True
            if low and not self.disk_low:
                self._safe_log("alert", what="disk_space_low")
                self.ring_doorbell()
            self.disk_low = low
            return not low

    def _owe(self, kind: str, **data):
        try:
            self.write_log(kind, **data)
        except LogUnavailable:
            self.db.execute("INSERT INTO owed_lines(kind,data) VALUES(?,?)",
                            (kind, json.dumps(data)))

    def _write_owed(self, fresh: tuple = ()) -> dict:
        """Write the lines the log is owed (see _finish_call). Returns the
        line number of each one written. A line that could not be written
        when its call ended says so."""
        written = {}
        with self.lock:
            for row_id, kind, data in self.db.execute(
                    "SELECT id, kind, data FROM owed_lines ORDER BY id").fetchall():
                extra = {} if row_id in fresh else {"written_late": True}
                try:
                    written[row_id] = self.write_log(kind, **json.loads(data), **extra)
                except LogUnavailable:
                    break
                self.db.execute("DELETE FROM owed_lines WHERE id=?", (row_id,))
        return written

    def _finish_call(self, ledger: int, state: str, actual, kind: str, line: dict,
                     stop: dict | None = None):
        """The end of a paid call, in one step: the money, the stop of an
        operation that cost more than its worst case, and a note of the log
        line that is owed. They are saved together, so a power loss cannot
        keep one and lose another. Then the line is written; if it cannot be
        written now, it is written late, as soon as the log works again.
        Returns the line's number, or None."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if stop:
                    # the worst case is wrong: nobody uses the operation until
                    # the owner has looked
                    self.db.execute(
                        "INSERT OR IGNORE INTO stopped_ops(operation,why,at) VALUES(?,?,?)",
                        (stop["operation"], stop["why"], self.clock()))
                self.budgets.finish(ledger, state, actual)
                owed = [self.db.execute("INSERT INTO owed_lines(kind,data) VALUES(?,?)",
                                        (kind, json.dumps(line))).lastrowid]
                if stop:
                    owed.append(self.db.execute(
                        "INSERT INTO owed_lines(kind,data) VALUES(?,?)",
                        ("operation_stopped", json.dumps(stop))).lastrowid)
                    # requests waiting for approval of this operation could not
                    # run any more: they leave the phone now, not at the tap
                    gone = json.dumps({"ok": False, "error": "operation_stopped"})
                    for (rid,) in self.db.execute(
                            "SELECT id FROM requests WHERE state='waiting' AND operation=?",
                            (stop["operation"],)).fetchall():
                        self.db.execute("UPDATE requests SET state='cancelled', result=? "
                                        "WHERE id=?", (gone, rid))
                        owed.append(self.db.execute(
                            "INSERT INTO owed_lines(kind,data) VALUES(?,?)",
                            ("approval_cancelled", json.dumps(
                                {"request_id": rid, "why": "its operation was stopped",
                                 "operation": stop["operation"]}))).lastrowid)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            written = self._write_owed(tuple(owed))
        if stop or owed[0] not in written:
            self.ring_doorbell()
        return written.get(owed[0])

    def app_by_token(self, token) -> dict | None:
        if not isinstance(token, str) or not token:
            return None
        row = self.db.execute(
            "SELECT app_id, name, private FROM apps WHERE token_hash=?",
            (sha256_hex(token.encode()),)).fetchone()
        return {"app_id": row[0], "name": row[1], "private": bool(row[2])} if row else None

    def scrub(self, text: str) -> tuple[str, bool]:
        """Remove any spelling of any key from a text."""
        found = False
        for form in sorted(self.keys.secret_forms(), key=len, reverse=True):
            if form in text:
                text = text.replace(form, "[key withheld]")
                found = True
        return text, found

    # ---- the paid call ----------------------------------------------------

    def check_call(self, app: dict, operation, body):
        """Everything that can be decided before any money or network."""
        self.must_serve()
        op = self.ops.operations.get(operation) if isinstance(operation, str) else None
        if op is None:
            raise Refused("unknown_operation")
        if not self.db.execute("SELECT 1 FROM grants WHERE app_id=? AND operation=?",
                               (app["app_id"], op.name)).fetchone():
            raise Refused("operation_not_allowed", operation=op.name)
        if self.db.execute("SELECT 1 FROM stopped_ops WHERE operation=?",
                           (op.name,)).fetchone():
            raise Refused("operation_stopped", operation=op.name)
        self.phone.provider_may_be_used(op.provider.name)
        data, model, limits = self.ops.check_body(op, body)
        worst = self.ops.worst_case_micro(op, model, limits)
        return op, data, model, limits, worst

    def run_call(self, door: str, app: dict, op, data: bytes, model: str, limits: dict,
                 worst: int, over_per_call_ok: bool = False,
                 request_id: str | None = None, standing_id: str | None = None) -> dict:
        """Make one paid call. The key is added here and nowhere else.
        `standing_id`: private data that goes out under a standing approval,
        not under the owner's own approval of this one request; its size is
        counted against that approval's amount for the day."""
        # asked again here, at the last moment: a hold, a pause or a
        # provider's stop that came after the first check still stops this call
        self.must_serve()
        self.phone.app_may_call(app)
        self.phone.provider_may_be_used(op.provider.name)
        if self.clock() < self.log.last_ts:
            # the clock was set back: a "new day" must not give a fresh budget
            raise Refused("clock_behind")
        key = self.keys.get(op.provider.name)
        if not key:
            raise Refused("no_key", provider=op.provider.name)
        if self.log.broken:
            raise Refused("log_unavailable")
        if not self.disk_ok():
            raise Refused("disk_low")
        # Calls from the laptop are held to a few at a time per operation, so
        # that if a provider bills more than the worst case, only that many
        # calls can overrun before the operation is stopped. An approved call
        # is not held back: each one takes a tap on the phone.
        counted_on = self.phone.count_standing(standing_id, len(data)) if standing_id else None
        try:
            ledger = self.budgets.reserve(app, op, worst, over_per_call_ok,
                                          op.max_in_flight if door == "laptop" else None)
        except BaseException:
            if standing_id:
                self.phone.uncount_standing(counted_on, len(data))  # nothing was sent
            raise
        ctx = dict(app=app["app_id"], app_name=app["name"], operation=op.name, model=model,
                   ledger=ledger)
        if request_id:
            ctx["request_id"] = request_id
        if standing_id:
            ctx["standing"] = standing_id
        try:
            with self.lock:
                body_hash = self.log.store_body(data)
                start = self.write_log("call_start", body=body_hash, bytes=len(data),
                                       worst_micro=worst, **ctx)
        except LogUnavailable:
            self.budgets.release(ledger)    # nothing was sent
            if standing_id:
                self.phone.uncount_standing(counted_on, len(data))
            raise Refused("log_unavailable") from None
        headers = {"Content-Type": "application/json", **op.extra_headers,
                   op.provider.auth_header: op.provider.auth_prefix + key}
        try:
            status, raw = self.transport(op.method, op.url, headers,
                                         data if op.method == "POST" else None, self.timeout)
        except NotSent as e:
            # no connection was made, so nothing was sent and nothing charged
            if standing_id:
                self.phone.uncount_standing(counted_on, len(data))
            return self._ended(door, ledger, "released", 0, "provider_not_reached", start, ctx,
                               reason=str(e)[:80], freed_micro=worst)
        except Exception as e:  # the connection died: nobody knows what was charged
            return self._ended(door, ledger, "review", None, "provider_unclear", start, ctx,
                               reason=type(e).__name__, counted_micro=worst)
        # From here on the provider has answered. Whatever goes wrong while
        # the answer is read (one nested too deep for the reader, say) must
        # still end the call: left as it is, the money would stay reserved,
        # the operation would count as busy until the gate's next start, and
        # the log would have a start without an end. What was charged is not
        # known then: counted in full, and into the owner's review.
        try:
            text, leaked = self.scrub(raw.decode("utf-8", "replace"))
            try:
                answer = json.loads(text)
                # look again after decoding, in case only part of the key was escaped
                decoded, found = self.scrub(json.dumps(answer, ensure_ascii=False))
                if found:
                    text, leaked = decoded, True
            except ValueError:
                answer = None
            answer_hash = self._store_answer(text)
            cost = state = stop = None
            clear_refusal = status in op.provider.refused_before_work
            if not clear_refusal and 200 <= status < 300:
                usage = self.ops.real_usage(op, model, answer)
                if usage is None:
                    # the answer does not say what it cost: counted in full until reviewed
                    cost, state = None, "review"
                else:
                    cost, state = self.ops.cost_of(op, model, usage), "settled"
                    over = {u: n for u, n in usage.items() if n > limits[u]}
                    if over or cost > worst:
                        stop = dict(operation=op.name, why="cost more than its worst case",
                                    cost_micro=cost, worst_micro=worst, over_units=over,
                                    app=app["app_id"], model=model, ledger=ledger)
        except Exception as e:
            return self._ended(door, ledger, "review", None, "provider_unclear", start, ctx,
                               status=status, reason="answer_not_read:" + type(e).__name__,
                               counted_micro=worst)
        if clear_refusal:
            # a clear refusal before any work: the reservation is freed
            return self._ended(door, ledger, "released", 0, "provider_refused", start, ctx,
                               status=status, answer=answer_hash, freed_micro=worst)
        if not 200 <= status < 300:
            return self._ended(door, ledger, "review", None, "provider_unclear", start, ctx,
                               status=status, answer=answer_hash, counted_micro=worst)
        if leaked:
            return self._ended(door, ledger, state, cost, "answer_withheld", start, ctx,
                               stop=stop, answer=answer_hash, cost_micro=cost)
        seq = self._finish_call(ledger, state, cost, "call_done",
                                dict(start=start, status=status, answer=answer_hash,
                                     cost_micro=cost, to_review=cost is None, **ctx), stop)
        return {"ok": True, "status": status, "answer": answer if answer is not None else text,
                "cost_micro": cost, "log_seq": seq}

    def _store_answer(self, text: str):
        try:
            return self.log.store_body(text.encode())
        except LogUnavailable:
            return None

    def _safe_log(self, kind: str, **data):
        try:
            return self.write_log(kind, **data)
        except LogUnavailable:
            return None

    def _ended(self, door: str, ledger: int, state: str, actual, code: str, start: int,
               ctx: dict, stop: dict | None = None, **detail) -> dict:
        """A paid call that ended without an answer for the caller."""
        seq = self._finish_call(ledger, state, actual, "refused",
                                dict(door=door, error=code, start=start, **ctx, **detail), stop)
        return {"ok": False, "error": code, "log_seq": seq}


class LaptopDoor:
    """The only requests the laptop can make. A name that is not in REQUESTS
    does not exist at this door."""

    REQUESTS = {
        "pair": {"code"},
        "call": {"operation", "body", "needs_approval", "private", "note"},
        "collect": {"request_id"},
        "log": {"after"},
        "door_check": {"reached"},
    }
    NO_TOKEN = {"pair"}

    def __init__(self, gate: Gate):
        self.g = gate

    def handle(self, name, token=None, payload=None) -> dict:
        g = self.g
        payload = {} if payload is None else payload
        if not isinstance(name, str) or name not in self.REQUESTS:
            return g.refuse("laptop", "no_such_request", request=str(name)[:60])
        if not isinstance(payload, dict):
            return g.refuse("laptop", "bad_request", request=name)
        extra = set(payload) - self.REQUESTS[name]
        if extra:
            return g.refuse("laptop", "unknown_field", request=name, count=len(extra),
                            fields=sorted(_plain(str(k), 40) for k in extra)[:5])
        if not g.phone.ready:
            return g.refuse("laptop", "setup_not_finished", request=name)
        app = None
        if name not in self.NO_TOKEN:
            app = g.app_by_token(token)
            if app is None:
                return g.refuse("laptop", "bad_token", request=name)
        who = {"app": app["app_id"], "app_name": app["name"]} if app else {}
        try:
            # text that cannot be written down as UTF-8 is not a request
            json.dumps(payload, ensure_ascii=False).encode("utf-8")
            return getattr(self, "_" + name)(app, payload)
        except Refused as r:
            out = g.refuse("laptop", r.code, request=name, **who, **r.detail)
            # besides the code, only what the refusing place chose to tell
            return {**r.answer, **out}
        except (UnicodeEncodeError, RecursionError):
            return g.refuse("laptop", "bad_request", request=name, **who)
        except Exception as e:      # a fault in the gate: still an answer and a log line
            return g.refuse("laptop", "internal_error", request=name,
                            fault=type(e).__name__, **who)

    def _pair(self, app, p) -> dict:
        g = self.g
        code = p.get("code")
        if not isinstance(code, str):
            raise Refused("bad_pairing_code")
        code = code.strip().upper().replace("-", "").replace(" ", "")
        now = g.clock()
        with g.lock:
            g.db.execute("BEGIN IMMEDIATE")
            try:
                row = g.db.execute("SELECT app_id, expires, used FROM pairing WHERE code_hash=?",
                                   (sha256_hex(code.encode()),)).fetchone()
                if row is None or row[2] or now > row[1]:
                    # A code is 10 characters out of 30 and lives ten minutes:
                    # it cannot be found by guessing. Wrong guesses change
                    # nothing, so a laptop program cannot cancel other codes.
                    g.db.execute("COMMIT")
                    raise Refused("bad_pairing_code",
                                  why="unknown" if row is None else "used" if row[2] else "expired")
                token = "cgt_" + secrets.token_urlsafe(32)
                g.db.execute("UPDATE pairing SET used=1 WHERE code_hash=?",
                             (sha256_hex(code.encode()),))
                g.db.execute("UPDATE apps SET token_hash=? WHERE app_id=?",
                             (sha256_hex(token.encode()), row[0]))
                seq = g.must_log("token_collected", app=row[0])   # no line, no token
                g.db.execute("COMMIT")
            except Refused as r:
                if r.code == "log_unavailable":
                    g.db.execute("ROLLBACK")
                raise
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        return {"ok": True, "token": token, "log_seq": seq}

    def _call(self, app, p) -> dict:
        g = self.g
        g.phone.app_may_call(app)       # a paused app is refused before anything is looked at
        op, data, model, limits, worst = g.check_call(app, p.get("operation"), p.get("body"))
        marked, private, note = p.get("needs_approval"), p.get("private"), p.get("note", "")
        # only a real true or false counts: 1, "yes" and the like are refused
        if not (marked is None or type(marked) is bool) or \
                not (private is None or type(private) is bool) \
                or not isinstance(note, str) or len(note) > NOTE_MAX:
            raise Refused("bad_request")
        reasons = []
        if marked is True:
            reasons.append("the app marked it as needing approval")
        # "Private" comes from the token. The caller can add it, never remove it.
        standing = None
        if app["private"] or private is True:
            standing, why = g.phone.standing_for(app, op, len(data))
            if standing is None:
                reasons.append(why)
        caps = g.db.execute("SELECT per_call FROM budgets WHERE app_id=?",
                            (app["app_id"],)).fetchone()
        if caps is not None and worst > caps[0]:
            reasons.append("over the app's per-call limit")
        if reasons:
            return g.phone.create_waiting(app, op, data, model, worst, reasons, note)
        return g.run_call("laptop", app, op, data, model, limits, worst, standing_id=standing)

    def _collect(self, app, p) -> dict:
        return self.g.phone.collect(app, p.get("request_id"))

    def _door_check(self, app, p) -> dict:
        return self.g.phone.laptop_door_report(app, p.get("reached"))

    def _log(self, app, p) -> dict:
        after = p.get("after", 0)
        if isinstance(after, bool) or not isinstance(after, int) or after < 0:
            raise Refused("bad_request")
        return {"ok": True, "lines": self.g.log.read_lines(after), "head": self.g.log.head}
