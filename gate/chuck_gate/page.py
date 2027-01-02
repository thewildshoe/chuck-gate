"""The page: what only the phone can reach.

Reading is free. Everything that changes the gate, and every approval, needs
an answer from a registered approver (a passkey), bound to that one exact
change or request. Saying no to a waiting request needs no passkey: it can
only stop a call, never cause one.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import inspect
import json
import os
import secrets
import sqlite3
import datetime
import re
import time
import zoneinfo

from . import webauthn
from .auditlog import REMOVED
from .budgets import is_amount
from .errors import LogUnavailable, Refused
from .keys import acceptable_key
from .util import b64u, new_id, sha256_hex

PAIRING_SECONDS = 600
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"
SETUP_SECONDS = 3600
SETUP_CODE_MIN = 20
REGISTER_SECONDS = 600
RECOVERY_WAIT_SECONDS = 24 * 3600
# An approver that came from a recovery paper cannot remove an older approver
# for this long after it starts to work. If a paper was stolen, the owner's
# own passkey cannot be taken away before the owner has had a week to notice.
RECOVERED_REMOVE_WAIT_SECONDS = 7 * 24 * 3600
RECOVERY_WRONG_LIMIT = 5
RECOVERY_LOCK_SECONDS = 3600
# The weekly comparison by hand: how old a provider's typed figure may be
# before the page asks again, and how far above the gate's own count it may
# be before spending at that provider stops (until the owner sets another).
COMPARISON_SECONDS = 7 * 24 * 3600
# A finished month's final figure is asked for from the second day (UTC) of the
# next month: on the first, a provider's usage page may still be filling in.
FINAL_FIGURE_FROM_DAY = 2
# The old account's last figure, asked after the key of a new account was
# entered, is taken from this long after the change, for the same reason: it
# is taken once (review of 2027-01-02, finding 14).
OLD_ACCOUNT_FIGURE_WAIT_SECONDS = 24 * 3600.0
# A standing approval for private data ends, and lets out only so much a day.
# The owner sets both; these are only the widest values the gate takes.
STANDING_DAYS_MAX = 366
STANDING_DAILY_BYTES_MAX = 10 ** 12
COMPARISON_TOLERANCE_MICRO = 1_000_000
CLEAR_ALL_MAX = 200
EPOCH_MAX = 2**53 - 1    # the largest count a browser keeps exactly
EPOCH_STEP = 10**6       # how far one report from a phone can move the gate's count
NOTE_MAX = 500
# Requests that wait for the owner (design, "Changes on 2026-12-31").
# How long one waits is fixed per operation in the operation list.
WAIT_SECONDS = {"long": 24 * 3600.0, "short": 900.0}
# Flood protection: how many of one app may wait at once, and how many times
# one app may ask in any 24 hours, whatever became of its requests.
MAX_WAITING_PER_APP = 5
ASKS_PER_DAY = 20
ASKS_WINDOW_SECONDS = 24 * 3600.0
# One reminder per request, this long before its end. A long request's
# reminder that would fall in the owner's quiet hours rings this long before
# they begin instead: earlier, never dropped, never at night.
REMINDER_BEFORE_END = {"long": 2 * 3600.0, "short": 300.0}
REMINDER_BEFORE_QUIET = 3600.0
# With quiet hours of at most half a day, the moved reminder of a request
# that waits a day always comes after the request arrived.
QUIET_MINUTES_MAX = 12 * 60
_HHMM = re.compile(r"^([01][0-9]|2[0-3]):([0-5][0-9])$")
_ZONE = re.compile(r"^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$")
LOG_LINES_SHOWN = 30
TEST_RING_GAP_SECONDS = 60.0
# The laptop's own check whether it can reach the page's door (decision C):
# a laptop that says it can is logged and rung for at most once a day per app.
# The page's warning stays this long after the last such report, also when
# the laptop says "closed" since: its later word does not take it back.
DOOR_ALERT_GAP_SECONDS = 24 * 3600.0
DOOR_WARNING_SECONDS = 7 * 24 * 3600.0
# when older parts of the log are removed: how long a stored result that the
# laptop has not collected yet is still kept, counted from the end of the
# request's waiting time
RESULT_KEPT_UNCOLLECTED_SECONDS = 7 * 24 * 3600.0
_CODE = re.compile(r"^[a-z0-9_]{1,40}$")
_HEX = re.compile(r"^[0-9a-f]{8,64}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvers (
    cred_id TEXT PRIMARY KEY, public_key BLOB NOT NULL, alg INTEGER NOT NULL,
    sign_count INTEGER NOT NULL, added REAL NOT NULL, active_from REAL NOT NULL,
    source TEXT NOT NULL, backup_eligible INTEGER NOT NULL, backed_up INTEGER NOT NULL,
    wait_until REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS challenges (
    subject TEXT PRIMARY KEY, challenge BLOB NOT NULL, bound TEXT NOT NULL,
    expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS stopped_ops (
    operation TEXT PRIMARY KEY, why TEXT NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS changes (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, params TEXT NOT NULL, fingerprint TEXT NOT NULL,
    expires REAL NOT NULL, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY, app_id TEXT NOT NULL, operation TEXT NOT NULL, model TEXT NOT NULL,
    body BLOB NOT NULL, body_hash TEXT NOT NULL, worst INTEGER NOT NULL, reasons TEXT NOT NULL,
    note TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, state TEXT NOT NULL,
    refused_while_waiting INTEGER NOT NULL DEFAULT 0, result TEXT);
-- a result the laptop's door handed out at least once (a table of its own, so
-- that a release from before it reads `requests` as it always did)
CREATE TABLE IF NOT EXISTS results_handed (request_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS standing (
    id TEXT PRIMARY KEY, app_id TEXT NOT NULL, operation TEXT NOT NULL,
    max_bytes INTEGER NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS standing_limits (
    standing_id TEXT PRIMARY KEY, ends REAL NOT NULL, daily_bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS standing_use (
    standing_id TEXT NOT NULL, day TEXT NOT NULL, bytes INTEGER NOT NULL,
    PRIMARY KEY (standing_id, day));
CREATE TABLE IF NOT EXISTS standing_day (
    app_id TEXT NOT NULL, operation TEXT NOT NULL, day TEXT NOT NULL, bytes INTEGER NOT NULL,
    PRIMARY KEY (app_id, operation, day));
CREATE TABLE IF NOT EXISTS paused_apps (app_id TEXT PRIMARY KEY, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_codes (
    code_hash TEXT PRIMARY KEY, state TEXT NOT NULL, batch TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS provider_figures (
    provider TEXT PRIMARY KEY, month TEXT NOT NULL, micro INTEGER NOT NULL,
    gate_micro INTEGER NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS stopped_providers (
    provider TEXT PRIMARY KEY, why TEXT NOT NULL, at REAL NOT NULL,
    difference INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS request_rings (
    request_id TEXT PRIMARY KEY, wait TEXT NOT NULL, arrival_rang INTEGER NOT NULL,
    reminder_rang INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS final_figures (
    provider TEXT NOT NULL, month TEXT NOT NULL, micro INTEGER NOT NULL,
    gate_micro INTEGER NOT NULL, at REAL NOT NULL, PRIMARY KEY(provider, month));
"""


def page_request(fn):
    """A request the page can make. A refusal is logged and returned as a
    short code, like at the laptop's door."""
    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        try:
            out = fn(self, *args, **kwargs)
            return {"ok": True, **(out or {})}
        except Refused as r:
            return self.g.refuse("page", r.code, _always=r.always, request=fn.__name__,
                                 **r.detail)
        except Exception as e:      # a fault in the gate: still an answer and a log line
            return self.g.refuse("page", "internal_error", request=fn.__name__,
                                 fault=type(e).__name__)
    wrapper.is_page_request = True
    return wrapper


def _norm_code(code) -> str:
    if not isinstance(code, str):
        return ""
    return code.strip().upper().replace("-", "").replace(" ", "")


def _new_code(length: int, group: int = 5) -> str:
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(length))
    return "-".join(raw[i:i + group] for i in range(0, length, group))


def _setup_hash(code: str, salt: bytes) -> str:
    return hashlib.scrypt(code.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()


class Phone:
    def __init__(self, gate, setup_code: str | None):
        self.g = gate
        self._signer = None     # the approver that confirmed the change being made
        gate.db.executescript(SCHEMA)
        self._move_standing_counts()
        self._finish_key_changes()
        if gate._meta("first_start") is None:
            # A new gate knows nothing. Its only root of trust is the setup
            # code the owner made up when creating the server.
            if not isinstance(setup_code, str) or len(setup_code) < SETUP_CODE_MIN:
                raise ValueError("a new gate needs a setup code of at least 20 characters")
            salt = os.urandom(16)
            gate._set_meta("setup_salt", salt.hex())
            gate._set_meta("setup_hash", _setup_hash(setup_code, salt))
            gate._set_meta("setup_state", "await_approver")
            gate._set_meta("first_start", gate.clock())

    # ---- shared checks ----------------------------------------------------

    @property
    def ready(self) -> bool:
        return self.g._meta("setup_state") == "ready"

    def _clock_ok(self):
        """If the server's clock is behind its own log, something set it back.
        No approval is accepted until the clock has passed the last log line."""
        if self.g.clock() < self.g.log.last_ts:
            raise Refused("clock_behind")

    def _new_challenge(self, subject: str, *bound: str, seconds: float) -> str:
        """A fresh random number, mixed with what it is for."""
        nonce = secrets.token_bytes(32)
        what = "|".join(bound)
        challenge = hashlib.sha256(nonce + what.encode()).digest()
        # what the number is for is kept beside it, and compared again when
        # the answer comes back
        self.g.db.execute(
            "INSERT INTO challenges(subject,challenge,bound,expires,used) VALUES(?,?,?,?,0) "
            "ON CONFLICT(subject) DO UPDATE SET challenge=excluded.challenge, "
            "bound=excluded.bound, expires=excluded.expires, used=0",
            (subject, challenge, what, self.g.clock() + seconds))
        return b64u(challenge)

    def _take_challenge(self, subject: str, bound: str) -> bytes:
        """Each number works once, whether the answer turns out right or wrong."""
        g = self.g
        with g.lock:
            row = g.db.execute("SELECT challenge, expires, used, bound FROM challenges "
                               "WHERE subject=?", (subject,)).fetchone()
            if row is None:
                raise Refused("no_challenge")
            if row[2]:
                raise Refused("challenge_used")
            g.db.execute("UPDATE challenges SET used=1 WHERE subject=?", (subject,))
            if g.clock() > row[1]:
                raise Refused("challenge_expired")
            if not hmac.compare_digest(row[3].encode(), bound.encode()):
                # what was shown when the number was made is not what is stored now
                raise Refused("request_changed")
            return bytes(row[0])

    def _check_approver(self, subject: str, bound: str, answer) -> str:
        g = self.g
        self._clock_ok()
        challenge = self._take_challenge(subject, bound)
        cred_id = answer.get("id") if isinstance(answer, dict) else None
        row = g.db.execute(
            "SELECT public_key, alg, sign_count, active_from, backup_eligible, backed_up "
            "FROM approvers WHERE cred_id=?",
            (cred_id if isinstance(cred_id, str) else "",)).fetchone()
        if row is None:
            raise Refused("unknown_approver")
        if g.clock() < row[3]:
            raise Refused("approver_not_active_yet")
        cred = webauthn.Credential(cred_id, bytes(row[0]), row[1], row[2],
                                   bool(row[4]), bool(row[5]))
        try:
            count, backed_up = webauthn.check_answer(cred, answer, challenge,
                                                     g.page_origin, g.rp_id)
        except webauthn.BadAnswer as e:
            raise Refused("bad_approver_answer", why=str(e)) from None
        g.db.execute("UPDATE approvers SET sign_count=?, backed_up=? WHERE cred_id=?",
                     (count, int(backed_up), cred_id))
        return cred_id

    def _check_registration(self, reg_id, registration) -> webauthn.Credential:
        challenge = self._take_challenge(f"register:{reg_id}", f"register|{reg_id}")
        try:
            cred = webauthn.check_registration(registration, challenge,
                                               self.g.page_origin, self.g.rp_id)
        except webauthn.BadAnswer as e:
            raise Refused("bad_registration", why=str(e)) from None
        if self.g.db.execute("SELECT 1 FROM approvers WHERE cred_id=?",
                             (cred.credential_id,)).fetchone():
            raise Refused("bad_registration", why="already registered")
        return cred

    def _add_approver(self, cred: webauthn.Credential, active_from: float, source: str,
                      wait_until: float = 0):
        self.g.db.execute(
            "INSERT INTO approvers(cred_id,public_key,alg,sign_count,added,active_from,source,"
            "backup_eligible,backed_up,wait_until) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (cred.credential_id, cred.public_key, cred.alg, cred.sign_count, self.g.clock(),
             active_from, source, int(cred.backup_eligible), int(cred.backed_up), wait_until))

    def _wait_until(self, cred_id) -> float:
        row = self.g.db.execute("SELECT wait_until FROM approvers WHERE cred_id=?",
                                (cred_id,)).fetchone()
        return row[0] if row else 0

    # ---- first setup ------------------------------------------------------

    @page_request
    def begin_registration(self):
        reg_id = new_id()
        challenge = self._new_challenge(f"register:{reg_id}", "register", reg_id,
                                        seconds=REGISTER_SECONDS)
        return {"registration_id": reg_id, "challenge": challenge, "rp_id": self.g.rp_id}

    @page_request
    def setup_register(self, setup_code, registration_id, registration):
        """Register the first approver on a fresh gate, with the setup code."""
        g = self.g
        self._clock_ok()
        with g.lock:
            if g._meta("setup_state") != "await_approver":
                raise Refused("setup_closed")
            if g.clock() - float(g._meta("first_start")) > SETUP_SECONDS:
                raise Refused("setup_too_late")
            given = _setup_hash(setup_code if isinstance(setup_code, str) else "",
                                bytes.fromhex(g._meta("setup_salt")))
            if not hmac.compare_digest(given, g._meta("setup_hash")):
                raise Refused("bad_setup_code")
            cred = self._check_registration(registration_id, registration)
            g.must_log("approver_registered", approver=cred.credential_id, source="setup",
                       can_be_copied=cred.backup_eligible)
            # saved together: a stop half-way leaves setup open, never half done
            g.db.execute("BEGIN IMMEDIATE")
            try:
                self._add_approver(cred, g.clock(), "setup")
                g._set_meta("setup_state", "await_recovery")    # the code is now used up
                g._set_meta("setup_hash", "")
                codes = self._issue_recovery_codes()
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        return {"approver": cred.credential_id, "recovery_codes": codes}

    def _issue_recovery_codes(self) -> list[str]:
        g = self.g
        g.db.execute("DELETE FROM recovery_codes WHERE state='pending'")
        batch, codes = new_id(), [_new_code(20), _new_code(20)]
        for c in codes:
            g.db.execute("INSERT INTO recovery_codes(code_hash,state,batch) VALUES(?,'pending',?)",
                         (sha256_hex(_norm_code(c).encode()), batch))
        return codes

    @page_request
    def confirm_recovery_codes(self, first, second):
        """The owner types both new codes back. Only then do they count, and
        only then is setup finished."""
        g = self.g
        with g.lock:
            pending = {r[0] for r in g.db.execute(
                "SELECT code_hash FROM recovery_codes WHERE state='pending'")}
            typed = {sha256_hex(_norm_code(first).encode()),
                     sha256_hex(_norm_code(second).encode())}
            if len(pending) != 2 or typed != pending:
                raise Refused("codes_do_not_match")
            g.must_log("recovery_codes_confirmed")
            # saved together: a stop half-way must not leave codes that count
            # on a gate whose setup can never be finished
            g.db.execute("BEGIN IMMEDIATE")
            try:
                g.db.execute("UPDATE recovery_codes SET state='void' "
                             "WHERE state IN ('active','used')")
                g.db.execute("UPDATE recovery_codes SET state='active' WHERE state='pending'")
                g._set_meta("recovery_confirmed_at", g.clock())
                if g._meta("setup_state") == "await_recovery":
                    g._set_meta("setup_state", "ready")
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        return {}

    # ---- recovery ---------------------------------------------------------

    @page_request
    def recover(self, code, registration_id, registration):
        """A paper recovery code registers a new approver, which starts to
        work only after 24 hours. The doorbell rings, and the current
        approver can cancel it."""
        g = self.g
        self._clock_ok()
        now = g.clock()
        with g.lock:
            if not self.ready:
                raise Refused("setup_not_finished")
            if now < float(g._meta("recovery_locked_until", 0)):
                raise Refused("recovery_locked")
            h = sha256_hex(_norm_code(code).encode())
            row = g.db.execute("SELECT state FROM recovery_codes WHERE code_hash=?",
                               (h,)).fetchone()
            if row is None or row[0] != "active":
                wrong = int(g._meta("recovery_wrong", 0)) + 1
                if wrong >= RECOVERY_WRONG_LIMIT:
                    g._set_meta("recovery_locked_until", now + RECOVERY_LOCK_SECONDS)
                    wrong = 0
                g._set_meta("recovery_wrong", wrong)
                # at most five an hour (then the lock), so each gets its line
                r = Refused("bad_recovery_code", why="unknown" if row is None else row[0])
                r.always = True
                raise r
            cred = self._check_registration(registration_id, registration)
            g.must_log("recovery_started", approver=cred.credential_id,
                       works_from=now + RECOVERY_WAIT_SECONDS,
                       can_be_copied=cred.backup_eligible)
            g.db.execute("UPDATE recovery_codes SET state='used' WHERE code_hash=?", (h,))
            g._set_meta("recovery_wrong", 0)
            self._add_approver(cred, now + RECOVERY_WAIT_SECONDS, "recovery",
                               now + RECOVERY_WAIT_SECONDS + RECOVERED_REMOVE_WAIT_SECONDS)
        g.ring_doorbell()
        return {"approver": cred.credential_id, "works_from": now + RECOVERY_WAIT_SECONDS}

    # ---- changes ----------------------------------------------------------

    def change_kinds(self) -> list[str]:
        return sorted(n[len("_change_"):] for n in dir(self) if n.startswith("_change_"))

    @page_request
    def begin_change(self, kind, params):
        g = self.g
        fn = getattr(self, "_change_" + kind, None) if isinstance(kind, str) else None
        if fn is None:
            raise Refused("no_such_change")
        self._setup_allows(kind)
        try:
            inspect.signature(fn).bind(**params)
            text = json.dumps(params, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError):
            raise Refused("bad_change") from None
        # A provider's name is checked BEFORE anything is stored or written to
        # the log: the form has a box for the key beside it, and a key pasted
        # into the wrong box must not end up in a log line.
        if "provider" in params and not (isinstance(params["provider"], str)
                                         and params["provider"] in g.ops.providers):
            raise Refused("unknown_provider")
        change_id = new_id()
        fingerprint = sha256_hex(f"{kind}|{text}".encode())
        with g.lock:
            # a change that was never confirmed leaves nothing behind (it may hold a key)
            g.db.execute("DELETE FROM changes WHERE expires<? OR state='done'", (g.clock(),))
            g.db.execute("INSERT INTO changes(id,kind,params,fingerprint,expires,state) "
                         "VALUES(?,?,?,?,?,'waiting')",
                         (change_id, kind, text, fingerprint, g.clock() + g.approval_seconds))
            challenge = self._new_challenge(f"change:{change_id}", "change", change_id,
                                            fingerprint, seconds=g.approval_seconds)
        return {"change_id": change_id, "challenge": challenge, "rp_id": g.rp_id}

    @page_request
    def complete_change(self, change_id, answer):
        g = self.g
        with g.lock:
            row = g.db.execute("SELECT kind, params FROM changes WHERE id=? AND state='waiting' "
                               "AND expires>=?", (change_id if isinstance(change_id, str) else "",
                                                  g.clock())).fetchone()
            # the change as it is stored now must be the one the number was made for
            fingerprint = sha256_hex(f"{row[0]}|{row[1]}".encode()) if row else ""
            approver = self._check_approver(f"change:{change_id}",
                                            f"change|{change_id}|{fingerprint}", answer)
            if row is None:
                raise Refused("no_such_change")
            kind, params = row[0], json.loads(row[1])
            self._setup_allows(kind)
            self._signer = approver
            if kind == "remove_approver":
                self._recovered_may_remove(params.get("credential_id"))
            shown = {k: v for k, v in params.items() if k not in ("key", "registration", "endpoint")}
            # the line is written first; without it the change does not happen
            g.must_log("change", change=kind, approver=approver, **shown)
            g.db.execute("UPDATE changes SET state='done', params='{}' WHERE id=?", (change_id,))
            # The log now says the owner approved this change. If it is not
            # applied after all, the line that says so is always written: no
            # crowd of other refusals in the same minute can push it out.
            try:
                return getattr(self, "_change_" + kind)(**params)
            except Refused as r:
                r.detail["change"] = kind      # the refusal line says it was not applied
                r.always = True
                raise
            except Exception as e:
                r = Refused("internal_error", change=kind, fault=type(e).__name__)
                r.always = True
                raise r from None

    def _move_standing_counts(self):
        """An earlier release counted a day's amount per standing approval
        (table standing_use). It is counted per app and operation now, so
        that cancelling an approval and giving a new one does not start the
        day again. What was counted so far moves over, once."""
        g = self.g
        with g.lock:
            if not g.db.execute("SELECT 1 FROM standing_use LIMIT 1").fetchone():
                return
            g.db.execute("BEGIN IMMEDIATE")     # moved and removed together, or neither
            try:
                g.db.execute(
                    "INSERT INTO standing_day(app_id,operation,day,bytes) "
                    "SELECT s.app_id, s.operation, u.day, SUM(u.bytes) FROM standing_use u "
                    "JOIN standing s ON s.id=u.standing_id WHERE true "
                    "GROUP BY s.app_id, s.operation, u.day "
                    "ON CONFLICT(app_id,operation,day) DO UPDATE SET bytes=bytes+excluded.bytes")
                g.db.execute("DELETE FROM standing_use")
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise

    def _setup_allows(self, kind: str):
        """Until both recovery codes are typed back, the only change is to
        ask for new codes (for when the first two were never seen)."""
        if not self.ready and kind != "new_recovery_codes":
            raise Refused("setup_not_finished")

    def _recovered_may_remove(self, target):
        """During its wait, an approver from a recovery paper may remove only
        itself and approvers that are under the same wait (the ones it added)."""
        until = self._wait_until(self._signer)
        if self.g.clock() < until and self._wait_until(target) < until:
            raise Refused("recovered_approver_must_wait", until=until)

    def _app(self, name: str) -> str:
        row = self.g.db.execute("SELECT app_id FROM apps WHERE name=?", (name,)).fetchone()
        if row is None:
            raise Refused("unknown_app")
        return row[0]

    def _change_issue_token(self, app: str, private: bool | None = None) -> dict:
        """Create the app if it is new, cancel its old token, and return a
        pairing code that works once, for ten minutes.

        A new app must say whether its folder is private. An app that exists
        keeps its mark: a new token never changes it."""
        g = self.g
        if not isinstance(app, str) or not 1 <= len(app) <= 60 or \
                not (private is None or type(private) is bool):
            raise Refused("bad_change")
        row = g.db.execute("SELECT app_id, private FROM apps WHERE name=?", (app,)).fetchone()
        if row is None:
            if private is None:
                raise Refused("say_if_private")
            app_id = new_id()
            g.db.execute("INSERT INTO apps(app_id,name,private,token_hash,created) "
                         "VALUES(?,?,?,NULL,?)", (app_id, app, int(private), g.clock()))
        else:
            app_id = row[0]
            if private is not None and private != bool(row[1]):
                raise Refused("private_mark_differs")
            g.db.execute("UPDATE apps SET token_hash=NULL WHERE app_id=?", (app_id,))
            # what the old token asked for does not pass to the new one
            self.end_waiting("the app's token was replaced", app_id)
            self._forget_results(app_id)
        g.db.execute("UPDATE pairing SET used=1 WHERE app_id=?", (app_id,))
        code = _new_code(10)
        g.db.execute("INSERT INTO pairing(code_hash,app_id,expires) VALUES(?,?,?)",
                     (sha256_hex(_norm_code(code).encode()), app_id, g.clock() + PAIRING_SECONDS))
        return {"app_id": app_id, "pairing_code": code}

    def _change_set_private(self, app: str, private: bool) -> dict:
        """Change whether an app's folder is private. Its own change, so the
        page shows it in words and it cannot happen by a forgotten tick."""
        if type(private) is not bool:
            raise Refused("bad_change")
        self.g.db.execute("UPDATE apps SET private=? WHERE app_id=?",
                          (int(private), self._app(app)))
        return {}

    def _change_resume_operation(self, operation: str) -> dict:
        """After an operation was stopped for costing more than its worst case."""
        cur = self.g.db.execute("DELETE FROM stopped_ops WHERE operation=?", (operation,))
        if cur.rowcount != 1:
            raise Refused("operation_not_stopped")
        return {}

    def _change_cancel_token(self, app: str) -> dict:
        """The token stops working, and whatever was asked for with it ends:
        a request may wait a day, and the owner who cancels a token because
        the laptop looks taken over, and issues a new one an hour later,
        must not find the morning's request still on the phone under the
        app's name."""
        app_id = self._app(app)
        self.g.db.execute("UPDATE apps SET token_hash=NULL WHERE app_id=?", (app_id,))
        self.g.db.execute("UPDATE pairing SET used=1 WHERE app_id=?", (app_id,))
        ended = self.end_waiting("the app's token was cancelled", app_id)
        self._forget_results(app_id)
        return {"ended_waiting": ended}

    def _forget_results(self, app_id: str):
        """The results held for an app belong to the token that asked. When
        that token is cancelled or replaced they are wiped, and a request
        that was asked before (one that is still running, say) never hands
        its result to a later token: `collect` looks at the mark set here."""
        g = self.g
        with g.lock:
            last = g.db.execute("SELECT COALESCE(MAX(rowid),0) FROM requests").fetchone()[0]
            g._set_meta("results_after:" + app_id, last)
            g.db.execute("UPDATE requests SET result=NULL WHERE app_id=? AND result IS NOT NULL",
                         (app_id,))
            # ... and so is what was kept for a repeat of its calls
            g.budgets.forget_outcomes_of(app_id)

    def _change_grant(self, app: str, operation: str) -> dict:
        if operation not in self.g.ops.operations:
            raise Refused("unknown_operation")
        self.g.db.execute("INSERT OR IGNORE INTO grants(app_id,operation) VALUES(?,?)",
                          (self._app(app), operation))
        return {}

    def _change_ungrant(self, app: str, operation: str) -> dict:
        self.g.db.execute("DELETE FROM grants WHERE app_id=? AND operation=?",
                          (self._app(app), operation))
        return {}

    def _account_from(self, provider: str) -> dict | None:
        """Where in the ledger the account begins whose key is in place now,
        if the owner said at a key change that the key is of a new account."""
        raw = self.g._meta("account_from:" + provider)
        return json.loads(raw) if raw else None

    def _account_month(self, provider: str, month: str) -> int:
        """What the gate counts in one month for the account whose key is in
        place now: what that account's own usage page is compared with."""
        began = self._account_from(provider)
        after = began["after"] if began and began["month"] == month else 0
        return self.g.budgets.provider_month(provider, month, after)

    def _old_account(self, provider: str) -> dict | None:
        """The old account whose last figure is still to be typed, if any."""
        raw = self.g._meta("old_account_figure:" + provider)
        return json.loads(raw) if raw else None

    def _change_set_key(self, provider: str, key: str, same_account=None) -> dict:
        g = self.g
        if provider not in g.ops.providers:
            raise Refused("unknown_provider")
        if not acceptable_key(key):
            raise Refused("bad_key")
        # A provider that had a key before: the owner says whether the new key
        # belongs to the same account there. Said by a tap, never guessed:
        # with a key of ANOTHER account, that account's figure would be
        # compared with what the gate spent in the whole month, the old
        # account's part included, and that much spending outside the gate
        # on the new account would go unseen.
        known = g.keys.get(provider) is not None or g.db.execute(
            "SELECT 1 FROM provider_figures WHERE provider=?", (provider,)).fetchone() is not None
        if known and type(same_account) is not bool:
            raise Refused("say_same_account_or_new", provider=provider)
        new_account = known and same_account is False
        with g.lock:
            if new_account:
                if g.db.execute("SELECT 1 FROM stopped_providers WHERE provider=?",
                                (provider,)).fetchone():
                    # The stop, and the difference it holds, belong to the old
                    # account. Lifted or counted under the new one, it would
                    # be lost or land on the wrong account's count. Nothing is
                    # spent there meanwhile: the provider is stopped.
                    raise Refused("settle_the_stop_first", provider=provider)
                if self._old_account(provider) is not None:
                    # one old account's last figure at a time
                    raise Refused("old_account_figure_first", provider=provider)
            g.db.execute("BEGIN IMMEDIATE")     # all of it, or the key is not changed
            try:
                # A new key may belong to another account at the provider,
                # with its own spending. No paid call until the owner has
                # typed that provider's figure once more. Marked BEFORE the
                # key is saved: if the gate stops between the two, the figure
                # is asked for once too often, and never a new key used
                # without it.
                g._set_meta("figure_needed:" + provider, "after a key change")
                if new_account:
                    # Taken after the mark above: a call that reserved its
                    # money later than this sees the mark and does not run.
                    month, through = g.budgets.day_month()[1], g.budgets.last_entry()
                    began = self._account_from(provider)
                    g._set_meta("old_account_figure:" + provider, json.dumps({
                        "month": month, "through": through, "at": g.clock(),
                        "after": began["after"] if began and began["month"] == month else 0}))
                    # What "new account" changes here is only right once the
                    # key is in the key file, and that is written after this
                    # is saved. So the state also says how to take it back
                    # (review of 2027-01-02, finding 13): without that, a
                    # stop between the two left "new account" recorded with
                    # the OLD key in place, and its calls would be compared
                    # with the new account's page.
                    g._set_meta("key_change:" + provider, json.dumps({
                        "file": self._key_file_now(),
                        "account_from": g._meta("account_from:" + provider)}))
                    g._set_meta("account_from:" + provider, json.dumps({
                        "month": month, "after": through, "at": g.clock()}))
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        try:
            g.keys.set(provider, key)
        except Exception:
            if new_account:
                self._take_back_new_account(provider)
            raise
        if new_account:
            try:
                g.db.execute("DELETE FROM meta WHERE key=?", ("key_change:" + provider,))
            except sqlite3.Error:
                pass        # looked at again at the next start
        return {"new_account": new_account}

    def _key_file_now(self) -> list:
        """Which file the key file is right now. Writing a key puts a new
        file in its place, so this tells "written since" without the state
        ever holding anything of a key."""
        st = os.stat(self.g.keys.path)
        return [st.st_ino, st.st_mtime_ns, st.st_size]

    def _take_back_new_account(self, provider: str):
        """The key of a new account did not reach the key file: the account
        the gate counts for is the one from before again. The figure stays
        asked for (once too often, never too seldom), and the owner enters
        the key again."""
        g = self.g
        with g.lock:
            raw = g._meta("key_change:" + provider)
            if raw is None:
                return
            before = json.loads(raw).get("account_from")
            g.db.execute("BEGIN IMMEDIATE")
            try:
                if before is None:
                    g.db.execute("DELETE FROM meta WHERE key=?", ("account_from:" + provider,))
                else:
                    g._set_meta("account_from:" + provider, before)
                g.db.execute("DELETE FROM meta WHERE key IN (?,?)",
                             ("old_account_figure:" + provider, "key_change:" + provider))
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        g._safe_log("key_change_not_finished", provider=provider)

    def _finish_key_changes(self):
        """At start: a key change for a new account that the gate was
        stopped in. If the key file is still the file it was, the key never
        got there and the change is taken back; else it is complete."""
        g = self.g
        for name, raw in g.db.execute(
                "SELECT key, value FROM meta WHERE key LIKE 'key_change:%'").fetchall():
            try:
                written = json.loads(raw)["file"] != self._key_file_now()
            except (ValueError, TypeError, KeyError, OSError):
                written = True      # cannot tell: left as the owner approved it
            if written:
                g.db.execute("DELETE FROM meta WHERE key=?", (name,))
            else:
                self._take_back_new_account(name.split(":", 1)[1])

    def _change_set_budget(self, app: str, per_call: int, daily: int, monthly: int) -> dict:
        if not all(is_amount(v) for v in (per_call, daily, monthly)):
            raise Refused("bad_amount")
        self.g.db.execute(
            "INSERT INTO budgets(app_id,per_call,daily,monthly) VALUES(?,?,?,?) "
            "ON CONFLICT(app_id) DO UPDATE SET per_call=excluded.per_call, "
            "daily=excluded.daily, monthly=excluded.monthly",
            (self._app(app), per_call, daily, monthly))
        return {}

    def _change_set_total_cap(self, micro: int) -> dict:
        if not is_amount(micro):
            raise Refused("bad_amount")
        self.g._set_meta("total_cap", micro)
        return {}

    def _change_clear_review(self, ledger_id: int, actual_micro: int) -> dict:
        self.g.budgets.clear(ledger_id, actual_micro)
        return {}

    def _change_add_standing_approval(self, app: str, operation: str, max_bytes: int,
                                      days: int, daily_bytes: int) -> dict:
        """Private data from this app may go to this one operation without a
        question each time: up to this size per call, up to this much in one
        day, and for this many days from now. All three are the owner's
        figures and none has a default: "private" and the purpose are only
        the laptop's word, so what a standing approval can let out is bounded
        by size and by time, whatever the laptop says.

        There is one per app and operation (an operation is one purpose at
        one provider): a new one takes the place of the one before. The
        day's amount is counted per app and operation, so a new approval
        does not start the day again."""
        g = self.g
        op = g.ops.operations.get(operation)
        if op is None:
            raise Refused("unknown_operation")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or \
                not 1 <= max_bytes <= op.max_bytes:
            raise Refused("bad_amount")
        if isinstance(days, bool) or not isinstance(days, int) or \
                not 1 <= days <= STANDING_DAYS_MAX:
            raise Refused("bad_end", longest_days=STANDING_DAYS_MAX)
        if isinstance(daily_bytes, bool) or not isinstance(daily_bytes, int) or \
                not max_bytes <= daily_bytes <= STANDING_DAILY_BYTES_MAX:
            # under the size of one call it could never be used
            raise Refused("bad_daily_amount")
        sid, ends, app_id = new_id(), g.clock() + days * 86400.0, self._app(app)
        with g.lock:
            before = [r[0] for r in g.db.execute(
                "SELECT id FROM standing WHERE app_id=? AND operation=? ORDER BY created, rowid",
                (app_id, operation))]
            g.db.execute("BEGIN IMMEDIATE")     # the old one out and the new one in, or neither
            try:
                for old in before:
                    g.db.execute("DELETE FROM standing WHERE id=?", (old,))
                    g.db.execute("DELETE FROM standing_limits WHERE standing_id=?", (old,))
                g.db.execute("INSERT INTO standing(id,app_id,operation,max_bytes,created) "
                             "VALUES(?,?,?,?,?)", (sid, app_id, operation, max_bytes, g.clock()))
                g.db.execute("INSERT INTO standing_limits(standing_id,ends,daily_bytes) "
                             "VALUES(?,?,?)", (sid, ends, daily_bytes))
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        return {"standing_id": sid, "ends": ends, "replaced": before}

    def _change_cancel_standing_approval(self, standing_id: str) -> dict:
        """What the app sent today under it stays counted (table
        standing_day): an approval given anew on the same day goes on from
        there."""
        g = self.g
        with g.lock:
            g.db.execute("BEGIN IMMEDIATE")     # the approval and its limits, or neither
            try:
                cur = g.db.execute("DELETE FROM standing WHERE id=?", (standing_id,))
                if cur.rowcount != 1:
                    raise Refused("unknown_standing_approval")
                g.db.execute("DELETE FROM standing_limits WHERE standing_id=?", (standing_id,))
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        return {}

    def _change_resume_app(self, app: str) -> dict:
        """Lift a pause. Pausing takes no approver, lifting it does."""
        cur = self.g.db.execute("DELETE FROM paused_apps WHERE app_id=?", (self._app(app),))
        if cur.rowcount != 1:
            raise Refused("app_not_paused")
        return {}

    def _change_add_approver(self, registration_id: str, registration: dict) -> dict:
        cred = self._check_registration(registration_id, registration)
        # an approver added by one that is under the recovery wait is under it too
        self._add_approver(cred, self.g.clock(), "change", self._wait_until(self._signer))
        return {"approver": cred.credential_id}

    def _change_remove_approver(self, credential_id: str) -> dict:
        g = self.g
        others = g.db.execute("SELECT COUNT(*) FROM approvers WHERE cred_id<>? AND active_from<=?",
                              (credential_id, g.clock())).fetchone()[0]
        if others < 1:
            raise Refused("last_approver")
        if g.db.execute("DELETE FROM approvers WHERE cred_id=?", (credential_id,)).rowcount != 1:
            raise Refused("unknown_approver")
        return {}

    def _change_cancel_recovery(self, credential_id: str) -> dict:
        cur = self.g.db.execute(
            "DELETE FROM approvers WHERE cred_id=? AND source='recovery' AND active_from>?",
            (credential_id, self.g.clock()))
        if cur.rowcount != 1:
            raise Refused("no_recovery_waiting")
        return {}

    def _change_new_recovery_codes(self) -> dict:
        """Two new papers. They count only after both are typed back, and the
        old ones are void from then on."""
        return {"recovery_codes": self._issue_recovery_codes()}

    def _change_clear_review_all(self, ledger_ids: list, charged: bool) -> dict:
        """Clear the listed items of the "to review" pile in one go: all as
        charged in full, or all as never charged. The page sends exactly the
        items it showed, so one that arrived meanwhile is not cleared unseen."""
        if type(charged) is not bool or not isinstance(ledger_ids, list) \
                or not 1 <= len(ledger_ids) <= CLEAR_ALL_MAX \
                or any(type(i) is not int for i in ledger_ids) \
                or len(set(ledger_ids)) != len(ledger_ids):
            raise Refused("bad_change")
        self.g.budgets.clear_all(ledger_ids, charged)
        return {"cleared": len(ledger_ids)}

    # the weekly comparison by hand

    def _change_enter_provider_figure(self, provider: str, micro: int) -> dict:
        """The owner opened the provider's own usage page and types in what it
        shows for this month. If that is more than the gate counted, by more
        than the tolerance, something is spending outside the gate or a price
        in the gate's table is wrong: spending at that provider stops."""
        g = self.g
        if provider not in g.ops.providers:
            raise Refused("unknown_provider")
        if not is_amount(micro):
            raise Refused("bad_amount")
        month = g.budgets.day_month()[1]
        if self._stopped_for(provider) not in (None, month):
            # Stopped over a finished month: by its final figure, or by a
            # weekly figure typed before that month ended. This month's
            # figure, in line or not, must neither lift that stop nor
            # replace it: the new month starts at nothing at the provider,
            # and the difference would never be counted.
            raise Refused("settle_last_month_first", provider=provider,
                          month=self._stopped_for(provider))
        if g.budgets.in_review(provider, month):
            # Items "to review" are counted in full, charged or not. Compared
            # like that, they would hide the same amount spent outside the
            # gate, and clearing them afterwards would not bring it back.
            raise Refused("clear_the_review_pile_first", provider=provider)
        mine = self._account_month(provider, month)
        difference = micro - mine
        if g._meta("first_figure:" + provider) is None:
            # kept once: the next months' first comparisons ask for the final
            # figure of the month before only if the gate was in use then
            g._set_meta("first_figure:" + provider, self._first_figure_month(provider) or month)
        g.db.execute(
            "INSERT INTO provider_figures(provider,month,micro,gate_micro,at) VALUES(?,?,?,?,?) "
            "ON CONFLICT(provider) DO UPDATE SET month=excluded.month, micro=excluded.micro, "
            "gate_micro=excluded.gate_micro, at=excluded.at",
            (provider, month, micro, mine, g.clock()))
        # typed for the key that is in place now
        g.db.execute("DELETE FROM meta WHERE key=?", ("figure_needed:" + provider,))
        stopped = difference > int(g._meta("comparison_tolerance", COMPARISON_TOLERANCE_MICRO))
        if stopped:
            g.db.execute("INSERT OR REPLACE INTO stopped_providers(provider,why,at,difference) "
                         "VALUES(?,?,?,?)",
                         (provider, "its own figure is higher than the gate's count",
                          g.clock(), difference))
            g._safe_log("provider_stopped", provider=provider, provider_micro=micro,
                        gate_micro=mine, difference_micro=difference)
            g.ring_doorbell()
        else:
            # a figure typed again, and now in line, lifts the stop
            g.db.execute("DELETE FROM stopped_providers WHERE provider=?", (provider,))
        return {"stopped": stopped, "gate_micro": mine, "difference_micro": difference}

    def _last_month(self) -> str:
        """The month before the gate's current one, like "2026-12"."""
        year, month = (int(x) for x in self.g.budgets.day_month()[1].split("-"))
        return f"{year - 1}-12" if month == 1 else f"{year}-{month - 1:02d}"

    def _stopped_for(self, provider: str) -> str | None:
        """The month a provider's stop belongs to, or None if it is not
        stopped: the month of the final figure that stopped it, else the
        month the weekly figure was typed for."""
        g = self.g
        if not g.db.execute("SELECT 1 FROM stopped_providers WHERE provider=?",
                            (provider,)).fetchone():
            return None
        month = g._meta("stop_month:" + provider)
        if month is None:
            row = g.db.execute("SELECT month FROM provider_figures WHERE provider=?",
                               (provider,)).fetchone()
            month = row[0] if row else g.budgets.day_month()[1]
        return month

    def _final_figure_month(self, provider: str) -> str:
        """The finished month whose final figure is the next to type: the
        month a stop belongs to, as long as that stop stands (so that a
        mistyped final figure can be typed again, also after another month
        has ended), else the month before this one."""
        stopped_for = self._stopped_for(provider)
        if stopped_for is not None and stopped_for < self.g.budgets.day_month()[1]:
            return stopped_for
        return self._last_month()

    def _first_figure_month(self, provider: str) -> str | None:
        """The month in which the owner first typed this provider's figure:
        from then on the gate has been spending there."""
        first = self.g._meta("first_figure:" + provider)
        if first is None:
            row = self.g.db.execute("SELECT month FROM provider_figures WHERE provider=?",
                                    (provider,)).fetchone()
            first = row[0] if row else None
        return first

    def _was_in_use(self, provider: str, month: str) -> bool:
        """Was the gate already spending at this provider in that month?
        Months are written like "2026-12", so they compare as text."""
        first = self._first_figure_month(provider)
        return first is not None and first <= month

    def _change_enter_last_month_figure(self, provider: str, micro: int) -> dict:
        """The weekly comparison looks at the running month only, so what was
        spent outside the gate in a month's last days was never compared. In
        the new month the owner types the provider's FINAL figure for the
        month before. Higher than the gate's count by more than the
        tolerance: spending at that provider stops, as in the weekly
        comparison."""
        g = self.g
        if provider not in g.ops.providers:
            raise Refused("unknown_provider")
        if not is_amount(micro):
            raise Refused("bad_amount")
        month = self._final_figure_month(provider)
        stopped_for = self._stopped_for(provider)
        if stopped_for not in (None, month):
            # stopped over the running month's figure: that is settled first,
            # so that one stop never hides or replaces another
            raise Refused("provider_stopped", provider=provider)
        if month == self._last_month() and \
                time.gmtime(g.clock()).tm_mday < FINAL_FIGURE_FROM_DAY:
            # On the first day a provider's usage page may still be filling
            # in: a figure typed now could be too low, would be taken as in
            # line, and would never be asked for again.
            raise Refused("too_early_for_final_figure", provider=provider, month=month,
                          from_day=FINAL_FIGURE_FROM_DAY)
        if not self._was_in_use(provider, month):
            raise Refused("provider_not_in_use_then", provider=provider, month=month)
        if g.budgets.in_review(provider, month):
            raise Refused("clear_the_review_pile_first", provider=provider)
        mine = self._account_month(provider, month)
        difference = micro - mine
        stopped = difference > int(g._meta("comparison_tolerance", COMPARISON_TOLERANCE_MICRO))
        with g.lock:
            g.db.execute("BEGIN IMMEDIATE")     # the figure and what follows from it, or neither
            try:
                g.db.execute(
                    "INSERT INTO final_figures(provider,month,micro,gate_micro,at) "
                    "VALUES(?,?,?,?,?) ON CONFLICT(provider,month) DO UPDATE SET "
                    "micro=excluded.micro, gate_micro=excluded.gate_micro, at=excluded.at",
                    (provider, month, micro, mine, g.clock()))
                if stopped:
                    g.db.execute(
                        "INSERT OR REPLACE INTO stopped_providers(provider,why,at,difference) "
                        "VALUES(?,?,?,?)",
                        (provider, f"its final figure for {month} is higher than the gate's count",
                         g.clock(), difference))
                    g._set_meta("stop_month:" + provider, month)
                elif stopped_for == month:
                    # The month's final figure, in line: it lifts the stop that
                    # belongs to this month, whether an earlier final figure
                    # or a weekly figure of that month had made it.
                    g.db.execute("DELETE FROM stopped_providers WHERE provider=?", (provider,))
                    g.db.execute("DELETE FROM meta WHERE key=?", ("stop_month:" + provider,))
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        if stopped:
            g._safe_log("provider_stopped", provider=provider, month=month, provider_micro=micro,
                        gate_micro=mine, difference_micro=difference)
            g.ring_doorbell()
        return {"stopped": stopped, "month": month, "gate_micro": mine,
                "difference_micro": difference}

    def _change_enter_old_account_figure(self, provider: str, micro: int) -> dict:
        """After the key of a NEW account was entered: the owner opens the OLD
        account's usage page once more and types what it shows for the month
        of the change. It is compared with what the gate spent on that
        account in that month. Higher by more than the tolerance: someone
        else spent on the old key. The old account is no longer used by the
        gate, so nothing is stopped; the difference is counted at once
        against the total cap, written to the log, and the doorbell rings."""
        g = self.g
        if provider not in g.ops.providers:
            raise Refused("unknown_provider")
        if not is_amount(micro):
            raise Refused("bad_amount")
        with g.lock:
            ask = self._old_account(provider)
            if ask is None:
                raise Refused("no_old_account_figure_due", provider=provider)
            month = ask["month"]
            if g.clock() < ask["at"] + OLD_ACCOUNT_FIGURE_WAIT_SECONDS:
                # Minutes after the change the old account's usage page may
                # not show its last calls yet: a figure typed now could be
                # too low, would be taken as in line, and is never asked
                # for again.
                raise Refused("too_early_for_old_account_figure", provider=provider,
                              taken_from=ask["at"] + OLD_ACCOUNT_FIGURE_WAIT_SECONDS)
            if g.budgets.in_review(provider, month):
                raise Refused("clear_the_review_pile_first", provider=provider)
            mine = g.budgets.provider_month(provider, month, ask["after"], ask["through"])
            difference = micro - mine
            over = difference > int(g._meta("comparison_tolerance", COMPARISON_TOLERANCE_MICRO))
            g.db.execute("BEGIN IMMEDIATE")     # counted and no longer asked, or neither
            try:
                if over:
                    g.budgets.carry_over(provider, difference, month, old_account=True)
                g.db.execute("DELETE FROM meta WHERE key=?", ("old_account_figure:" + provider,))
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        if over:
            g._safe_log("old_account_difference", provider=provider, month=month,
                        provider_micro=micro, gate_micro=mine, difference_micro=difference)
            g.ring_doorbell()
        return {"month": month, "gate_micro": mine, "difference_micro": difference,
                "counted_micro": difference if over else 0}

    def _change_resume_provider(self, provider: str) -> dict:
        """Spend at a stopped provider again. The difference is counted from
        now on, against the total cap, so the budgets start from the truth."""
        g = self.g
        with g.lock:
            row = g.db.execute("SELECT difference FROM stopped_providers WHERE provider=?",
                               (provider,)).fetchone()
            if row is None:
                raise Refused("provider_not_stopped")
            final_month = g._meta("stop_month:" + provider)
            if final_month is None and \
                    self._stopped_for(provider) != g.budgets.day_month()[1]:
                # Stopped by a weekly figure, and that month has ended since.
                # What the weekly figure showed is not the whole month: the
                # month's final figure is typed first. In line, it lifts the
                # stop by itself; higher, the difference it shows is what is
                # counted here.
                raise Refused("settle_last_month_first", provider=provider,
                              month=self._stopped_for(provider))
            # The difference belongs to the month the figure was typed for. A
            # difference found in a finished month's FINAL figure is counted
            # in that month: against the total cap, and not on this month,
            # where the provider's own figure has started again from nothing.
            counted = row[0]
            g.db.execute("BEGIN IMMEDIATE")     # counted and lifted together, or neither
            try:
                if counted:
                    g.budgets.carry_over(provider, counted, final_month)
                g.db.execute("DELETE FROM stopped_providers WHERE provider=?", (provider,))
                g.db.execute("DELETE FROM meta WHERE key=?", ("stop_month:" + provider,))
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        return {"counted_micro": counted}

    def _change_set_comparison_tolerance(self, micro: int) -> dict:
        if not is_amount(micro):
            raise Refused("bad_amount")
        self.g._set_meta("comparison_tolerance", micro)
        return {}

    def provider_may_be_used(self, provider: str):
        g = self.g
        if g.db.execute("SELECT 1 FROM stopped_providers WHERE provider=?",
                        (provider,)).fetchone():
            raise Refused("provider_stopped", provider=provider)
        if not g.db.execute("SELECT 1 FROM provider_figures WHERE provider=?",
                            (provider,)).fetchone():
            # before the first paid call the owner says what the provider has
            # already charged this month (nothing, for a new key). After a
            # rebuild this is what makes the budgets start from the truth.
            raise Refused("no_provider_figure", provider=provider)
        if g._meta("figure_needed:" + provider) is not None:
            # the key was changed since the figure was typed
            raise Refused("provider_figure_needed_again", provider=provider)

    def _providers_in_use(self) -> list[str]:
        """Providers that have a key AND are in the operation list. A key left
        over for a provider no operation names any more is never called."""
        return [p for p in self.g.keys.providers_with_key() if p in self.g.ops.providers]

    def _comparison(self) -> list[dict]:
        g, now, out = self.g, self.g.clock(), []
        figures = {r[0]: r[1:] for r in g.db.execute(
            "SELECT provider, month, micro, gate_micro, at FROM provider_figures")}
        asked_from = time.gmtime(now).tm_mday >= FINAL_FIGURE_FROM_DAY
        for provider in self._providers_in_use():
            f = figures.get(provider)
            again = g._meta("figure_needed:" + provider) is not None
            final = None
            # the finished month whose final figure is typed next: the month
            # before this one, or the month a standing stop belongs to
            last = self._final_figure_month(provider)
            t = g.db.execute("SELECT micro, gate_micro, at FROM final_figures WHERE provider=? "
                             "AND month=?", (provider, last)).fetchone()
            if t or self._was_in_use(provider, last):
                taken = last != self._last_month() or asked_from
                final = {"month": last, "typed_micro": t[0] if t else None,
                         "gate_micro_then": t[1] if t else None, "typed_at": t[2] if t else None,
                         "due": t is None and taken, "taken_now": taken,
                         "lifts_stop": self._stopped_for(provider) == last}
            began, old = self._account_from(provider), self._old_account(provider)
            if final is not None and began is not None and began["month"] > last:
                # that month ended before the new account's key was entered:
                # its final figure stands on the OLD account's page
                final["of_old_account"] = True
            out.append({"provider": provider,
                        "old_account": {
                            "month": old["month"], "since": old["at"],
                            "taken_from": old["at"] + OLD_ACCOUNT_FIGURE_WAIT_SECONDS,
                            "taken_now": now >= old["at"] + OLD_ACCOUNT_FIGURE_WAIT_SECONDS,
                        } if old else None,
                        "new_account_since": began["at"] if began else None,
                        "typed_micro": f[1] if f else None, "typed_at": f[3] if f else None,
                        "gate_micro_then": f[2] if f else None,
                        "key_changed_since": again and f is not None,
                        "due": f is None or again or now - f[3] >= COMPARISON_SECONDS,
                        "last_month": final})
        return out

    # after a restore

    def _change_resume_gate(self, lists_checked: bool, used_recovery_code: bool) -> dict:
        """End a hold. Before this is accepted, each provider's own figure
        must have been typed in since the hold began, and if a recovery code
        was used since the backup, two new recovery papers must have been
        made. `lists_checked` is the owner's word that the approvers, tokens,
        standing approvals and budgets shown on the page were gone through."""
        g = self.g
        hold = g.hold()
        if hold is None:
            raise Refused("not_on_hold")
        if lists_checked is not True or type(used_recovery_code) is not bool:
            raise Refused("bad_change")
        typed = {r[0]: r[1] for r in g.db.execute("SELECT provider, at FROM provider_figures")}
        for provider in self._providers_in_use():
            if typed.get(provider, -1) < hold["since"]:
                raise Refused("provider_figure_missing", provider=provider)
        if used_recovery_code and float(g._meta("recovery_confirmed_at", -1)) < hold["since"]:
            raise Refused("new_recovery_codes_needed")
        with g.lock:
            # Whatever waited for approval ends here, and the app asks again.
            # After a restore, the copy can hold as "waiting" a request that
            # was approved and paid for after the copy was made: approved
            # again, it would run twice. A request can wait a day and the
            # copies are a day apart, so this is not a rare case.
            ended = self.end_waiting("the gate was on hold")
            # A new count, so the phone knows its saved place in the log is
            # from before the hold and replaces it. It is higher than any
            # count a phone has shown: a backup from before an earlier resume
            # brings back an old count, and the phone's would still be ahead.
            # The hold is lifted and the count raised together, or neither.
            g.db.execute("BEGIN IMMEDIATE")
            try:
                g._set_meta("epoch", max(int(g._meta("epoch", 0)),
                                         int(g._meta("epoch_seen", 0))) + 1)
                g.db.execute("DELETE FROM meta WHERE key='hold'")
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        return {"ended_waiting": ended}

    # updates

    def _change_install_release(self, fingerprint: str) -> dict:
        return self.g.updates.install(fingerprint)

    def _change_go_back_release(self) -> dict:
        return self.g.updates.go_back()

    # the doorbell

    def _change_add_doorbell(self, endpoint: str) -> dict:
        out = self.g.push.add(endpoint)
        # rings once, so the owner sees at once whether it arrives
        self.g.ring_doorbell()
        return out

    def _change_remove_doorbell(self, doorbell_id: str) -> dict:
        return self.g.push.remove(doorbell_id)

    @page_request
    def doorbell_key(self):
        return {"key": self.g.push.public_key()}

    @page_request
    def fetch_release(self, fingerprint):
        return self.g.updates.fetch(fingerprint)

    @page_request
    def check_saved_place(self, epoch, lines, fingerprint, removed_through=None):
        """The phone's browser keeps the place in the log it last saw. A log
        that ends before that place, or differs at it, was put back from a
        backup or changed: the gate goes on hold.

        `removed_through`: the number of the last part of the log this phone
        has seen removed (the owner removes parts on the page, so the phone
        knows). The gate finishes a removal that was cut off, by the number
        in its own state. Whoever can write that state could so have the
        gate erase the older parts itself, with no approver, and the kept
        log would not show it (review of 2027-01-02, finding 4). If more is
        gone than this phone saw go, the gate goes on hold."""
        g = self.g
        if type(epoch) is not int or type(lines) is not int or lines < 0 \
                or not 0 <= epoch <= EPOCH_MAX \
                or not isinstance(fingerprint, str) or len(fingerprint) != 64 \
                or not (removed_through is None or
                        (type(removed_through) is int and 0 <= removed_through <= EPOCH_MAX)):
            raise Refused("bad_request")
        with g.lock:
            mine = int(g._meta("epoch", 0))
            # A count above the gate's own is remembered, so that the next
            # resume goes past it and one resume is enough after an old
            # backup. It is remembered only up to EPOCH_STEP above the gate's
            # own: whoever reaches this door can name any count, and the
            # gate's count must stay one a browser can keep and send back.
            seen = min(epoch, mine + EPOCH_STEP)
            if self.ready and seen > max(mine, int(g._meta("epoch_seen", 0))):
                g._set_meta("epoch_seen", seen)
            if not self.ready:
                # A gate still in setup has no history to compare with. The
                # place is from the gate that was here before a rebuild: the
                # page throws it away.
                verdict = "gate_in_setup"
            elif epoch > mine or (epoch == mine and lines > g.log.seq):
                verdict = "log_is_behind"
                g.put_on_hold("the phone has seen a later place in the log than this "
                              "log has: restored from a backup?", _from_page=True,
                              phone_lines=lines, log_lines=g.log.seq)
            elif removed_through is not None and g.log.removed_through > removed_through:
                # Looked at BEFORE the resume count: the count stands in the
                # same state file as the number of removed parts, and raised
                # by one with it, "saved before the last resume" would have
                # answered first and this comparison never been made (second
                # check of 2027-01-02, A). The phone that really resumed the
                # gate has dropped its number on the page and sends none.
                verdict = "parts_removed_unseen"
                g.put_on_hold("older parts of the log are gone, and the phone did not see "
                              "them removed", _from_page=True,
                              removed_through=g.log.removed_through, phone_saw=removed_through)
            elif epoch < mine:
                verdict = "saved_before_last_resume"
            elif lines and (differs := self._place_differs(lines, fingerprint)):
                if differs == REMOVED:
                    # The place lies in a part of the log the owner removed:
                    # it cannot be compared any more. That is said, and it
                    # is no reason for a hold: the owner approved the removal.
                    verdict = "place_removed"
                else:
                    verdict = "log_differs"
                    g.put_on_hold("the log differs from the place the phone saved",
                                  _from_page=True, at_line=lines)
            else:
                verdict = "same_log"
            return {"verdict": verdict, "epoch": mine, "lines": g.log.seq,
                    "fingerprint": g.log.head, "removed_through": g.log.removed_through,
                    "on_hold": g.hold() is not None}

    def _place_differs(self, lines: int, fingerprint: str):
        """False if the log has this fingerprint at this line; REMOVED if the
        line lies in a part the owner removed; True otherwise. The place at
        the end of the log, the usual one, is compared without reading."""
        log = self.g.log
        at = log.head if lines == log.seq else log.head_at(lines)
        if at == fingerprint:
            return False
        # The release before this one counts lines within the newest part,
        # and the phone saves its place under whichever release runs. A
        # place saved under that release, read as a line of the whole log,
        # is another line: the gate held, with words that read like
        # tampering, or said "removed" (review of 2027-01-02, finding 2).
        # So the same number is also looked at counted inside the newest
        # part. The fingerprint is still the one thing compared.
        if log.base and lines <= log.seq - log.base and \
                log.head_at(log.base + lines) == fingerprint:
            return False
        return REMOVED if at == REMOVED else True

    def upkeep(self):
        """From the gate's tick: things the phone should hear about once."""
        g, now = self.g, self.g.clock()
        ring = False
        with g.lock:
            # a second doorbell when an approver from a recovery paper starts to work
            for (cred_id,) in g.db.execute(
                    "SELECT cred_id FROM approvers WHERE source='recovery' AND active_from<=?",
                    (now,)).fetchall():
                if g._meta("announced:" + cred_id) is None:
                    g._set_meta("announced:" + cred_id, now)
                    g._safe_log("recovered_approver_works", approver=cred_id)
                    ring = True
            # the weekly comparison is due: one doorbell per week
            # the weekly comparison is due: one doorbell per week, and one
            # more when another provider becomes due later in that week
            due = sorted([c["provider"] for c in self._comparison() if c["due"]] +
                         [c["provider"] + ":" + c["last_month"]["month"] for c in self._comparison()
                          if c.get("last_month") and c["last_month"]["due"]] +
                         [c["provider"] + ":old account" for c in self._comparison()
                          if c.get("old_account") and c["old_account"]["taken_now"]])
            rang = f"{int(now // COMPARISON_SECONDS)}:{','.join(due)}"
            if self.ready and due and g._meta("comparison_rang") != rang:
                g._set_meta("comparison_rang", rang)
                ring = True
            if self.ring_for_waiting():
                ring = True
            # a laptop said in the quiet hours that it reaches the page: the
            # ring that waited for the morning
            if g._meta("door_ring_owed") is not None and not self.quiet_at(now):
                g.db.execute("DELETE FROM meta WHERE key='door_ring_owed'")
                ring = True
        if ring:
            g.ring_doorbell()

    # ---- requests that wait for approval ----------------------------------

    def standing_for(self, app: dict, op, size: int) -> tuple[str | None, str]:
        """Which standing approval lets this private request through, if any:
        its id, or None and the reason for the page. One covers a request
        only if it has an end that has not come, the request is not larger
        than its size for one call, and today's amount still has room for it.
        Today's amount is what the app sent to this operation today under
        ANY standing approval, also one cancelled since. One without an end
        and a daily amount (made by an earlier release) covers nothing."""
        g = self.g
        day, why = g.budgets.day_month()[0], "private data, and no standing approval covers it"
        with g.lock:
            rows = g.db.execute(
                "SELECT s.id, s.max_bytes, l.ends, l.daily_bytes, COALESCE(u.bytes, 0) "
                "FROM standing s LEFT JOIN standing_limits l ON l.standing_id=s.id "
                "LEFT JOIN standing_day u ON u.app_id=s.app_id AND u.operation=s.operation "
                "AND u.day=? WHERE s.app_id=? AND s.operation=? ORDER BY s.created, s.rowid",
                (day, app["app_id"], op.name)).fetchall()
        for sid, max_bytes, ends, daily_bytes, used in rows:
            if ends is None or daily_bytes is None or max_bytes < size:
                continue
            if g.clock() >= ends:
                why = "private data, and the standing approval for it has ended"
            elif used + size > daily_bytes:
                why = "private data, and the standing approval's amount for today is used up"
            else:
                return sid, ""
        return None, why

    def count_standing(self, standing_id: str, size: int) -> tuple[str, str, str]:
        """Called when a request is about to be sent under a standing
        approval. Looked at again here, with the lock held, so that calls
        sent at the same moment cannot pass the day's amount together.
        Returns where it was counted (app, operation and day): if nothing is
        sent after all, the amount is given back there and nowhere else."""
        g = self.g
        with g.lock:
            day = g.budgets.day_month()[0]
            row = g.db.execute(
                "SELECT l.ends, l.daily_bytes, COALESCE(u.bytes, 0), s.app_id, s.operation "
                "FROM standing s JOIN standing_limits l ON l.standing_id=s.id "
                "LEFT JOIN standing_day u ON u.app_id=s.app_id AND u.operation=s.operation "
                "AND u.day=? WHERE s.id=?", (day, standing_id)).fetchone()
            if row is None or g.clock() >= row[0] or row[2] + size > row[1]:
                raise Refused("standing_approval_no_longer_covers")
            g.db.execute("INSERT INTO standing_day(app_id,operation,day,bytes) VALUES(?,?,?,?) "
                         "ON CONFLICT(app_id,operation,day) DO UPDATE SET "
                         "bytes=bytes+excluded.bytes", (row[3], row[4], day, size))
            # Earlier days are no longer needed. Only earlier ones: if the
            # clock ever stepped back over midnight, the later day's count
            # stays for when that day comes again.
            g.db.execute("DELETE FROM standing_day WHERE app_id=? AND operation=? AND day<?",
                         (row[3], row[4], day))
            return row[3], row[4], day

    def uncount_standing(self, counted: tuple[str, str, str], size: int):
        """Nothing was sent after all: the amount is given back, where it was
        counted. If midnight has passed since, today's count is not touched:
        the call was never part of today (review of 2026-12-31, part two,
        N2). It is given back also when the approval was cancelled or
        replaced meanwhile: the count belongs to the app and the operation."""
        g = self.g
        with g.lock:
            g.db.execute("UPDATE standing_day SET bytes=MAX(bytes-?, 0) WHERE app_id=? "
                         "AND operation=? AND day=?", (size,) + tuple(counted))

    # ---- pausing one app --------------------------------------------------

    def app_may_call(self, app: dict):
        if self.g.db.execute("SELECT 1 FROM paused_apps WHERE app_id=?",
                             (app["app_id"],)).fetchone():
            raise Refused("app_paused")

    @page_request
    def pause_app(self, app):
        """Stop one app, from the page, without the approver: like "deny",
        this can only stop things. Its paid calls are refused and whatever of
        it waits is denied. Only the approver lifts the pause."""
        g = self.g
        with g.lock:
            app_id = self._app(app if isinstance(app, str) else "")
            waiting = [r[0] for r in g.db.execute(
                "SELECT id FROM requests WHERE app_id=? AND state='waiting'", (app_id,))]
            if not g.db.execute("SELECT 1 FROM paused_apps WHERE app_id=?",
                                (app_id,)).fetchone():
                g.must_log("app_paused", app=app_id, app_name=app, denied=len(waiting))
                g.db.execute("INSERT INTO paused_apps(app_id, at) VALUES(?,?)",
                             (app_id, g.clock()))
            # Pressed again on a paused app: no second line in the log, but
            # whatever still waits is denied (nothing new can come to wait
            # while it is paused; this is for a request left from before).
            for rid in waiting:
                g.db.execute("UPDATE requests SET state='denied' WHERE id=? AND state='waiting'",
                             (rid,))
                g._safe_log("approval_denied", request_id=rid, why="the app was paused")
        return {"paused": True, "denied": len(waiting)}

    def end_waiting(self, why: str, app_id: str | None = None) -> int:
        """End whatever waits for approval, of one app or of all. The app
        asks again. Each ended request gets its line in the log."""
        g = self.g
        with g.lock:
            rows = g.db.execute(
                "SELECT id, app_id FROM requests WHERE state='waiting' AND (? IS NULL OR app_id=?)",
                (app_id, app_id)).fetchall()
            for rid, owner in rows:
                g.db.execute("UPDATE requests SET state='expired' WHERE id=?", (rid,))
                g.refuse("page", "approval_expired", _always=True, request_id=rid, app=owner,
                         why=why)
        return len(rows)

    def expire_waiting(self):
        g = self.g
        with g.lock:
            rows = g.db.execute("SELECT id, app_id FROM requests WHERE state='waiting' "
                                "AND expires<?", (g.clock(),)).fetchall()
            for rid, app_id in rows:
                g.db.execute("UPDATE requests SET state='expired' WHERE id=?", (rid,))
                g.refuse("page", "approval_expired", _always=True, request_id=rid, app=app_id)

    def create_waiting(self, app: dict, op, data: bytes, model: str, worst: int,
                       reasons: list[str], note: str, call: tuple | None = None) -> dict:
        """Store the exact request. If it is approved, this stored copy runs.

        Up to MAX_WAITING_PER_APP of one app wait at a time, never the same
        request twice, and one app asks at most ASKS_PER_DAY times a day. A
        refused ask is not stored and does not ring. It is told which of the
        app's OWN requests wait and until when, so that the app can wait
        instead of asking again (found at the server trial: with the code
        alone, a refused ask looked like a doorbell that did not ring)."""
        g = self.g
        self.expire_waiting()
        if not g.disk_ok():
            raise Refused("disk_low")
        now = g.clock()
        with g.lock:
            # Looked at again here, with the lock held: an ask that passed the
            # pause check a moment before the owner pressed "pause" must not
            # come to wait, and ring, after it.
            self.app_may_call(app)
            if call is not None and g.budgets.number_taken(app, call[0]):
                r = Refused("call_in_progress")     # the same number, in the same moment
                r.answer = {"number": "taken"}
                raise r
            waiting = g.db.execute(
                "SELECT id, expires, operation, body_hash FROM requests WHERE app_id=? "
                "AND state='waiting' ORDER BY created, rowid", (app["app_id"],)).fetchall()
            same = [w for w in waiting if w[2] == op.name and w[3] == sha256_hex(data)]
            if same or len(waiting) >= MAX_WAITING_PER_APP:
                counted = same[0] if same else waiting[0]
                g.db.execute("UPDATE requests SET refused_while_waiting="
                             "refused_while_waiting+1 WHERE id=?", (counted[0],))
                if same:
                    r = Refused("already_waiting", waiting=same[0][0])
                    r.answer = {"waiting_request_id": same[0][0], "waiting_expires": same[0][1],
                                "same_request": True}
                else:
                    r = Refused("too_many_waiting", waiting=len(waiting))
                    r.answer = {"waiting": [{"request_id": w[0], "expires": w[1]}
                                            for w in waiting]}
                raise r
            asked = [row[0] for row in g.db.execute(
                "SELECT created FROM requests WHERE app_id=? AND created>? ORDER BY created",
                (app["app_id"], now - ASKS_WINDOW_SECONDS))]
            if len(asked) >= ASKS_PER_DAY:
                r = Refused("asked_too_often", asked=len(asked))
                # when the oldest that still counts is a day old
                r.answer = {"again_at": asked[len(asked) - ASKS_PER_DAY] + ASKS_WINDOW_SECONDS}
                raise r
            rid = new_id()
            wait = op.approval_wait
            try:
                body_hash = g.log.store_body(data)
                seq = g.write_log("approval_requested", request_id=rid, app=app["app_id"],
                                  app_name=app["name"], operation=op.name, model=model,
                                  body=body_hash, bytes=len(data), worst_micro=worst,
                                  reasons=reasons, wait=wait,
                                  **({"call_id": call[0]} if call else {}))
            except LogUnavailable:
                raise Refused("log_unavailable") from None
            expires = now + WAIT_SECONDS[wait]
            # A long request that arrives in the quiet hours does not ring now:
            # the phone rings once when they end (see ring_for_waiting).
            rings_now = not (wait == "long" and self.quiet_at(now))
            g.db.execute("BEGIN IMMEDIATE")     # the request and its rings: both or neither
            try:
                g.db.execute(
                    "INSERT INTO requests(id,app_id,operation,model,body,body_hash,worst,"
                    "reasons,note,created,expires,state) VALUES(?,?,?,?,?,?,?,?,?,?,?,'waiting')",
                    (rid, app["app_id"], op.name, model, data, body_hash, worst,
                     json.dumps(reasons), note, now, expires))
                g.db.execute("INSERT INTO request_rings(request_id,wait,arrival_rang,"
                             "reminder_rang) VALUES(?,?,?,0)", (rid, wait, int(rings_now)))
                if call is not None:
                    # the number is tied to this request, whatever becomes of it
                    g.budgets._take_number(app, call, request_id=rid)
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise
        if rings_now:
            g.ring_doorbell()
        return {"ok": True, "waiting": True, "request_id": rid, "expires": expires,
                "wait": wait, "log_seq": seq}

    # ---- when the phone rings for what waits --------------------------------

    def quiet_hours(self) -> dict | None:
        raw = self.g._meta("quiet_hours")
        return json.loads(raw) if raw else None

    def quiet_at(self, t: float) -> bool:
        """Is this moment inside the owner's quiet hours? If they cannot be
        worked out (the server's time zone table is gone), it is not: the
        gate rings rather than stay silent."""
        quiet = self.quiet_hours()
        if quiet is None:
            return False
        try:
            local = datetime.datetime.fromtimestamp(t, zoneinfo.ZoneInfo(quiet["zone"]))
        except Exception:
            return False
        minute = local.hour * 60 + local.minute
        start, end = (int(v[:2]) * 60 + int(v[3:]) for v in (quiet["start"], quiet["end"]))
        return start <= minute < end if start < end else minute >= start or minute < end

    def reminder_at(self, wait: str, expires: float) -> float:
        """When the one reminder of a waiting request rings."""
        t = expires - REMINDER_BEFORE_END[wait]
        if wait != "long" or not self.quiet_at(t):
            return t
        quiet = self.quiet_hours()
        local = datetime.datetime.fromtimestamp(t, zoneinfo.ZoneInfo(quiet["zone"]))
        # the beginning of the quiet hours that hold this moment
        begin = local.replace(hour=int(quiet["start"][:2]), minute=int(quiet["start"][3:]),
                              second=0, microsecond=0)
        if begin > local:
            begin -= datetime.timedelta(days=1)
        return begin.timestamp() - REMINDER_BEFORE_QUIET

    def ring_for_waiting(self) -> bool:
        """From the gate's tick. True if the phone is to ring now: once for
        long requests that arrived silently in the quiet hours, as soon as
        those are over, and once per request for its reminder. A long request
        never makes the phone ring inside the quiet hours."""
        g, now, ring = self.g, self.g.clock(), False
        quiet_now = self.quiet_at(now)
        g.db.execute("DELETE FROM request_rings WHERE request_id NOT IN "
                     "(SELECT id FROM requests WHERE state='waiting')")
        for rid, expires, wait, arrival_rang, reminder_rang in g.db.execute(
                "SELECT r.id, r.expires, q.wait, q.arrival_rang, q.reminder_rang FROM requests r "
                "JOIN request_rings q ON q.request_id=r.id WHERE r.state='waiting' "
                "AND r.expires>=? ORDER BY r.created, r.rowid", (now,)).fetchall():
            if wait == "long" and quiet_now:
                continue
            due = not reminder_rang and now >= self.reminder_at(wait, expires)
            if not arrival_rang or due:
                # a reminder that is due also stands for an arrival never rung
                g.db.execute("UPDATE request_rings SET arrival_rang=1, reminder_rang=? "
                             "WHERE request_id=?", (int(bool(reminder_rang or due)), rid))
                ring = True
        return ring

    def _change_set_quiet_hours(self, start: str, end: str, time_zone: str) -> dict:
        """The hours in which a long request does not ring, in the owner's
        own time. They are a setting, not part of the program, which is
        public: nothing in it says where the owner lives."""
        if not all(isinstance(v, str) for v in (start, end, time_zone)) \
                or not _HHMM.match(start) or not _HHMM.match(end) \
                or not _ZONE.match(time_zone) or len(time_zone) > 64:
            raise Refused("bad_change")
        a, b = (int(v[:2]) * 60 + int(v[3:]) for v in (start, end))
        if not 0 < (b - a) % 1440 <= QUIET_MINUTES_MAX:
            raise Refused("quiet_hours_too_long")
        try:
            zoneinfo.ZoneInfo(time_zone)
        except Exception:
            raise Refused("unknown_time_zone") from None
        self.g._set_meta("quiet_hours", json.dumps(
            {"start": start, "end": end, "zone": time_zone}))
        return {}

    def _change_no_quiet_hours(self) -> dict:
        self.g.db.execute("DELETE FROM meta WHERE key='quiet_hours'")
        return {}

    def _change_remove_old_log(self, through: int) -> dict:
        """Free disk space: remove the log's oldest parts, up to and
        including part `through`, with the request texts kept beside them,
        and empty the stored results and texts of requests whose waiting
        time ended before the first line that stays. A result the laptop
        has not collected yet is kept for RESULT_KEPT_UNCOLLECTED_SECONDS:
        it was paid for, and after a part closed for a low disk "before
        the first line that stays" reaches almost to now (review of
        2027-01-02, finding 6).

        The gate removes nothing on its own. Below the disk's floor it makes
        no paid call, and until this existed only a rebuild helped (second
        outside review of 2026-12-31). Only parts that were checked since
        the gate started can go, never the part being written. What the
        removed lines said is gone; that they existed stays on record: the
        oldest part kept begins with their number and last fingerprint, and
        this change and its result are lines of the log."""
        g, log = self.g, self.g.log
        if type(through) is not int or not log.removed_through < through < log.volume:
            raise Refused("no_such_part")
        if any(k <= through for k in log.unchecked):
            raise Refused("part_not_checked_yet")
        # saved first: a removal that is cut off is finished at the next start
        g._set_meta("log_removed_through", through)
        out = log.remove_through(through)
        emptied = kept = 0
        if out["cut_ts"] is not None:
            # Rows are never deleted: the order of their numbers decides
            # which results a token may fetch (see _forget_results).
            old = "state NOT IN ('waiting','running') AND expires<?"
            waited_for = ("result IS NOT NULL AND expires>=? AND id NOT IN "
                          "(SELECT request_id FROM results_handed)")
            args = (out["cut_ts"], g.clock() - RESULT_KEPT_UNCOLLECTED_SECONDS)
            kept = g.db.execute(f"SELECT COUNT(*) FROM requests WHERE {old} AND {waited_for}",
                                args).fetchone()[0]
            emptied = g.db.execute(
                f"UPDATE requests SET result=NULL, body=x'' WHERE {old} AND NOT ({waited_for}) "
                "AND (result IS NOT NULL OR length(body)>0)", args).rowcount
            # of a kept one only the result is still needed, not what was asked
            g.db.execute(f"UPDATE requests SET body=x'' WHERE {old} AND length(body)>0",
                         args[:1])
            g.db.execute("DELETE FROM results_handed WHERE request_id IN "
                         "(SELECT id FROM requests WHERE result IS NULL)")
        g._safe_log("log_parts_removed", through=through, lines=out["lines"],
                    freed_bytes=out["freed_bytes"], requests_emptied=emptied,
                    results_kept=kept)
        g.disk_ok()
        return {"removed_through": through, "removed_lines": out["lines"],
                "freed_bytes": out["freed_bytes"], "requests_emptied": emptied,
                "results_kept": kept}

    def _change_ring_once(self) -> dict:
        """A test ring, asked for with the approver, at most once a minute."""
        g, now = self.g, self.g.clock()
        last = float(g._meta("test_ring_at", 0))
        if 0 <= now - last < TEST_RING_GAP_SECONDS:
            raise Refused("rang_just_now")
        g._set_meta("test_ring_at", now)
        g.ring_doorbell()
        return {}

    def _request_fingerprint(self, request_id) -> str:
        """Worked out from the request as it is stored at this moment,
        including the bytes of its body."""
        row = self.g.db.execute(
            "SELECT app_id, operation, model, body, worst FROM requests WHERE id=?",
            (request_id if isinstance(request_id, str) else "",)).fetchone()
        if row is None:
            return ""
        app_id, operation, model, body, worst = row
        return sha256_hex(f"{request_id}|{app_id}|{operation}|{model}|"
                          f"{sha256_hex(bytes(body))}|{worst}".encode())

    @page_request
    def view_waiting(self):
        """What the page shows for each waiting request. Every fact is worked
        out by the gate. Words supplied by the app are kept apart."""
        g = self.g
        self.expire_waiting()
        out = []
        with g.lock:
            rows = g.db.execute(
                "SELECT r.id, r.app_id, r.operation, r.model, r.body, r.body_hash, r.worst, "
                "r.reasons, r.note, r.expires, r.refused_while_waiting, r.created, q.wait "
                "FROM requests r LEFT JOIN request_rings q ON q.request_id=r.id "
                "WHERE r.state='waiting' ORDER BY r.created, r.rowid").fetchall()
            together: dict = {}
            for row in rows:
                together[row[1]] = together.get(row[1], 0) + row[6]
            for (rid, app_id, operation, model, body, body_hash, worst, reasons, note,
                 expires, refused, created, wait) in rows:
                op = g.ops.operations.get(operation)
                name, private = g.db.execute("SELECT name, private FROM apps WHERE app_id=?",
                                             (app_id,)).fetchone()
                caps = g.db.execute("SELECT daily, monthly FROM budgets WHERE app_id=?",
                                    (app_id,)).fetchone()
                spent = g.budgets.spent(app_id)
                total_cap = g._meta("total_cap")
                left = None if caps is None or total_cap is None else min(
                    caps[0] - spent["today"], caps[1] - spent["month"],
                    int(total_cap) - spent["total"])
                out.append({
                    "request_id": rid, "app": name, "app_folder_is_private": bool(private),
                    "operation": operation,
                    "provider": op.provider.name if op else None,
                    "destination": op.url if op else None,
                    "model": model, "worst_case_micro": worst, "budget_left_micro": left,
                    # Nothing is set aside while a request waits. It is counted
                    # when it runs, and only if it then fits what is left.
                    "fits_now": left is not None and worst <= left,
                    "app_waiting_worst_case_micro": together[app_id],
                    "wait": wait or "short", "asked": created,
                    "expires": expires, "bytes": len(body), "fingerprint": body_hash,
                    "why": json.loads(reasons), "refused_while_waiting": refused,
                    "written_by_the_app_not_checked": note,
                })
        return {"waiting": out}

    @page_request
    def view_content(self, request_id):
        """The content of a request that waits now, and of no other. This
        takes no approver, and the rows of past requests are never deleted:
        without this limit, whoever reaches the page's door could read by
        its number everything that was ever asked."""
        self.expire_waiting()
        with self.g.lock:
            self._waiting_row(request_id)
            row = self.g.db.execute("SELECT body FROM requests WHERE id=?",
                                    (request_id,)).fetchone()
        return {"content": bytes(row[0]).decode("utf-8", "replace")}

    def _provider_of_waiting_may_be_used(self, row):
        op = self.g.ops.operations.get(row[2])
        if op is not None:      # an operation that is gone is refused when the request runs
            self.provider_may_be_used(op.provider.name)

    def _waiting_row(self, request_id):
        row = self.g.db.execute(
            "SELECT id, app_id, operation, model, body_hash, worst FROM requests "
            "WHERE id=? AND state='waiting' AND expires>=?",
            (request_id if isinstance(request_id, str) else "", self.g.clock())).fetchone()
        if row is None:
            raise Refused("not_waiting")
        return row

    @page_request
    def begin_approval(self, request_id):
        g = self.g
        self.expire_waiting()
        g.must_serve()
        with g.lock:
            self._provider_of_waiting_may_be_used(self._waiting_row(request_id))
            challenge = self._new_challenge(f"approval:{request_id}", "approval", request_id,
                                            self._request_fingerprint(request_id),
                                            seconds=g.approval_seconds)
        return {"challenge": challenge, "rp_id": g.rp_id}

    @page_request
    def deny(self, request_id):
        with self.g.lock:
            self._waiting_row(request_id)
            self.g.must_log("approval_denied", request_id=request_id)
            self.g.db.execute("UPDATE requests SET state='denied' WHERE id=? AND "
                              "state='waiting'", (request_id,))
        return {}

    @page_request
    def complete_approval(self, request_id, answer):
        """Check the approver's answer, then run the stored request, once."""
        g = self.g
        self.expire_waiting()
        g.must_serve()      # on hold nothing is approved (and what waited has ended)
        with g.lock:
            approver = self._check_approver(
                f"approval:{request_id}",
                f"approval|{request_id}|{self._request_fingerprint(request_id)}", answer)
            # a provider that cannot be used now leaves the request waiting,
            # as a hold does: an approval must not use it up for nothing
            self._provider_of_waiting_may_be_used(self._waiting_row(request_id))
            # from "waiting" to "running" happens once, whoever asks
            cur = g.db.execute("UPDATE requests SET state='running' WHERE id=? AND "
                               "state='waiting' AND expires>=?", (request_id, g.clock()))
            if cur.rowcount != 1:
                raise Refused("not_waiting")
            app_id, operation, body, body_hash, shown_worst = g.db.execute(
                "SELECT app_id, operation, body, body_hash, worst FROM requests WHERE id=?",
                (request_id,)).fetchone()
        try:
            try:
                g.write_log("approved", request_id=request_id, approver=approver, body=body_hash)
            except LogUnavailable:
                raise Refused("log_unavailable") from None
            row = g.db.execute("SELECT app_id, name, private FROM apps WHERE app_id=? AND "
                               "token_hash IS NOT NULL", (app_id,)).fetchone()
            if row is None:
                raise Refused("app_token_cancelled")
            app = {"app_id": row[0], "name": row[1], "private": bool(row[2])}
            # the rules are checked again, as they stand now
            op, data, model, limits, worst = g.check_call(app, operation, json.loads(bytes(body)))
            if sha256_hex(data) != body_hash:
                # what is about to be sent is not, byte for byte, what was approved
                raise Refused("request_changed")
            if worst != shown_worst:
                # A request may wait a day, and an update in between may have
                # changed a price or a maximum. The owner approved the amount
                # the page showed: another amount is asked for anew.
                raise Refused("rules_changed", shown_micro=shown_worst, now_micro=worst)
            result = g.run_call("page", app, op, data, model, limits, worst,
                                over_per_call_ok=True, request_id=request_id)
        # The approver has answered by now, so these lines cannot be multiplied
        # by a stranger: each always gets its place in the log.
        except Refused as r:
            result = g.refuse("page", r.code, _always=True, request_id=request_id, **r.detail)
        except Exception as e:
            result = g.refuse("page", "internal_error", _always=True, request_id=request_id,
                              fault=type(e).__name__)
        with g.lock:
            # A result belongs to the token that asked. If that token was
            # cancelled or replaced while the call was at the provider, the
            # answer is not kept: nobody could ever fetch it, and nothing
            # would remove it (review of 2026-12-31, part four, U2).
            asked = g.db.execute("SELECT rowid FROM requests WHERE id=?",
                                 (request_id,)).fetchone()[0]
            kept = asked > int(g._meta("results_after:" + app_id, 0))
            g.db.execute("UPDATE requests SET state=?, result=? WHERE id=?",
                         ("done" if result.get("ok") else "failed",
                          json.dumps(result) if kept else None, request_id))
        return {"ran": bool(result.get("ok")), "error": result.get("error"),
                "cost_micro": result.get("cost_micro")}

    @page_request
    def view_log(self):
        """The last lines of the log, for the page: when, what happened, and a
        few facts. Never the content of a request. A program on the laptop
        chooses some of the words in a refusal's line (the name of an
        operation that does not exist, for one), so a word is shown only if
        the gate knows it: one of its own codes, an operation or provider of
        its list, an app the owner named, a number the gate made."""
        g = self.g
        with g.lock:
            lines = g.log.last_lines(LOG_LINES_SHOWN)
            apps = {r[0] for r in g.db.execute("SELECT name FROM apps")}
        known = {"door": ("laptop", "page"), "app_name": apps,
                 "operation": g.ops.operations, "provider": g.ops.providers,
                 "change": self.change_kinds(), "wait": WAIT_SECONDS}
        shown = []
        for line in lines:
            data, facts = line.get("data") or {}, {}
            for name, value in data.items():
                if name in known:
                    ok = isinstance(value, str) and value in known[name]
                elif name in ("error", "what"):
                    # the gate's own codes ("what" says which alert it was)
                    ok = isinstance(value, str) and bool(_CODE.match(value))
                elif name in ("request_id", "fingerprint"):
                    ok = isinstance(value, str) and bool(_HEX.match(value))
                else:
                    ok = name in ("worst_micro", "cost_micro", "bytes", "count") \
                        and type(value) is int
                if ok:
                    facts[name] = value
            kind = line.get("kind")
            shown.append({"seq": line.get("seq"), "at": line.get("ts"),
                          "kind": kind if isinstance(kind, str) and _CODE.match(kind) else "?",
                          "facts": facts})
        return {"lines": shown, "of": g.log.seq}

    def laptop_door_report(self, app: dict, reached) -> dict:
        """The laptop's client tried to open a connection to the page's door
        and says how it went. The network's rules should refuse it: the page
        is for the phone. A laptop that gets through is told to the owner.

        This rests on the laptop's own word. A program there that wants to
        hide an open door can say "closed", so the owner's look at the
        network's rules stays. What it catches is the honest mistake: a rule
        changed, a tag lost, a laptop joined the wrong way.

        It is also a ring the laptop can cause without the owner's doing.
        So it rings at most once a day per app, never for an app the owner
        has paused, and in the quiet hours it waits for the morning. The
        log line and the page's warning are there in every case."""
        if type(reached) is not bool:
            raise Refused("bad_request")
        g, now = self.g, self.g.clock()
        key = "page_door:" + app["app_id"]
        ring = False
        with g.lock:
            before = json.loads(g._meta(key) or "{}")
            alerted = before.get("alerted")
            tell = reached and (alerted is None or not 0 <= now - alerted < DOOR_ALERT_GAP_SECONDS)
            # when it last said "reached" (a report stored by an earlier
            # release has only the latest answer)
            last = now if reached else before.get(
                "last_reached", before.get("at") if before.get("reached") else None)
            g._set_meta(key, json.dumps({"at": now, "reached": reached,
                                         "alerted": now if tell else alerted,
                                         "last_reached": last}))
            if tell:
                g._safe_log("alert", what="laptop_reaches_page", app=app["app_id"],
                            app_name=app["name"])
                paused = g.db.execute("SELECT 1 FROM paused_apps WHERE app_id=?",
                                      (app["app_id"],)).fetchone()
                if paused:
                    pass                    # the owner has stopped this app: it rings nothing
                elif self.quiet_at(now):
                    g._set_meta("door_ring_owed", now)      # rung when the quiet hours end
                else:
                    ring = True
        if ring:
            g.ring_doorbell()
        return {"ok": True}

    def _laptop_door_reports(self) -> list[dict]:
        g, out, now = self.g, [], self.g.clock()
        for app_id, name in g.db.execute("SELECT app_id, name FROM apps WHERE token_hash "
                                         "IS NOT NULL ORDER BY name").fetchall():
            report = json.loads(g._meta("page_door:" + app_id) or "null") or {}
            last = report.get("last_reached",
                              report.get("at") if report.get("reached") else None)
            out.append({"app": name, "at": report.get("at"), "reached": report.get("reached"),
                        "last_reached": last,
                        "warn": last is not None and now - last < DOOR_WARNING_SECONDS})
        return out

    def collect(self, app: dict, request_id) -> dict:
        """For the laptop's door: the state of the app's own request, and the
        held result once it has run."""
        self.expire_waiting()
        g = self.g
        row = g.db.execute("SELECT state, result, rowid FROM requests WHERE id=? AND app_id=?",
                           (request_id if isinstance(request_id, str) else "",
                            app["app_id"])).fetchone()
        if row is None:
            raise Refused("unknown_request")
        out = {"ok": True, "state": row[0]}
        if row[1] is None:
            return out
        if g.db.execute("SELECT 1 FROM paused_apps WHERE app_id=?", (app["app_id"],)).fetchone():
            # a paused app is told how its request ended, and is handed
            # nothing: the result is kept until the owner lifts the pause
            out["result_withheld"] = "app_paused"
        elif row[2] > int(g._meta("results_after:" + app["app_id"], 0)):
            out["result"] = json.loads(row[1])
            try:
                # remembered, so that freeing disk space can tell a result
                # the laptop has from one it still waits for
                g.db.execute("INSERT OR IGNORE INTO results_handed(request_id) VALUES(?)",
                             (request_id,))
            except sqlite3.Error:
                pass        # then it counts as not collected, and is kept longer
        # else: asked with a token that has since been cancelled or replaced.
        # The state is told, the result is not (see _forget_results).
        return out

    # ---- reading ----------------------------------------------------------

    @page_request
    def view_budgets(self):
        g = self.g
        with g.lock:
            apps = {}
            for app_id, name, per_call, daily, monthly in g.db.execute(
                    "SELECT a.app_id, a.name, b.per_call, b.daily, b.monthly FROM apps a "
                    "LEFT JOIN budgets b ON b.app_id=a.app_id"):
                s = g.budgets.spent(app_id)
                apps[name] = {"per_call": per_call, "daily": daily, "monthly": monthly,
                              "spent_today": s["today"], "spent_month": s["month"]}
            cap = g._meta("total_cap")
            return {"apps": apps, "total_cap": int(cap) if cap is not None else None,
                    "spent_total": g.budgets.spent()["total"],
                    "to_review": g.budgets.review_pile()}

    @page_request
    def view_status(self):
        g = self.g
        now = g.clock()
        with g.lock:
            cert = json.loads(g._meta("certificate", "{}"))
            day = 86400
            return {
                "setup": g._meta("setup_state"),
                # until when the setup code works (an hour from the gate's first
                # start): found at the trial, where the hour passed unseen
                "setup_code_ends": float(g._meta("first_start")) + SETUP_SECONDS
                    if g._meta("setup_state") == "await_approver" else None,
                "on_hold": g.hold(),
                "server_not_known": g.host_not_known,
                "test_mode_made_up_provider": g.test_mode,
                "release": g.updates.status(),
                "stopped_providers": [
                    {"provider": r[0], "why": r[1], "difference_micro": r[2],
                     "month": g._meta("stop_month:" + r[0])}
                    for r in g.db.execute(
                        "SELECT provider, why, difference FROM stopped_providers "
                        "ORDER BY at")],
                "comparison": self._comparison(),
                "to_review_count": len(g.budgets.review_pile()),
                "comparison_tolerance_micro": int(g._meta("comparison_tolerance",
                                                          COMPARISON_TOLERANCE_MICRO)),
                "certificate_ends": cert.get("ends"),
                "certificate_problem": cert.get("problem"),
                "certificate_days_left": None if cert.get("ends") is None else
                    int((cert["ends"] - now) // day),
                "doorbells": g.push.listed(),
                "laptop_checks_of_this_page": self._laptop_door_reports(),
                "quiet_hours": self.quiet_hours(),
                "quiet_now": self.quiet_at(now),
                "waiting_limits": {"per_app": MAX_WAITING_PER_APP, "asks_a_day": ASKS_PER_DAY,
                                   "long_seconds": WAIT_SECONDS["long"],
                                   "short_seconds": WAIT_SECONDS["short"]},
                "rings": g.push.recent(),
                "day_resets_at": (int(now // day) + 1) * day,
                "now": now,
                "log_epoch": int(g._meta("epoch", 0)),
                "log_broken": g.log.broken,
                "log_fingerprint": g.log.head, "log_lines": g.log.seq,
                "log_parts": g.log.parts(),
                "clock_behind_log": now < g.log.last_ts,
                "clock_behind_log_until": g.log.last_ts if now < g.log.last_ts else None,
                "disk_low": g.disk_low,
                "log_lines_owed": g.db.execute("SELECT COUNT(*) FROM owed_lines").fetchone()[0],
                "stopped_operations": [
                    {"operation": r[0], "why": r[1]} for r in g.db.execute(
                        "SELECT operation, why FROM stopped_ops ORDER BY at")],
                "requests_ended_unclear": [r[0] for r in g.db.execute(
                    "SELECT id FROM requests WHERE state='unclear' ORDER BY created")],
                # "can be copied": the passkey itself says it may exist on more
                # than one device. "is copied": it says it has been backed up.
                "approvers": [{"id": r[0], "source": r[1], "works": r[2] <= now,
                               "works_from": r[2], "can_be_copied_to_other_devices": bool(r[3]),
                               "is_copied_or_backed_up": bool(r[4]),
                               "cannot_remove_older_approvers_until":
                                   r[5] if r[5] > now else None} for r in g.db.execute(
                    "SELECT cred_id, source, active_from, backup_eligible, backed_up, wait_until "
                    "FROM approvers ORDER BY added")],
                "standing_approvals": [
                    {"id": r[0], "app": r[1], "operation": r[2], "max_bytes": r[3],
                     "ends": r[4], "daily_bytes": r[5], "used_today": r[6],
                     "covers_now": r[4] is not None and now < r[4]}
                    for r in g.db.execute(
                        "SELECT s.id, a.name, s.operation, s.max_bytes, l.ends, l.daily_bytes, "
                        "COALESCE(u.bytes, 0) FROM standing s "
                        "JOIN apps a ON a.app_id=s.app_id "
                        "LEFT JOIN standing_limits l ON l.standing_id=s.id "
                        "LEFT JOIN standing_day u ON u.app_id=s.app_id "
                        "AND u.operation=s.operation AND u.day=? "
                        "ORDER BY s.created", (g.budgets.day_month()[0],))],
                "apps": [{"app": r[0], "private": bool(r[1]), "has_token": r[2] is not None,
                          "paused_since": r[4],
                          "operations": [o[0] for o in g.db.execute(
                              "SELECT operation FROM grants WHERE app_id=? ORDER BY operation",
                              (r[3],))]}
                         for r in g.db.execute(
                             "SELECT a.name, a.private, a.token_hash, a.app_id, p.at FROM apps a "
                             "LEFT JOIN paused_apps p ON p.app_id=a.app_id ORDER BY a.name")],
                "keys_entered_for": g.keys.providers_with_key(),
                "providers": sorted(g.ops.providers),
                "recovery_codes_left": g.db.execute(
                    "SELECT COUNT(*) FROM recovery_codes WHERE state='active'").fetchone()[0],
            }
