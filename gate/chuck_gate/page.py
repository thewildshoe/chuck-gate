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

from . import webauthn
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
COMPARISON_TOLERANCE_MICRO = 1_000_000
CLEAR_ALL_MAX = 200
EPOCH_MAX = 2**53 - 1    # the largest count a browser keeps exactly
EPOCH_STEP = 10**6       # how far one report from a phone can move the gate's count
NOTE_MAX = 500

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
CREATE TABLE IF NOT EXISTS standing (
    id TEXT PRIMARY KEY, app_id TEXT NOT NULL, operation TEXT NOT NULL,
    max_bytes INTEGER NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_codes (
    code_hash TEXT PRIMARY KEY, state TEXT NOT NULL, batch TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS provider_figures (
    provider TEXT PRIMARY KEY, month TEXT NOT NULL, micro INTEGER NOT NULL,
    gate_micro INTEGER NOT NULL, at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS stopped_providers (
    provider TEXT PRIMARY KEY, why TEXT NOT NULL, at REAL NOT NULL,
    difference INTEGER NOT NULL);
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
        app_id = self._app(app)
        self.g.db.execute("UPDATE apps SET token_hash=NULL WHERE app_id=?", (app_id,))
        self.g.db.execute("UPDATE pairing SET used=1 WHERE app_id=?", (app_id,))
        return {}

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

    def _change_set_key(self, provider: str, key: str) -> dict:
        if provider not in self.g.ops.providers:
            raise Refused("unknown_provider")
        if not acceptable_key(key):
            raise Refused("bad_key")
        self.g.keys.set(provider, key)
        return {}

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

    def _change_add_standing_approval(self, app: str, operation: str, max_bytes: int) -> dict:
        """Private data from this app may go to this one operation, up to this
        size per call, without a question each time."""
        op = self.g.ops.operations.get(operation)
        if op is None:
            raise Refused("unknown_operation")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or \
                not 1 <= max_bytes <= op.max_bytes:
            raise Refused("bad_amount")
        sid = new_id()
        self.g.db.execute("INSERT INTO standing(id,app_id,operation,max_bytes,created) "
                          "VALUES(?,?,?,?,?)",
                          (sid, self._app(app), operation, max_bytes, self.g.clock()))
        return {"standing_id": sid}

    def _change_cancel_standing_approval(self, standing_id: str) -> dict:
        cur = self.g.db.execute("DELETE FROM standing WHERE id=?", (standing_id,))
        if cur.rowcount != 1:
            raise Refused("unknown_standing_approval")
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
        if g.budgets.in_review(provider, month):
            # Items "to review" are counted in full, charged or not. Compared
            # like that, they would hide the same amount spent outside the
            # gate, and clearing them afterwards would not bring it back.
            raise Refused("clear_the_review_pile_first", provider=provider)
        mine = g.budgets.provider_month(provider, month)
        difference = micro - mine
        g.db.execute(
            "INSERT INTO provider_figures(provider,month,micro,gate_micro,at) VALUES(?,?,?,?,?) "
            "ON CONFLICT(provider) DO UPDATE SET month=excluded.month, micro=excluded.micro, "
            "gate_micro=excluded.gate_micro, at=excluded.at",
            (provider, month, micro, mine, g.clock()))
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

    def _change_resume_provider(self, provider: str) -> dict:
        """Spend at a stopped provider again. The difference is counted from
        now on, against the total cap, so the budgets start from the truth."""
        g = self.g
        with g.lock:
            row = g.db.execute("SELECT difference FROM stopped_providers WHERE provider=?",
                               (provider,)).fetchone()
            if row is None:
                raise Refused("provider_not_stopped")
            figure = g.db.execute("SELECT month FROM provider_figures WHERE provider=?",
                                  (provider,)).fetchone()
            # The difference belongs to the month the figure was typed for. If
            # that month is over, it is not put on the new month's count: the
            # provider's own figure has started again from nothing too.
            counted = row[0] if figure and figure[0] == g.budgets.day_month()[1] else 0
            g.db.execute("BEGIN IMMEDIATE")     # counted and lifted together, or neither
            try:
                if counted:
                    g.budgets.carry_over(provider, counted)
                g.db.execute("DELETE FROM stopped_providers WHERE provider=?", (provider,))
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

    def _providers_in_use(self) -> list[str]:
        """Providers that have a key AND are in the operation list. A key left
        over for a provider no operation names any more is never called."""
        return [p for p in self.g.keys.providers_with_key() if p in self.g.ops.providers]

    def _comparison(self) -> list[dict]:
        g, now, out = self.g, self.g.clock(), []
        figures = {r[0]: r[1:] for r in g.db.execute(
            "SELECT provider, month, micro, gate_micro, at FROM provider_figures")}
        for provider in self._providers_in_use():
            f = figures.get(provider)
            out.append({"provider": provider,
                        "typed_micro": f[1] if f else None, "typed_at": f[3] if f else None,
                        "gate_micro_then": f[2] if f else None,
                        "due": f is None or now - f[3] >= COMPARISON_SECONDS})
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
            g.db.execute("DELETE FROM meta WHERE key='hold'")
            # A new count, so the phone knows its saved place in the log is
            # from before the hold and replaces it. It is higher than any
            # count a phone has shown: a backup from before an earlier resume
            # brings back an old count, and the phone's would still be ahead.
            g._set_meta("epoch", max(int(g._meta("epoch", 0)),
                                     int(g._meta("epoch_seen", 0))) + 1)
        return {}

    # updates

    def _change_install_release(self, fingerprint: str) -> dict:
        return self.g.updates.install(fingerprint)

    def _change_go_back_release(self) -> dict:
        return self.g.updates.go_back()

    # the doorbell

    def _change_add_doorbell(self, endpoint: str) -> dict:
        return self.g.push.add(endpoint)

    def _change_remove_doorbell(self, doorbell_id: str) -> dict:
        return self.g.push.remove(doorbell_id)

    @page_request
    def doorbell_key(self):
        return {"key": self.g.push.public_key()}

    @page_request
    def fetch_release(self, fingerprint):
        return self.g.updates.fetch(fingerprint)

    @page_request
    def check_saved_place(self, epoch, lines, fingerprint):
        """The phone's browser keeps the place in the log it last saw. A log
        that ends before that place, or differs at it, was put back from a
        backup or changed: the gate goes on hold."""
        g = self.g
        if type(epoch) is not int or type(lines) is not int or lines < 0 \
                or not 0 <= epoch <= EPOCH_MAX \
                or not isinstance(fingerprint, str) or len(fingerprint) != 64:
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
            elif epoch < mine:
                verdict = "saved_before_last_resume"
            elif epoch > mine or lines > g.log.seq:
                verdict = "log_is_behind"
                g.put_on_hold("the phone has seen a later place in the log than this "
                              "log has: restored from a backup?", _from_page=True,
                              phone_lines=lines, log_lines=g.log.seq)
            elif lines and fingerprint != (g.log.head if lines == g.log.seq
                                           else g.log.head_at(lines)):
                verdict = "log_differs"
                g.put_on_hold("the log differs from the place the phone saved", _from_page=True,
                              at_line=lines)
            else:
                verdict = "same_log"
            return {"verdict": verdict, "epoch": mine, "lines": g.log.seq,
                    "fingerprint": g.log.head, "on_hold": g.hold() is not None}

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
            due = sorted(c["provider"] for c in self._comparison() if c["due"])
            rang = f"{int(now // COMPARISON_SECONDS)}:{','.join(due)}"
            if self.ready and due and g._meta("comparison_rang") != rang:
                g._set_meta("comparison_rang", rang)
                ring = True
        if ring:
            g.ring_doorbell()

    # ---- requests that wait for approval ----------------------------------

    def standing_covers(self, app: dict, op, size: int) -> bool:
        return self.g.db.execute(
            "SELECT 1 FROM standing WHERE app_id=? AND operation=? AND max_bytes>=?",
            (app["app_id"], op.name, size)).fetchone() is not None

    def expire_waiting(self):
        g = self.g
        with g.lock:
            rows = g.db.execute("SELECT id, app_id FROM requests WHERE state='waiting' "
                                "AND expires<?", (g.clock(),)).fetchall()
            for rid, app_id in rows:
                g.db.execute("UPDATE requests SET state='expired' WHERE id=?", (rid,))
                g.refuse("page", "approval_expired", _always=True, request_id=rid, app=app_id)

    def create_waiting(self, app: dict, op, data: bytes, model: str, worst: int,
                       reasons: list[str], note: str) -> dict:
        """Store the exact request. If it is approved, this stored copy runs."""
        g = self.g
        self.expire_waiting()
        if not g.disk_ok():
            raise Refused("disk_low")
        with g.lock:
            row = g.db.execute("SELECT id FROM requests WHERE app_id=? AND state='waiting'",
                               (app["app_id"],)).fetchone()
            if row is not None:
                # one waiting request per app; the page shows how many were refused
                g.db.execute("UPDATE requests SET refused_while_waiting="
                             "refused_while_waiting+1 WHERE id=?", (row[0],))
                raise Refused("already_waiting", waiting=row[0])
            rid = new_id()
            try:
                body_hash = g.log.store_body(data)
                seq = g.write_log("approval_requested", request_id=rid, app=app["app_id"],
                                  app_name=app["name"], operation=op.name, model=model,
                                  body=body_hash, bytes=len(data), worst_micro=worst,
                                  reasons=reasons)
            except LogUnavailable:
                raise Refused("log_unavailable") from None
            expires = g.clock() + g.approval_seconds
            g.db.execute(
                "INSERT INTO requests(id,app_id,operation,model,body,body_hash,worst,reasons,"
                "note,created,expires,state) VALUES(?,?,?,?,?,?,?,?,?,?,?,'waiting')",
                (rid, app["app_id"], op.name, model, data, body_hash, worst,
                 json.dumps(reasons), note, g.clock(), expires))
        g.ring_doorbell()
        return {"ok": True, "waiting": True, "request_id": rid, "expires": expires,
                "log_seq": seq}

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
            for (rid, app_id, operation, model, body, body_hash, worst, reasons, note,
                 expires, refused) in g.db.execute(
                    "SELECT id, app_id, operation, model, body, body_hash, worst, reasons, note,"
                    " expires, refused_while_waiting FROM requests WHERE state='waiting' "
                    "ORDER BY created"):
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
                    "expires": expires, "bytes": len(body), "fingerprint": body_hash,
                    "why": json.loads(reasons), "refused_while_waiting": refused,
                    "written_by_the_app_not_checked": note,
                })
        return {"waiting": out}

    @page_request
    def view_content(self, request_id):
        row = self.g.db.execute("SELECT body FROM requests WHERE id=?", (request_id,)).fetchone()
        if row is None:
            raise Refused("unknown_request")
        return {"content": bytes(row[0]).decode("utf-8", "replace")}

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
            self._waiting_row(request_id)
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
        g.must_serve()      # on hold, the request keeps waiting
        with g.lock:
            approver = self._check_approver(
                f"approval:{request_id}",
                f"approval|{request_id}|{self._request_fingerprint(request_id)}", answer)
            # from "waiting" to "running" happens once, whoever asks
            cur = g.db.execute("UPDATE requests SET state='running' WHERE id=? AND "
                               "state='waiting' AND expires>=?", (request_id, g.clock()))
            if cur.rowcount != 1:
                raise Refused("not_waiting")
            app_id, operation, body, body_hash = g.db.execute(
                "SELECT app_id, operation, body, body_hash FROM requests WHERE id=?",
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
            result = g.run_call("page", app, op, data, model, limits, worst,
                                over_per_call_ok=True, request_id=request_id)
        # The approver has answered by now, so these lines cannot be multiplied
        # by a stranger: each always gets its place in the log.
        except Refused as r:
            result = g.refuse("page", r.code, _always=True, request_id=request_id, **r.detail)
        except Exception as e:
            result = g.refuse("page", "internal_error", _always=True, request_id=request_id,
                              fault=type(e).__name__)
        g.db.execute("UPDATE requests SET state=?, result=? WHERE id=?",
                     ("done" if result.get("ok") else "failed", json.dumps(result), request_id))
        return {"ran": bool(result.get("ok")), "error": result.get("error"),
                "cost_micro": result.get("cost_micro")}

    def collect(self, app: dict, request_id) -> dict:
        """For the laptop's door: the state of the app's own request, and the
        held result once it has run."""
        self.expire_waiting()
        row = self.g.db.execute("SELECT state, result FROM requests WHERE id=? AND app_id=?",
                                (request_id if isinstance(request_id, str) else "",
                                 app["app_id"])).fetchone()
        if row is None:
            raise Refused("unknown_request")
        out = {"ok": True, "state": row[0]}
        if row[1] is not None:
            out["result"] = json.loads(row[1])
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
                "on_hold": g.hold(),
                "test_mode_made_up_provider": g.test_mode,
                "release": g.updates.status(),
                "stopped_providers": [
                    {"provider": r[0], "why": r[1], "difference_micro": r[2]}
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
                "day_resets_at": (int(now // day) + 1) * day,
                "now": now,
                "log_epoch": int(g._meta("epoch", 0)),
                "log_broken": g.log.broken,
                "log_fingerprint": g.log.head, "log_lines": g.log.seq,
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
                    {"id": r[0], "app": r[1], "operation": r[2], "max_bytes": r[3]}
                    for r in g.db.execute(
                        "SELECT s.id, a.name, s.operation, s.max_bytes FROM standing s "
                        "JOIN apps a ON a.app_id=s.app_id ORDER BY s.created")],
                "apps": [{"app": r[0], "private": bool(r[1]), "has_token": r[2] is not None,
                          "operations": [o[0] for o in g.db.execute(
                              "SELECT operation FROM grants WHERE app_id=? ORDER BY operation",
                              (r[3],))]}
                         for r in g.db.execute(
                             "SELECT name, private, token_hash, app_id FROM apps ORDER BY name")],
                "keys_entered_for": g.keys.providers_with_key(),
                "providers": sorted(g.ops.providers),
                "recovery_codes_left": g.db.execute(
                    "SELECT COUNT(*) FROM recovery_codes WHERE state='active'").fetchone()[0],
            }
