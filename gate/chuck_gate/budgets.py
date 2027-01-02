"""Budgets. Money is counted in whole millionths of a dollar ("micro").

Before each call the worst-case cost is reserved. Afterwards the real cost is
recorded and the rest is freed. A call whose ending is unclear stays counted
at its full reservation, in the "to review" pile, until the owner clears it.
"""
from __future__ import annotations

import json
import re
import time

from .errors import Refused

SCHEMA = """
CREATE TABLE IF NOT EXISTS budgets (
    app_id TEXT PRIMARY KEY, per_call INTEGER NOT NULL, daily INTEGER NOT NULL,
    monthly INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT, app_id TEXT NOT NULL, operation TEXT NOT NULL,
    provider TEXT NOT NULL, day TEXT NOT NULL, month TEXT NOT NULL,
    reserved INTEGER NOT NULL, actual INTEGER, state TEXT NOT NULL, created REAL NOT NULL);
-- The number the laptop gives each call, so that a call sent again after a
-- lost answer is not paid again. A table of its own: a release from before
-- it reads the money book as it always did. A number has no state of its
-- own: it points at the money book's entry (or, for a call that went to
-- approval, at the request), and what a repeat gets is read from there.
CREATE TABLE IF NOT EXISTS call_numbers (
    app_id TEXT NOT NULL, call_id TEXT NOT NULL, content TEXT NOT NULL,
    ledger INTEGER, request_id TEXT, asked_with TEXT, created REAL NOT NULL,
    ended REAL, outcome_bytes INTEGER, outcome TEXT,
    PRIMARY KEY (app_id, call_id));
CREATE INDEX IF NOT EXISTS call_numbers_ledger ON call_numbers(ledger);
-- the kept outcomes are few beside the numbers: these two hold only them
CREATE INDEX IF NOT EXISTS call_outcomes_by_end ON call_numbers(ended)
    WHERE outcome IS NOT NULL;
CREATE INDEX IF NOT EXISTS call_outcomes_by_app ON call_numbers(app_id, ended)
    WHERE outcome IS NOT NULL;
"""
# the number's form: fixed, because it goes into log lines
CALL_ID = re.compile(r"[0-9a-f]{32}")
# how long the outcome of a call is kept for a repeat, from the call's end
CALL_OUTCOME_KEPT_SECONDS = 24 * 3600.0
# and how much of them for one app; beyond it the oldest are emptied
CALL_OUTCOMES_BYTES_PER_APP = 50_000_000
# state: inflight -> settled | released | review ;  review -> cleared
# how the ledger names what an old account's last figure showed beyond the
# gate's count (no operation can have this name: it is not a valid one)
OLD_ACCOUNT = "(counted from the old account's figure)"
# ... and under which provider: the provider's name with this after it. A
# month's count for a provider is taken by the provider's name. Under the
# name itself, the old account's difference would be part of what the NEW
# account's figure is compared with: in this release only a filter kept it
# out, and a release from before this one, put back in the month of the
# change, has no such filter (review of 2027-01-02, finding 12).
OLD_ACCOUNT_OF = " (old account)"

COUNTED = ("CASE WHEN state IN ('settled','cleared') THEN actual "
           "WHEN state IN ('inflight','review') THEN reserved ELSE 0 END")


def is_amount(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 10**13


class Budgets:
    def __init__(self, gate):
        self.g = gate
        gate.db.executescript(SCHEMA)
        self.outcomes_bytes_per_app = CALL_OUTCOMES_BYTES_PER_APP

    def day_month(self) -> tuple[str, str]:
        t = time.gmtime(self.g.clock())          # the server's clock, in UTC
        return time.strftime("%Y-%m-%d", t), time.strftime("%Y-%m", t)

    def _sum(self, where: str = "1=1", args: tuple = ()) -> int:
        return self.g.db.execute(
            f"SELECT COALESCE(SUM({COUNTED}),0) FROM ledger WHERE {where}", args).fetchone()[0]

    def spent(self, app_id: str | None = None, day_month=None) -> dict:
        day, month = day_month or self.day_month()
        if app_id is None:
            return {"total": self._sum()}
        return {"today": self._sum("app_id=? AND day=?", (app_id, day)),
                "month": self._sum("app_id=? AND month=?", (app_id, month)),
                "total": self._sum()}

    # ---- the number of a call ------------------------------------------------

    def _number(self, app_id: str, call_id: str):
        """The row of a number that is taken, with the state of its entry in
        the money book, or None. A call that ended with the money released
        (nothing was sent, or the provider refused before any work) has no
        row any more: `finish` removes it, which frees the number."""
        return self.g.db.execute(
            "SELECT c.content, c.ledger, c.request_id, c.outcome, l.state, l.actual, c.ended "
            "FROM call_numbers c LEFT JOIN ledger l ON l.id=c.ledger "
            "WHERE c.app_id=? AND c.call_id=?", (app_id, call_id)).fetchone()

    def number_taken(self, app: dict, call_id: str) -> bool:
        return self._number(app["app_id"], call_id) is not None

    def repeated_call(self, app: dict, call_id: str, content: str) -> dict | None:
        """A call that arrives under a number the gate knows never reaches
        the provider. None: the number is free, the call runs. Else what
        the first one came to, read from the money book's entry: in flight
        is "in progress"; settled is the stored outcome, or "paid, answer
        not kept"; to review or cleared is "unclear". The same number with
        other content is refused."""
        g = self.g
        with g.lock:
            row = self._number(app["app_id"], call_id)
            if row is None:
                return None
            then, ledger, request_id, outcome, state, actual, ended = row
            if then != content:
                raise Refused("call_id_reused", call_id=call_id)
            if request_id is not None:
                # it went to approval: the number is tied to that request,
                # whatever became of it, and the laptop collects by its id
                asked = g.db.execute("SELECT state, expires FROM requests WHERE id=?",
                                     (request_id,)).fetchone() or ("unknown", None)
                out = {"ok": True, "waiting": asked[0] == "waiting", "request_id": request_id,
                       "state": asked[0], "repeated": True}
                if asked[0] == "waiting":
                    out["expires"] = asked[1]
                return out
            if state == "inflight":
                raise Refused("call_in_progress", call_id=call_id, ledger=ledger)
            # How long ago the first one ended, by the gate's own clock: an
            # answer from the store must not be taken for a fresh one.
            old = {"repeated": True}
            if ended is not None:
                old["age_seconds"] = max(0, int(g.clock() - ended))
            kept = json.loads(outcome) if outcome is not None else None
            if kept is not None and kept.get("ok") is True:
                return {**kept, **old}
            if kept is not None:
                # it ended without an answer for the caller, and does so again:
                # a refusal, with a refusal's line in the log
                r = Refused(str(kept.get("error")), call_id=call_id, ledger=ledger)
                r.answer = old
            elif state == "settled":
                r = Refused("call_paid_answer_not_kept", call_id=call_id, ledger=ledger)
                r.answer = {**old, "cost_micro": actual}
            else:
                # the gate stopped while it ran, or its outcome was emptied
                r = Refused("provider_unclear", call_id=call_id, ledger=ledger)
                r.answer = old
            raise r

    def _take_number(self, app: dict, call: tuple, ledger=None, request_id=None):
        """Inside the step that reserves the money or stores the request,
        after the look whether the number is taken. A plain INSERT: should a
        number ever be there all the same, the whole step fails, and nothing
        is reserved or stored twice."""
        self.g.db.execute(
            "INSERT INTO call_numbers(app_id,call_id,content,ledger,request_id,"
            "asked_with,created) VALUES(?,?,?,?,?,"
            "(SELECT token_hash FROM apps WHERE app_id=?),?)",
            (app["app_id"], call[0], call[1], ledger, request_id, app["app_id"], self.g.clock()))

    def _keep_outcome(self, ledger_id: int, outcome: dict | None):
        """With the money: what a repeat of this call will be handed. Not
        kept for a token that was cancelled or replaced meanwhile. One app's
        stored outcomes are bounded; the oldest go first, and read "paid,
        answer not kept" from then on."""
        g = self.g
        row = g.db.execute(
            "SELECT c.app_id, c.asked_with, a.token_hash FROM call_numbers c "
            "LEFT JOIN apps a ON a.app_id=c.app_id WHERE c.ledger=?", (ledger_id,)).fetchone()
        if row is None:
            return
        kept = outcome is not None and row[1] is not None and row[1] == row[2]
        # With the escapes JSON uses by default: any text a provider can send
        # is stored so, also half of a character pair, and comes back
        # unchanged (review of 2027-01-02, finding 4).
        text = json.dumps(outcome) if kept else None
        g.db.execute("UPDATE call_numbers SET outcome=?, outcome_bytes=?, ended=? WHERE ledger=?",
                     (text, len(text) if kept else None, g.clock(), ledger_id))
        if not kept:
            return
        total = g.db.execute("SELECT COALESCE(SUM(outcome_bytes),0) FROM call_numbers "
                             "WHERE app_id=? AND outcome IS NOT NULL", (row[0],)).fetchone()[0]
        while total > self.outcomes_bytes_per_app:
            call_id, n = g.db.execute(
                "SELECT call_id, outcome_bytes FROM call_numbers WHERE app_id=? "
                "AND outcome IS NOT NULL ORDER BY ended, rowid LIMIT 1", (row[0],)).fetchone()
            g.db.execute("UPDATE call_numbers SET outcome=NULL, outcome_bytes=NULL "
                         "WHERE app_id=? AND call_id=?", (row[0], call_id))
            total -= n

    def forget_old_outcomes(self):
        """From the gate's tick: an outcome is kept for a repeat for
        CALL_OUTCOME_KEPT_SECONDS. The number itself stays, with the money
        book's entry: a later repeat is told, and is never paid again."""
        with self.g.lock:
            self.g.db.execute(
                "UPDATE call_numbers SET outcome=NULL, outcome_bytes=NULL "
                "WHERE outcome IS NOT NULL AND ended<?",
                (self.g.clock() - CALL_OUTCOME_KEPT_SECONDS,))

    def forget_outcomes_of(self, app_id: str):
        """The app's token was cancelled or replaced: what was stored for
        the old one is handed to nobody."""
        self.g.db.execute("UPDATE call_numbers SET outcome=NULL, outcome_bytes=NULL "
                          "WHERE app_id=? AND outcome IS NOT NULL", (app_id,))

    def reserve(self, app: dict, op, worst: int, over_per_call_ok: bool = False,
                max_in_flight: int | None = None, call: tuple | None = None) -> int:
        """Reserve the worst case, or refuse. Nothing has touched the network
        yet. `call`: the call's number and the fingerprint of its content;
        the number is taken in this same step, so there is no money reserved
        without its number and no number without its money."""
        g = self.g
        with g.lock:
            g.db.execute("BEGIN IMMEDIATE")
            try:
                if call is not None and self.number_taken(app, call[0]):
                    # the same number arrived twice in the same moment: this
                    # one takes no place and no money
                    r = Refused("call_in_progress")
                    r.answer = {"number": "taken"}
                    raise r
                caps = g.db.execute("SELECT per_call, daily, monthly FROM budgets WHERE app_id=?",
                                    (app["app_id"],)).fetchone()
                total_cap = g._meta("total_cap")
                if caps is None:
                    raise Refused("no_budget")
                if total_cap is None:
                    raise Refused("no_total_cap")
                if max_in_flight is not None and g.db.execute(
                        "SELECT COUNT(*) FROM ledger WHERE operation=? AND state='inflight'",
                        (op.name,)).fetchone()[0] >= max_in_flight:
                    raise Refused("operation_busy", operation=op.name)
                day, month = self.day_month()       # read once: the same day is checked and written
                s = self.spent(app["app_id"], (day, month))
                # only an approval given on the page lifts the per-call limit
                per_call = worst if over_per_call_ok else caps[0]
                for code, used, cap in (("over_per_call_cap", 0, per_call),
                                        ("over_daily_cap", s["today"], caps[1]),
                                        ("over_monthly_cap", s["month"], caps[2]),
                                        ("over_total_cap", s["total"], int(total_cap))):
                    if used + worst > cap:
                        raise Refused(code, worst_micro=worst, used_micro=used, cap_micro=cap)
                cur = g.db.execute(
                    "INSERT INTO ledger(app_id,operation,provider,day,month,reserved,state,created)"
                    " VALUES(?,?,?,?,?,?,'inflight',?)",
                    (app["app_id"], op.name, op.provider.name, day, month, worst, g.clock()))
                if call is not None:
                    self._take_number(app, call, ledger=cur.lastrowid)
                g.db.execute("COMMIT")
                return cur.lastrowid
            except BaseException:
                g.db.execute("ROLLBACK")
                raise

    def finish(self, ledger_id: int, state: str, actual: int | None = None,
               outcome: dict | None = None):
        """settled: the real cost is known. released: nothing was charged.
        review: unclear, counted in full until the owner clears it.
        `outcome`: what the caller is answered, kept for a repeat of the
        call under its number. An end that released the money frees the
        number: the same call may be sent again, and runs."""
        assert state in ("settled", "released", "review")
        with self.g.lock:
            ended = self.g.db.execute(
                "UPDATE ledger SET state=?, actual=? WHERE id=? AND state='inflight'",
                (state, actual, ledger_id)).rowcount
            if ended and state == "released":
                # only the step that ended the entry: an entry that had ended
                # before keeps its number
                self.g.db.execute("DELETE FROM call_numbers WHERE ledger=?", (ledger_id,))
            elif ended:
                self._keep_outcome(ledger_id, outcome)

    def release(self, ledger_id: int):
        self.finish(ledger_id, "released", 0)

    def recover_after_start(self) -> list[int]:
        """A call that was in flight when the gate stopped has an unclear
        ending. It moves to the "to review" pile and stays counted."""
        with self.g.lock:
            ids = [r[0] for r in self.g.db.execute(
                "SELECT id FROM ledger WHERE state='inflight' ORDER BY id")]
            self.g.db.execute("UPDATE ledger SET state='review' WHERE state='inflight'")
        return ids

    def review_pile(self) -> list[dict]:
        rows = self.g.db.execute(
            "SELECT l.id, a.name, l.operation, l.provider, l.day, l.reserved FROM ledger l "
            "JOIN apps a ON a.app_id=l.app_id WHERE l.state='review' ORDER BY l.id").fetchall()
        return [dict(zip(("id", "app", "operation", "provider", "day", "reserved_micro"), r))
                for r in rows]

    def provider_month(self, provider: str, month: str, after: int = 0,
                       through: int | None = None) -> int:
        """What the gate counts for one provider in one month. With `after`
        and `through`, only the part of the ledger that belongs to ONE account
        at the provider: the entries made after the key of a new account was
        entered, or up to it. What was counted from an old account's last
        figure belongs to no such part: it is not under the provider's name
        (see OLD_ACCOUNT_OF)."""
        where, args = "provider=? AND month=? AND id>?", [provider, month, after]
        if through is not None:
            where += " AND id<=?"
            args.append(through)
        return self._sum(where, tuple(args))

    def last_entry(self) -> int:
        """The number of the newest entry of the ledger; entries are never
        removed, so every later one has a higher number."""
        return self.g.db.execute("SELECT COALESCE(MAX(id),0) FROM ledger").fetchone()[0]

    def in_review(self, provider: str, month: str) -> int:
        """How many of one provider's calls of one month wait "to review"."""
        return self.g.db.execute(
            "SELECT COUNT(*) FROM ledger WHERE provider=? AND month=? AND state='review'",
            (provider, month)).fetchone()[0]

    def carry_over(self, provider: str, micro: int, month: str | None = None,
                   old_account: bool = False):
        """Money a provider charged that the gate did not count. It belongs to
        no app, and counts against the total cap. With `month`, it is put in
        that finished month, so that it is not on the running month's count.
        `old_account`: found in the last figure of an account whose key was
        replaced; kept out of the count that the new account is compared with."""
        day, this_month = self.day_month()
        if month is None or month == this_month:
            month = this_month
        else:
            day = month + "-01"
        self.g.db.execute(
            "INSERT INTO ledger(app_id,operation,provider,day,month,reserved,actual,state,"
            "created) VALUES('',?,?,?,?,?,?,'cleared',?)",
            (OLD_ACCOUNT if old_account else "(counted from the provider figure)",
             provider + OLD_ACCOUNT_OF if old_account else provider,
             day, month, micro, micro, self.g.clock()))

    def clear_all(self, ledger_ids: list[int], charged: bool):
        """Clear several items at once: all at their full reservation, or all
        at nothing. All of them, or none."""
        g = self.g
        with g.lock:
            g.db.execute("BEGIN IMMEDIATE")
            try:
                for ledger_id in ledger_ids:
                    cur = g.db.execute(
                        "UPDATE ledger SET state='cleared', actual=CASE WHEN ? THEN reserved "
                        "ELSE 0 END WHERE id=? AND state='review'", (int(charged), ledger_id))
                    if cur.rowcount != 1:
                        raise Refused("not_in_review", ledger=ledger_id)
                g.db.execute("COMMIT")
            except BaseException:
                g.db.execute("ROLLBACK")
                raise

    def clear(self, ledger_id: int, actual: int):
        """The owner looked at the provider's own usage page and types in what
        the call really cost (0 if it was never charged)."""
        if not is_amount(actual):
            raise Refused("bad_amount")
        cur = self.g.db.execute(
            "UPDATE ledger SET state='cleared', actual=? WHERE id=? AND state='review'",
            (actual, ledger_id))
        if cur.rowcount != 1:
            raise Refused("not_in_review")
