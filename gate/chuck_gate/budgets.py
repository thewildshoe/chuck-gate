"""Budgets. Money is counted in whole millionths of a dollar ("micro").

Before each call the worst-case cost is reserved. Afterwards the real cost is
recorded and the rest is freed. A call whose ending is unclear stays counted
at its full reservation, in the "to review" pile, until the owner clears it.
"""
from __future__ import annotations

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
"""
# state: inflight -> settled | released | review ;  review -> cleared
COUNTED = ("CASE WHEN state IN ('settled','cleared') THEN actual "
           "WHEN state IN ('inflight','review') THEN reserved ELSE 0 END")


def is_amount(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 10**13


class Budgets:
    def __init__(self, gate):
        self.g = gate
        gate.db.executescript(SCHEMA)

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

    def reserve(self, app: dict, op, worst: int, over_per_call_ok: bool = False,
                max_in_flight: int | None = None) -> int:
        """Reserve the worst case, or refuse. Nothing has touched the network yet."""
        g = self.g
        with g.lock:
            g.db.execute("BEGIN IMMEDIATE")
            try:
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
                g.db.execute("COMMIT")
                return cur.lastrowid
            except BaseException:
                g.db.execute("ROLLBACK")
                raise

    def finish(self, ledger_id: int, state: str, actual: int | None = None):
        """settled: the real cost is known. released: nothing was charged.
        review: unclear, counted in full until the owner clears it."""
        assert state in ("settled", "released", "review")
        with self.g.lock:
            self.g.db.execute("UPDATE ledger SET state=?, actual=? WHERE id=? AND state='inflight'",
                              (state, actual, ledger_id))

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

    def provider_month(self, provider: str, month: str) -> int:
        """What the gate counts for one provider in one month."""
        return self._sum("provider=? AND month=?", (provider, month))

    def in_review(self, provider: str, month: str) -> int:
        """How many of one provider's calls of one month wait "to review"."""
        return self.g.db.execute(
            "SELECT COUNT(*) FROM ledger WHERE provider=? AND month=? AND state='review'",
            (provider, month)).fetchone()[0]

    def carry_over(self, provider: str, micro: int, month: str | None = None):
        """Money a provider charged that the gate did not count. It belongs to
        no app, and counts against the total cap. With `month`, it is put in
        that finished month, so that it is not on the running month's count."""
        day, this_month = self.day_month()
        if month is None or month == this_month:
            month = this_month
        else:
            day = month + "-01"
        self.g.db.execute(
            "INSERT INTO ledger(app_id,operation,provider,day,month,reserved,actual,state,"
            "created) VALUES('','(counted from the provider figure)',?,?,?,?,?,'cleared',?)",
            (provider, day, month, micro, micro, self.g.clock()))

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
