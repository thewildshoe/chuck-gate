"""Append-only log. Each line carries the fingerprint of the line before, so a
changed or removed line breaks the chain."""
from __future__ import annotations

import hashlib
import json
import math
import os
from dataclasses import dataclass

from .errors import LogUnavailable
from .util import fsync_dir

ZERO = "0" * 64
# No line the gate writes comes near this (a line holds codes, names and
# numbers, never the text of a request). A longer one is not read into
# memory at start: the log counts as damaged.
MAX_LINE_BYTES = 1 << 20


def _not_a_number(word):
    raise ValueError(word)      # NaN, Infinity: no line of the gate holds them


def _line_hash(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


@dataclass
class VerifyResult:
    ok: bool
    lines: int
    head: str
    broken_line: int | None = None  # 1-based line number in the file
    reason: str | None = None
    last_ts: float = 0.0            # the latest time any line carries


def verify_file(path: str, expected_head: str | None = None,
                expected_lines: int | None = None) -> VerifyResult:
    """Check the whole chain. Names the first broken line. `expected_head` and
    `expected_lines` are a fingerprint and count saved elsewhere (for example
    in the phone's browser); the log may have grown past them, never shrunk."""
    try:
        f = open(path, "rb")
    except FileNotFoundError:
        f = open(os.devnull, "rb")
    # Read line by line: what this needs in memory is one line, however long
    # the log has grown (review of 2026-12-31, part two, N3).
    with f:
        return _verify(f, expected_head, expected_lines)


def _verify(f, expected_head, expected_lines) -> VerifyResult:
    prev = ZERO
    count = 0
    last_ts = 0.0
    seen_expected = expected_head is None or expected_head == ZERO
    size = f.seek(0, os.SEEK_END)
    if size:
        f.seek(size - 1)
        if f.read(1) != b"\n":
            # said before anything else is looked at, as it always was
            f.seek(0)
            whole = sum(chunk.count(b"\n") for chunk in iter(lambda: f.read(1 << 20), b""))
            return VerifyResult(False, whole, prev, whole + 1, "last line is cut off")
    f.seek(0)
    while True:
        raw = f.readline(MAX_LINE_BYTES + 1)
        if not raw:
            break
        count += 1
        if not raw.endswith(b"\n"):     # the file ends with a newline: looked at above
            return VerifyResult(False, count - 1, prev, count,
                                "line is too long to be a log record")
        raw = raw[:-1]
        try:
            rec = json.loads(raw, parse_constant=_not_a_number)
            if type(rec["seq"]) is not int or isinstance(rec["ts"], bool) or \
                    not isinstance(rec["ts"], (int, float)) or \
                    not math.isfinite(rec["ts"]) or \
                    not isinstance(rec["kind"], str) or not isinstance(rec["data"], dict):
                raise ValueError
            ok_shape = rec["seq"] == count and rec["prev"] == prev
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            # RecursionError: a line nested deeper than the reader goes. It
            # is a damaged log like any other, and not a gate that cannot
            # start (second outside review of 2026-12-31, part 4, finding 2).
            return VerifyResult(False, count - 1, prev, count, "line is not a log record")
        if not ok_shape:
            return VerifyResult(False, count - 1, prev, count,
                                "line does not follow the line before it")
        prev = _line_hash(raw)
        try:
            last_ts = max(last_ts, float(rec["ts"]))
        except OverflowError:           # a whole number too large to be a time
            pass
        if expected_head is not None and prev == expected_head and \
                (expected_lines is None or expected_lines == count):
            seen_expected = True
    if not seen_expected:
        return VerifyResult(False, count, prev, None,
                            "the saved fingerprint is not in this log (lines removed or replaced)")
    return VerifyResult(True, count, prev, last_ts=last_ts)


WITHHELD = "[key withheld]"


def _withhold(value, forms):
    """The same value with every spelling of a whole key cut out of its texts."""
    if isinstance(value, str):
        for form in forms:
            if form in value:
                value = value.replace(form, WITHHELD)
        return value
    if isinstance(value, dict):
        return {_withhold(k, forms) if isinstance(k, str) else k: _withhold(v, forms)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_withhold(v, forms) for v in value]
    return value


class AuditLog:
    def __init__(self, path: str, bodies_dir: str, clock, secret_forms=lambda: ()):
        self.path = path
        self.bodies_dir = bodies_dir
        self.clock = clock
        self.secret_forms = secret_forms
        self.broken: str | None = None
        self.seq = 0
        self.head = ZERO
        self.last_ts = 0.0
        os.makedirs(bodies_dir, mode=0o700, exist_ok=True)
        self._load()

    def _load(self):
        self.cut_bytes = self._cut_unfinished_tail()
        res = verify_file(self.path)
        if not res.ok:
            self.broken = f"line {res.broken_line}: {res.reason}"
            return
        self.seq, self.head = res.lines, res.head
        # the latest time any line carries, wherever in the log it is
        self.last_ts = res.last_ts

    def _cut_unfinished_tail(self) -> int:
        """A power loss while a line was being written leaves half a line at
        the end. It was never finished, so nothing was done on its strength:
        cut it off. The gate writes a line saying so. Whole lines are never
        touched, and the saved fingerprint is still checked afterwards."""
        try:
            with open(self.path, "rb") as f:
                size = f.seek(0, os.SEEK_END)
                # looked for from the end, a piece at a time: the whole log
                # is never held in memory
                keep, at = 0, size
                while at and not keep:
                    step = min(at, 1 << 16)
                    at -= step
                    f.seek(at)
                    piece = f.read(step)
                    if at + step == size and piece.endswith(b"\n"):
                        return 0
                    found = piece.rfind(b"\n")
                    if found >= 0:
                        keep = at + found + 1
        except (FileNotFoundError, IsADirectoryError):
            return 0
        if not size:
            return 0
        try:
            with open(self.path, "r+b") as f:
                f.truncate(keep)
                f.flush()
                os.fsync(f.fileno())
        except OSError:
            return 0
        return size - keep

    def check_saved_head(self, saved_head: str, saved_lines: int):
        """Called at start with the head the gate last saved in its own state."""
        res = verify_file(self.path, saved_head, saved_lines)
        if not res.ok:
            self.broken = res.reason

    def append(self, kind: str, **data) -> int:
        """Write one line and return its number. Raises LogUnavailable."""
        if self.broken:
            raise LogUnavailable(self.broken)
        # The gate never hands a key to the log. Should one arrive anyway, it
        # is cut out of the line. The line is still written, and the caller is
        # answered as for any other line: refusing here would tell a caller
        # whether a guess was right, and a key that happened to match the log's
        # own words would stop every later line.
        forms = sorted((f for f in self.secret_forms() if f), key=len, reverse=True)
        rec = {"seq": self.seq + 1, "ts": round(float(self.clock()), 3), "kind": kind,
               "prev": self.head, "data": _withhold(data, forms) if forms else data}
        line = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
        if len(line) > MAX_LINE_BYTES:
            # never written: at the next start the reader would call the
            # whole log damaged over it
            raise LogUnavailable("line too long for the log")
        new_file = not os.path.exists(self.path)
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        except OSError as e:
            raise LogUnavailable(f"cannot open log: {e.strerror}") from None
        try:
            size = os.fstat(fd).st_size
            try:
                written = os.write(fd, line + b"\n")
                if written != len(line) + 1:
                    raise OSError(28, "short write")
                os.fsync(fd)
            except OSError as e:
                try:
                    os.ftruncate(fd, size)
                except OSError:
                    pass
                raise LogUnavailable(f"cannot write log: {e.strerror}") from None
        finally:
            os.close(fd)
        if new_file:
            fsync_dir(os.path.dirname(self.path))
        self.seq += 1
        self.head = _line_hash(line)
        self.last_ts = max(self.last_ts, rec["ts"])
        return self.seq

    def store_body(self, body: bytes) -> str:
        """Keep the full text beside the log; the log line carries this hash."""
        h = hashlib.sha256(body).hexdigest()
        p = os.path.join(self.bodies_dir, h)
        if not os.path.exists(p):
            try:
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(body)
                    f.flush()
                    os.fsync(f.fileno())
            except FileExistsError:
                pass
            except OSError as e:
                raise LogUnavailable(f"cannot store request text: {e.strerror}") from None
        return h

    def head_at(self, seq: int) -> str | None:
        """The fingerprint the log had when it was `seq` lines long."""
        try:
            with open(self.path, "rb") as f:
                for n, raw in enumerate(f, 1):
                    if n == seq:
                        return _line_hash(raw.rstrip(b"\n"))
        except OSError:
            pass
        return None

    def last_lines(self, count: int, reach: int = 512 * 1024) -> list[dict]:
        """The last `count` lines, read from the end of the file: the cost
        does not grow with the log."""
        try:
            with open(self.path, "rb") as f:
                size = f.seek(0, os.SEEK_END)
                start = max(0, size - reach)
                f.seek(start)
                pieces = f.read().split(b"\n")
        except FileNotFoundError:
            return []
        if start:
            pieces = pieces[1:]         # the first piece began in the middle of a line
        out = []
        for raw in [p for p in pieces if p.strip()][-count:]:
            try:
                out.append(json.loads(raw, parse_constant=_not_a_number))
            except (ValueError, RecursionError):
                pass
        return out

    def read_lines(self, after_seq: int = 0, limit: int = 500) -> list[dict]:
        out = []
        try:
            with open(self.path, "rb") as f:
                while True:
                    raw = f.readline(MAX_LINE_BYTES + 1)
                    if not raw:
                        break
                    try:
                        rec = json.loads(raw, parse_constant=_not_a_number)
                        wanted = rec["seq"] > after_seq
                    except (ValueError, KeyError, TypeError, RecursionError):
                        break           # a damaged log is read up to the damage
                    if wanted:
                        out.append(rec)
                        if len(out) >= limit:
                            break
        except FileNotFoundError:
            pass
        return out
