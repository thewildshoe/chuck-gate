"""Append-only log. Each line carries the fingerprint of the line before, so a
changed or removed line breaks the chain.

The log is kept in parts (volumes), so that a start of the gate reads only
the newest one however long the log has grown (stated limit 18).

- `log.jsonl` is always the newest part, the one being written.
  `log-000001.jsonl`, `log-000002.jsonl`, ... are the closed parts.
- EVERY PART IS A COMPLETE LOG OF THE OLD FORM: its lines are numbered from
  1 and its first line follows nothing. A release from before the parts
  existed reads the newest part as the whole log and goes on working; a
  form it could not read would leave it with a log it calls damaged, and
  such a gate takes no change from the page, an update included.
- From part 2 on, the first line of a part is of kind `log_volume` and
  carries what came before it: how many lines, the fingerprint of the last
  of them, and the latest time any of them carries. Through that line the
  newest part's fingerprint stands for the whole log, as one file's did.
  Only the first line of a file is ever read as such a line.
- The numbers the gate gives out (an answer's `log_seq`, the phone's saved
  place, the page, the laptop's reading) count over all parts. Inside a
  file the numbers are the part's own.
- A start checks the newest part. The older parts are checked afterwards,
  one at a time: each against its own chain, and its end against what the
  next part's first line says. Damage found there is a damaged log.
- Nothing is ever removed by the gate on its own. The owner can remove the
  oldest parts (`remove_through`), to free disk space. The texts of
  requests are kept beside the part whose lines name them (`bodies/` for
  part 1, `bodies/000002/` and so on after it), and go with their part.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
from dataclasses import dataclass

from .errors import LogUnavailable
from .util import fsync_dir

ZERO = "0" * 64
# No line the gate writes comes near this (a line holds codes, names and
# numbers, never the text of a request). A longer one is not read into
# memory at start: the log counts as damaged.
MAX_LINE_BYTES = 1 << 20
# A part is closed, and the next one begun, at this many lines or bytes.
# 100,000 lines were checked in about a second in the workshop; the server's
# own speed is still to be measured, and the 90 seconds a start may take
# leave room for a machine many times slower.
VOLUME_LINES = 100_000
VOLUME_BYTES = 64 * 1024 * 1024
HEADER = "log_volume"
NEXT_NAME = "log.next"
_CLOSED = re.compile(r"^log-(\d{6})\.jsonl$")
# `head_at` for a line in a part the owner removed: it cannot be compared
REMOVED = "removed"


def closed_name(volume: int) -> str:
    return f"log-{volume:06d}.jsonl"


def closed_volumes(folder: str) -> dict:
    """The closed parts in a folder: number -> path."""
    found = {}
    try:
        names = os.listdir(folder)
    except OSError:
        return found
    for name in names:
        m = _CLOSED.match(name)
        if m and int(m.group(1)) >= 1:
            found[int(m.group(1))] = os.path.join(folder, name)
    return found


def first_ts(path: str) -> float | None:
    """The time of a part's first line."""
    try:
        with open(path, "rb") as f:
            ts = json.loads(f.readline(MAX_LINE_BYTES + 1), parse_constant=_not_a_number)["ts"]
        return float(ts) if isinstance(ts, (int, float)) and not isinstance(ts, bool) else None
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        return None


def read_header(path: str) -> dict | None:
    """What a part's first line says about the parts before it, or None if
    the file does not begin with such a line (part 1 does not)."""
    try:
        with open(path, "rb") as f:
            raw = f.readline(MAX_LINE_BYTES + 1)
        rec = json.loads(raw, parse_constant=_not_a_number)
        data = rec["data"]
        if rec["kind"] != HEADER or not raw.endswith(b"\n"):
            return None
        ok = type(data["volume"]) is int and data["volume"] >= 2 and \
            type(data["lines_before"]) is int and data["lines_before"] >= 1 and \
            isinstance(data["head_before"], str) and \
            re.fullmatch(r"[0-9a-f]{64}", data["head_before"]) and \
            not isinstance(data["last_ts_before"], bool) and \
            isinstance(data["last_ts_before"], (int, float)) and \
            math.isfinite(data["last_ts_before"])
        if not ok:
            return None
        return {"volume": data["volume"], "base": data["lines_before"],
                "head_before": data["head_before"],
                "last_ts_before": float(data["last_ts_before"])}
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        return None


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
                            "the saved fingerprint is not in this log (lines removed or replaced)",
                            last_ts)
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


# how much of the kept log is read through at a removal to see which old
# texts a kept line still names (about four full parts)
TEXT_SCAN_BYTES = 256 * 1024 * 1024
_TEXT_NAME = re.compile(rb"[0-9a-f]{64}")


class AuditLog:
    def __init__(self, path: str, bodies_dir: str, clock, secret_forms=lambda: (),
                 saved: tuple | None = None, removed_through: int = 0,
                 volume_lines: int = VOLUME_LINES, volume_bytes: int = VOLUME_BYTES,
                 damaged_part: int | None = None):
        """`path` is the newest part. `saved` is the place the gate last
        saved in its own state: (lines in the newest part, fingerprint).
        `removed_through` is the number of the last part the owner removed.
        `damaged_part` is an older part in which the gate found damage
        before it was last stopped: it is looked at again before anything
        else is done with the log."""
        self.path = path
        self.dir = os.path.dirname(path)
        self.bodies_dir = bodies_dir
        self.clock = clock
        self.secret_forms = secret_forms
        self.volume_lines, self.volume_bytes = volume_lines, volume_bytes
        self.removed_through = removed_through
        self.broken: str | None = None
        self.volume = 1         # the number of the newest part
        self.base = 0           # lines in all parts before it
        self.seq = 0            # lines in the whole log
        self.head = ZERO
        self.last_ts = 0.0
        self._head_before, self._ts_before = None, 0.0      # from the newest part's first line
        self.older: dict = {}   # closed parts: number -> path, base, head_before, last_ts_before
        self.unchecked: list = []   # closed parts not yet checked since this start
        self.rotation_problem: str | None = None
        self.damaged_part: int | None = None    # an older part found damaged
        os.makedirs(bodies_dir, mode=0o700, exist_ok=True)
        self._load(saved)
        if self.broken is None and damaged_part in self.older:
            # Damage found in an older part is not forgotten at a restart
            # (review of 2027-01-02, finding 3): the older parts are checked
            # one by one after a start, and until that part's turn came
            # again the gate would have served as if nothing were wrong. The
            # part is read again here, so that a part put back sound is
            # believed, and a damaged one stops the log from the first moment.
            self._check_part(damaged_part)

    def _load(self, saved=None):
        self._undo_cut_off_rotation()
        self.cut_bytes = self._cut_unfinished_tail()
        header = read_header(self.path)
        if header:
            self.volume, self.base = header["volume"], header["base"]
            self._head_before, self._ts_before = header["head_before"], header["last_ts_before"]
        index_problem = self._index_older_parts(header)
        # ONE pass over the newest part, with the saved place in it (it was
        # two: one to load, one against the saved place)
        res = verify_file(self.path, saved[1], saved[0]) if saved else verify_file(self.path)
        if not res.ok and res.broken_line is not None:
            self.seq = self.base
            self.broken = f"line {res.broken_line}: {res.reason}"
            return
        self.seq, self.head = self.base + res.lines, res.head
        # the latest time any line carries, wherever in the log it is
        self.last_ts = max(self._ts_before, res.last_ts)
        if index_problem:
            self.broken = index_problem
        elif not res.ok and not self._saved_in_the_part_before(saved):
            self.broken = res.reason

    def _index_older_parts(self, header) -> str | None:
        """Where each closed part begins, from its first line. Cheap: one
        line per part. Their contents are checked later (check_next_older)."""
        files = closed_volumes(self.dir)
        for k in [k for k in files if k <= self.removed_through]:
            # the owner's removal was cut off half way: it is finished here
            try:
                os.unlink(files.pop(k))
            except OSError:
                return f"part {k} of the log was to be removed and could not be"
        for k, folder in self._text_folders().items():
            if k <= self.removed_through:
                shutil.rmtree(folder, ignore_errors=True)
        if header is None and files:
            return "older parts of the log exist, and the newest part does not say which part it is"
        for k in files:
            if k >= self.volume:
                return f"part {k} of the log exists, and the newest part says it is part {self.volume}"
        for k in range(self.removed_through + 1, self.volume):
            if k not in files:
                return f"part {k} of the log is missing"
            if k == 1:
                info = {"base": 0, "head_before": None, "last_ts_before": 0.0}
            else:
                info = read_header(files[k])
                if info is None or info["volume"] != k:
                    return f"part {k} of the log does not begin as part {k}"
            self.older[k] = {"path": files[k], "base": info["base"],
                             "head_before": info["head_before"],
                             "last_ts_before": info["last_ts_before"]}
        bases = [self.older[k]["base"] for k in sorted(self.older)] + [self.base]
        if any(a >= b for a, b in zip(bases, bases[1:])):
            return "the parts of the log do not follow one another"
        self.unchecked = sorted(self.older)
        return None

    def _saved_in_the_part_before(self, saved) -> bool:
        """The place saved in the gate's state is not in the newest part. That
        is in order in one case: the gate stopped between beginning a new
        part and saving the new place, so the saved place lies at the end of
        the part before, or a little before its end."""
        if saved is None or self._head_before is None:
            return False
        lines, head = saved
        before = self.older.get(self.volume - 1)
        if head == self._head_before and \
                (before is None or lines == self.base - before["base"]):
            return True
        return before is not None and verify_file(before["path"], head, lines).ok

    def _undo_cut_off_rotation(self):
        """A new part is begun in three steps (see `rotate`). A stop between
        them leaves either the new part's first line waiting in its own
        file, or the old part under two names. Both are put back to "not yet
        begun"; the gate begins the new part again at its next upkeep."""
        try:
            os.unlink(os.path.join(self.dir, NEXT_NAME))
        except OSError:
            pass
        files = closed_volumes(self.dir)
        if files:
            top = files[max(files)]
            try:
                if os.path.samefile(top, self.path):
                    os.unlink(top)
            except OSError:
                pass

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
        """The place a gate last saved, against the newest part. (The gate
        itself hands the place to the constructor, which reads the part once.)"""
        res = verify_file(self.path, saved_head, saved_lines)
        if not res.ok and not self._saved_in_the_part_before((saved_lines, saved_head)):
            self.broken = res.reason

    def place(self) -> tuple:
        """What the gate saves in its own state after every line: the line's
        number in the newest part, and the fingerprint. Kept in the part's
        own numbers, so that a release from before the parts finds it."""
        return self.seq - self.base, self.head

    # ---- the parts -----------------------------------------------------------

    def rotation_due(self) -> bool:
        if self.broken:
            return False
        if self.seq - self.base >= self.volume_lines:
            return True
        try:
            return os.path.getsize(self.path) >= self.volume_bytes
        except OSError:
            return False

    def rotate(self):
        """Close the newest part and begin the next one. Raises LogUnavailable,
        and then nothing has changed.

        Three steps, so that `log.jsonl` exists and is a whole, valid log at
        every moment: the new part's first line is written to a file of its
        own; the old part gets its closed name as a second name for the same
        file; the new file takes the name `log.jsonl`."""
        if self.broken:
            raise LogUnavailable(self.broken)
        if self.seq - self.base < 2:
            return                  # nothing in it yet worth closing
        closed = os.path.join(self.dir, closed_name(self.volume))
        waiting = os.path.join(self.dir, NEXT_NAME)
        ts = round(float(self.clock()), 3)
        rec = {"seq": 1, "ts": ts, "kind": HEADER, "prev": ZERO,
               "data": {"volume": self.volume + 1, "lines_before": self.seq,
                        "head_before": self.head,
                        "last_ts_before": max(self.last_ts, 0.0)}}
        line = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
        try:
            fd = os.open(waiting, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                if os.write(fd, line + b"\n") != len(line) + 1:
                    raise OSError(28, "short write")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.link(self.path, closed)
            # the second name is on the disk before the first changes hands
            fsync_dir(self.dir)
            try:
                os.replace(waiting, self.path)
            except OSError:
                os.unlink(closed)
                raise
            fsync_dir(self.dir)
        except OSError as e:
            try:
                os.unlink(waiting)
            except OSError:
                pass
            self.rotation_problem = e.strerror or type(e).__name__
            raise LogUnavailable(f"cannot begin a new part of the log: {self.rotation_problem}") \
                from None
        self.rotation_problem = None
        # written by this gate and checked as it was written: not "unchecked"
        self.older[self.volume] = {"path": closed, "base": self.base,
                                   "head_before": self._head_before,
                                   "last_ts_before": self._ts_before}
        self._head_before, self._ts_before = self.head, max(self.last_ts, 0.0)
        self.volume, self.base = self.volume + 1, self.seq
        self.seq += 1
        self.head = _line_hash(line)
        self.last_ts = max(self.last_ts, ts)

    def check_next_older(self) -> str | None:
        """Check one closed part that has not been checked since this start:
        its own chain from its first line, and its end against what the next
        part's first line says of it. Returns the damage, if any; the log
        then counts as damaged, as it does when the newest part is."""
        if self.broken or not self.unchecked:
            return None
        return self._check_part(self.unchecked[0])

    def _check_part(self, k: int) -> str | None:
        info, after = self.older[k], self.older.get(k + 1)
        if after is None:
            after = {"base": self.base, "head_before": self._head_before,
                     "last_ts_before": self._ts_before}
        res = verify_file(info["path"])
        why = None
        if not res.ok:
            why = f"line {res.broken_line}: {res.reason}"
        elif info["base"] + res.lines != after["base"] or res.head != after["head_before"]:
            why = "it does not end where the next part says it ended"
        if why:
            self.damaged_part = k
            self.broken = f"part {k} of the log: {why}"
            return self.broken
        if k in self.unchecked:
            self.unchecked.remove(k)
        return None

    def parts(self, listed: int = 40) -> dict:
        """For the page. The oldest parts are listed one by one (they are the
        ones the owner can remove), the rest are counted."""
        oldest = []
        ks = sorted(self.older)
        for n, k in enumerate(ks[:listed]):
            info = self.older[k]
            end = self.older[ks[n + 1]]["base"] if n + 1 < len(ks) else self.base
            try:
                size = os.path.getsize(info["path"])
            except OSError:
                size = None
            oldest.append({"part": k, "lines": end - info["base"], "from": first_ts(info["path"]),
                           "bytes": size, "checked": k not in self.unchecked})
        return {"newest": self.volume, "older": len(self.older),
                "not_yet_checked": len(self.unchecked),
                "removed_through": self.removed_through,
                "lines_in_newest": self.seq - self.base,
                "problem": self.rotation_problem, "oldest": oldest}

    # ---- freeing disk space: only ever on the owner's decision ---------------------

    def first_ts_after(self, through: int) -> float | None:
        """The time of the first line that stays when the parts up to
        `through` are removed."""
        after = self.older.get(through + 1)
        return first_ts(after["path"] if after else self.path)

    def remove_through(self, through: int) -> dict:
        """Remove the closed parts up to and including `through`, with the
        texts kept beside them. The caller has checked that the owner
        approved it, that each was checked, and has saved `through` in the
        gate's state first: a removal that is cut off is finished at the
        next start. Returns what was freed."""
        if not self.removed_through < through < self.volume:
            raise ValueError("no such part")
        cut = self.first_ts_after(through)
        lines = self.older[through + 1]["base"] if through + 1 in self.older else self.base
        freed = 0
        for k in sorted(k for k in self.older if k <= through):
            path = self.older.pop(k)["path"]
            try:
                freed += os.path.getsize(path)
                os.unlink(path)
            except OSError:
                pass
        self.removed_through = through
        for k, folder in self._text_folders().items():
            if k <= through:
                freed += _tree_bytes(folder)
                shutil.rmtree(folder, ignore_errors=True)
        # Part 1's texts lie in the folder itself. Only those from before
        # the first line that stays are removed: a release from before the
        # parts, put back for a while, writes there too. And that release
        # keeps ONE copy of a text: sent again while it runs, a text first
        # stored long ago gets no new file, and a line that stays names it
        # (review of 2027-01-02, finding 5). So a text that a kept line
        # names is kept, whatever its age, unless a part that stays has a
        # copy of its own.
        try:
            old, copied = {}, set()
            for entry in os.scandir(self.bodies_dir):
                if entry.is_file(follow_symlinks=False) and cut is not None \
                        and entry.stat(follow_symlinks=False).st_mtime < cut:
                    old[entry.name] = entry
            for folder in self._text_folders().values():
                copied.update(os.listdir(folder))
            only_here = set(old) - copied
            named = self._named_in_kept_lines(only_here) if only_here else set()
            if named is None:
                # the kept parts are too long to read through now: these
                # stay, and go later with the part being written
                named = only_here
            for name, entry in old.items():
                if name not in named:
                    freed += entry.stat(follow_symlinks=False).st_size
                    os.unlink(entry.path)
        except OSError:
            pass
        fsync_dir(self.dir)
        return {"freed_bytes": freed, "lines": lines, "cut_ts": cut}

    def _named_in_kept_lines(self, names: set, limit: int | None = None) -> set | None:
        """Which of these text names are named by a line of a part that is
        kept. None if the kept parts are longer than `limit` bytes: this
        runs inside the owner's change, with the gate's lock held."""
        limit = TEXT_SCAN_BYTES if limit is None else limit
        paths = [path for path, _, _ in self._files()]
        found = set()
        try:
            if sum(os.path.getsize(path) for path in paths) > limit:
                return None
            for path in paths:
                with open(path, "rb") as f:
                    for raw in f:
                        for m in _TEXT_NAME.finditer(raw):
                            name = m.group().decode()
                            if name in names:
                                found.add(name)
        except OSError:
            return None
        return found

    def adopt_stray_texts(self, limit: int = 500) -> int:
        """Once part 1 is gone, a text lying in the folder itself was put
        there by a release from before the parts. It is moved to the part
        being written, a few at a time: kept longer than needed, never
        shorter."""
        if self.removed_through < 1 or self.volume < 2 or self.broken:
            return 0
        moved = 0
        folder = self._text_folder(self.volume)
        try:
            for entry in os.scandir(self.bodies_dir):
                if moved >= limit:
                    break
                if entry.is_file(follow_symlinks=False):
                    os.makedirs(folder, mode=0o700, exist_ok=True)
                    os.replace(entry.path, os.path.join(folder, entry.name))
                    moved += 1
        except OSError:
            pass
        return moved

    def _files(self) -> list:
        """Every part that is kept, oldest first: (path, lines before it, lines to its end)."""
        out = []
        ks = sorted(self.older)
        for n, k in enumerate(ks):
            end = self.older[ks[n + 1]]["base"] if n + 1 < len(ks) else self.base
            out.append((self.older[k]["path"], self.older[k]["base"], end))
        out.append((self.path, self.base, self.seq))
        return out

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
        rec = {"seq": self.seq - self.base + 1, "ts": round(float(self.clock()), 3), "kind": kind,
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

    def _text_folder(self, volume: int) -> str:
        return self.bodies_dir if volume == 1 else os.path.join(self.bodies_dir, f"{volume:06d}")

    def _text_folders(self) -> dict:
        """The folders of texts of parts 2 and later that exist: number -> path."""
        found = {}
        try:
            for entry in os.scandir(self.bodies_dir):
                if re.fullmatch(r"\d{6}", entry.name) and entry.is_dir(follow_symlinks=False):
                    found[int(entry.name)] = entry.path
        except OSError:
            pass
        return found

    def store_body(self, body: bytes) -> str:
        """Keep the full text beside the log; the log line carries this hash.
        It is kept with the part that is being written, so that it can go
        when that part goes, and not before."""
        h = hashlib.sha256(body).hexdigest()
        folder = self._text_folder(self.volume)
        p = os.path.join(folder, h)
        if not os.path.exists(p):
            try:
                if self.volume > 1:
                    os.makedirs(folder, mode=0o700, exist_ok=True)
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
        """The fingerprint the log had when it was `seq` lines long. REMOVED
        if that line lies in a part the owner removed; None if it cannot be
        found."""
        if seq == self.seq:
            return self.head
        if type(seq) is not int or seq < 1 or seq > self.seq:
            return None
        files = self._files()
        for path, base, end in files:
            if base < seq <= end:
                try:
                    with open(path, "rb") as f:
                        for n, raw in enumerate(f, 1):
                            if n == seq - base:
                                return _line_hash(raw.rstrip(b"\n"))
                except OSError:
                    pass
                return None
        # before the oldest part that is kept
        oldest = self.older[min(self.older)] if self.older else \
            {"base": self.base, "head_before": self._head_before}
        if seq == oldest["base"] and oldest["head_before"]:
            return oldest["head_before"]    # the last line of what was removed
        return REMOVED if self.removed_through else None

    @staticmethod
    def _tail(path: str, base: int, count: int, reach: int) -> list[dict]:
        try:
            with open(path, "rb") as f:
                size = f.seek(0, os.SEEK_END)
                start = max(0, size - reach)
                f.seek(start)
                pieces = f.read().split(b"\n")
        except OSError:
            return []
        if start:
            pieces = pieces[1:]         # the first piece began in the middle of a line
        out = []
        for raw in [p for p in pieces if p.strip()][-count:]:
            try:
                rec = json.loads(raw, parse_constant=_not_a_number)
                rec["seq"] = base + rec["seq"]      # the number in the whole log
                out.append(rec)
            except (ValueError, RecursionError, KeyError, TypeError):
                pass
        return out

    def last_lines(self, count: int, reach: int = 512 * 1024) -> list[dict]:
        """The last `count` lines, read from the end of the newest part (and
        of the part before it, when the newest has only just begun): the
        cost does not grow with the log."""
        out = []
        for path, base, _ in reversed(self._files()[-2:]):
            out = self._tail(path, base, count - len(out), reach) + out
            if len(out) >= count:
                break
        return out

    def read_lines(self, after_seq: int = 0, limit: int = 500) -> list[dict]:
        """Lines after number `after_seq`, over all parts that are kept, with
        their numbers in the whole log."""
        out = []
        for path, base, end in self._files():
            if after_seq >= end:
                continue
            try:
                with open(path, "rb") as f:
                    while True:
                        raw = f.readline(MAX_LINE_BYTES + 1)
                        if not raw:
                            break
                        try:
                            rec = json.loads(raw, parse_constant=_not_a_number)
                            rec["seq"] = base + rec["seq"]
                            wanted = rec["seq"] > after_seq
                        except (ValueError, KeyError, TypeError, RecursionError):
                            return out      # a damaged log is read up to the damage
                        if wanted:
                            out.append(rec)
                            if len(out) >= limit:
                                return out
            except OSError:
                pass
        return out


def _tree_bytes(folder: str) -> int:
    total = 0
    try:
        for entry in os.scandir(folder):
            if entry.is_file(follow_symlinks=False):
                total += entry.stat(follow_symlinks=False).st_size
    except OSError:
        pass
    return total


def verify_all(folder: str) -> VerifyResult:
    """Check every part in a folder and how they follow one another, in one
    go: what a start and the checks after it do together. For the owner's own
    look at a copy of the data, and for the tests. `lines` counts the whole
    log; a broken line is named with its part in `reason`."""
    newest = os.path.join(folder, "log.jsonl")
    header = read_header(newest)
    files = closed_volumes(folder)
    top = header["volume"] if header else 1
    order = sorted(files) + [top]
    if (files and not header) or any(k >= top for k in files) or \
            order != list(range(order[0], top + 1)):
        return VerifyResult(False, 0, ZERO, None, "the parts of the log do not follow one another")
    base, head, last_ts = None, None, 0.0
    for k in order:
        path = files.get(k, newest)
        info = read_header(path) if k > 1 else {"volume": 1, "base": 0, "head_before": None,
                                                "last_ts_before": 0.0}
        if info is None or info["volume"] != k:
            return VerifyResult(False, 0, ZERO, None, f"part {k} does not begin as part {k}")
        if base is not None and (info["base"], info["head_before"], info["last_ts_before"]) \
                != (base, head, last_ts):
            return VerifyResult(False, base, head, None,
                                f"part {k} does not begin where part {k - 1} ended")
        res = verify_file(path)
        if not res.ok:
            return VerifyResult(False, info["base"] + res.lines, res.head, res.broken_line,
                                f"part {k}: {res.reason}")
        base, head = info["base"] + res.lines, res.head
        last_ts = max(info["last_ts_before"], res.last_ts)
    return VerifyResult(True, base, head, last_ts=last_ts)
