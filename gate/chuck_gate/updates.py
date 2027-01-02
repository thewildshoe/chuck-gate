"""Updates, as the gate sees them.

The gate cannot write its own program files. It does three things:

- at every start it computes the fingerprint of its own files and compares it
  with the one the owner last approved. If they differ it serves no paid call;
- when the owner pastes a fingerprint on the page, it fetches that release
  into its data folder and computes the fingerprint itself;
- when the owner then approves with the approver, it leaves a request for the
  installer (see installer.py), which checks everything again.
"""
from __future__ import annotations

import json
import os
import shutil
import threading

from . import release
from .errors import Refused
from .util import fsync_dir

# How long the gate waits for the installer's answer. The installer needs
# seconds. After this the request is withdrawn, so a later update can be tried.
INSTALLER_WAIT_SECONDS = 600

# The form of the gate's stored data. A release may ADD tables and settings;
# then this number stays, and an older release still runs on the data (which
# the automatic step back relies on). A release that must change data an
# older release reads raises the number. A gate that finds a higher number
# than its own makes no paid call, and says so. The number is written only
# once a release has fully started, never by one that failed to start.
DATA_VERSION = 1


class Updates:
    def __init__(self, gate, program_dir: str | None, fetcher, result_path: str | None):
        self.g = gate
        self.program_dir = program_dir
        self.fetcher = fetcher
        self.result_path = result_path
        self.staging = os.path.join(gate.data_dir, "staging")
        self.request_path = os.path.join(gate.data_dir, "install-request.json")
        self.problem: str | None = None
        self.installed: str | None = None
        self.files: dict[str, str] = {}
        self._busy = threading.Lock()
        # the release approved before this one, while this one has been put
        # in place by the installer and has not yet fully started
        self._arrived_after: str | None = None
        # when this gate started: a request that waited through an outage is
        # not withdrawn for its age alone (see read_result)
        self._started_at = gate.clock()

    # ---- at start -----------------------------------------------------------

    def _pending(self) -> dict | None:
        raw = self.g._meta("pending_release")
        return json.loads(raw) if raw else None

    def _clear_pending(self):
        self.g.db.execute("DELETE FROM meta WHERE key='pending_release'")
        try:
            os.unlink(self.request_path)
        except OSError:
            pass

    def check_data_version(self):
        g = self.g
        try:
            stored = int(g._meta("data_version", 1))
        except ValueError:
            stored = DATA_VERSION + 1
        if stored > DATA_VERSION:
            self.problem = "the gate's data was written by a newer release than this one"
            g._safe_log("alert", what="data_newer_than_release", data_version=stored,
                        release_data_version=DATA_VERSION)
            g.ring_doorbell()

    def mark_started(self):
        """Called once the gate is up, answers on its page, and the system
        that started it has been told. Only here does a release put its mark
        on the data. One that never gets here has changed nothing, so the
        release the installer puts back finds the data as it left them, with
        or without the installer's note about the step back."""
        g = self.g
        with g.lock:
            stored = g._meta("data_version")
            if stored is not None and not (stored.lstrip("-").isdigit()
                                           and int(stored) <= DATA_VERSION):
                # Data written by a newer release than this one (or a number
                # that cannot be read): this release puts no mark on them. It
                # has said so at start and makes no paid call.
                return
            if stored is None or int(stored) < DATA_VERSION:
                g._set_meta("data_version", DATA_VERSION)
            if self._arrived_after is not None and self.installed:
                before = self._arrived_after
                g._set_meta("previous_release", before)
                g._set_meta("approved_release", self.installed)
                self._clear_pending()
                self._arrived_after = None
                g.db.execute("DELETE FROM meta WHERE key='stepped_back'")
                shutil.rmtree(os.path.join(self.staging, self.installed), ignore_errors=True)
                g._safe_log("release_installed", fingerprint=self.installed, before=before)
            if self.installed and g._meta("started_release") != self.installed:
                # Another release runs now than at the last full start: an
                # update, a step back, or "go back". What waited was stored
                # under the other release's operation list (where a request
                # goes, how long it may wait): it ends, and the app asks again.
                g.phone.end_waiting("another release of the gate was started")
                g._set_meta("started_release", self.installed)

    def start_not_marked(self, fault: str):
        """`mark_started` failed. The gate is up and the system knows it, so
        it stays up: with no paid call, and with a line and a ring that say
        why. The owner can go back to the release from before on the page."""
        g = self.g
        self.problem = self.problem or \
            "this release started and could not put its mark on the gate's data"
        g._safe_log("alert", what="start_not_marked", fault=str(fault)[:60])
        g.ring_doorbell()

    def _note_step_back(self, failed: str, result: dict):
        g = self.g
        g._set_meta("stepped_back", json.dumps({"at": g.clock(), "from": failed,
                                                "to": self.installed}))
        g._safe_log("release_stepped_back", fingerprint=failed, back_to=self.installed,
                    why=str(result.get("why"))[:200])

    def check_at_start(self):
        g = self.g
        self.check_data_version()
        if self.program_dir is None:
            return
        try:
            self.files = release.files_of(self.program_dir)
        except release.ReleaseError as e:
            self.problem = f"the gate's own files cannot be checked: {e}"
            g._safe_log("alert", what="release_mismatch", why=str(e)[:200])
            g.ring_doorbell()
            return
        self.installed = release.fingerprint_of(self.files)
        approved, pending = g._meta("approved_release"), self._pending()
        if approved is None:
            # a new gate: the setup script installed this release
            g._set_meta("approved_release", self.installed)
            g._safe_log("release_at_first_start", fingerprint=self.installed)
        elif pending and pending["fingerprint"] == self.installed != approved:
            # The installer has put the approved release in place. That is
            # written into the data only when this release has fully started
            # (mark_started). Written here, a release that then did not come
            # up would leave "approved: a release that is not installed"
            # behind, and the release put back would depend on the
            # installer's note to make sense of it; that note is lost when
            # the server restarts.
            self._arrived_after = approved
        elif pending and pending["fingerprint"] == self.installed == approved:
            # the installer has put the approved release back (see go_back)
            self._clear_pending()
            g._safe_log("release_put_back", fingerprint=self.installed)
        elif self.installed != approved:
            self.problem = self.problem or \
                "the gate's own files are not the release the owner approved"
            g._safe_log("alert", what="release_mismatch", installed=self.installed,
                        approved=approved)
            g.ring_doorbell()
        self.read_result()

    def _result(self, pending: dict) -> dict | None:
        """The installer's answer to the waiting request, if there is one."""
        if not self.result_path:
            return None
        try:
            with open(self.result_path, "r", encoding="utf-8") as f:
                result = json.loads(f.read(2000))
        except (OSError, ValueError):
            return None
        if not isinstance(result, dict) or result.get("id") != pending["id"] \
                or type(result.get("ok")) is not bool:
            return None
        return result

    def read_result(self):
        """Has the installer answered the waiting request with a no? Or not
        answered at all for so long that it never will?"""
        pending = self._pending()
        if not pending:
            return
        result = self._result(pending)
        if result and result["ok"]:
            # installed; the new release takes over at the gate's next start
            return
        if result:
            why = str(result.get("why"))[:200]
        elif self.g.clock() - max(pending.get("at", 0), self._started_at) \
                > INSTALLER_WAIT_SECONDS:
            # Counted from this gate's start as well. After an outage the
            # system starts the installer and the gate together, and a gate
            # that withdrew the request for its age would do so while the
            # installer carries it out. And when the installer had done its
            # work before the outage, its answer is lost with the restart:
            # the release asked for runs, and `mark_started` settles it.
            why = "the installer did not answer"
        else:
            return
        with self.g.lock:
            self._clear_pending()
            if result and self.installed and result.get("stepped_back_to") == self.installed:
                # it was installed, did not start, and this release was put back
                self._note_step_back(pending["fingerprint"], result)
            else:
                self.g._safe_log("release_not_installed", fingerprint=pending["fingerprint"],
                                 why=why)
        self.g.ring_doorbell()

    # ---- from the page ------------------------------------------------------

    def fetch(self, fingerprint) -> dict:
        """Fetch the release with this fingerprint and compute the fingerprint
        of what arrived. Nothing is compared by eye."""
        g = self.g
        if not release.is_fingerprint(fingerprint):
            raise Refused("bad_fingerprint")
        if self.fetcher is None:
            raise Refused("updates_not_set_up")
        if not self._busy.acquire(blocking=False):
            raise Refused("fetch_in_progress")
        try:
            if self._pending():
                # the installer may be reading what was fetched before
                raise Refused("update_in_progress")
            if not g.disk_ok():
                raise Refused("disk_low")
            try:
                archive = self.fetcher(fingerprint)
            except Exception as e:
                raise Refused("release_not_fetched", why=type(e).__name__) from None
            os.makedirs(self.staging, mode=0o700, exist_ok=True)
            work = os.path.join(self.staging, "fetching")
            shutil.rmtree(work, ignore_errors=True)
            try:
                release.unpack(archive, work)
                files = release.files_of(work)
            except release.ReleaseError as e:
                shutil.rmtree(work, ignore_errors=True)
                raise Refused("release_not_acceptable", why=str(e)[:200]) from None
            got = release.fingerprint_of(files)
            if got != fingerprint:
                shutil.rmtree(work, ignore_errors=True)
                raise Refused("release_does_not_match", pasted=fingerprint, fetched=got)
            # one fetched release is kept at a time: fetching cannot fill the disk
            for name in os.listdir(self.staging):
                if name != "fetching":
                    shutil.rmtree(os.path.join(self.staging, name), ignore_errors=True)
            dest = os.path.join(self.staging, fingerprint)
            os.rename(work, dest)
            g._safe_log("release_fetched", fingerprint=fingerprint, files=len(files))
            return {"fingerprint": fingerprint, "files": len(files),
                    "installed_now": self.installed,
                    **release.difference(self.files, files)}
        finally:
            self._busy.release()

    def _ask_installer(self, action: str, fingerprint: str):
        g = self.g
        if self._pending():
            raise Refused("update_in_progress")
        request = {"id": int(g._meta("install_requests", 0)) + 1, "action": action,
                   "fingerprint": fingerprint}
        g._set_meta("install_requests", request["id"])
        g._set_meta("pending_release", json.dumps({**request, "at": g.clock()}))
        tmp = self.request_path + ".new"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(request, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.request_path)
        fsync_dir(g.data_dir)

    def install(self, fingerprint) -> dict:
        """The owner approved this fingerprint with the approver."""
        if not release.is_fingerprint(fingerprint):
            raise Refused("bad_fingerprint")
        if fingerprint == self.installed:
            raise Refused("already_installed")
        if self._pending():
            raise Refused("update_in_progress")
        if not self._busy.acquire(blocking=False):
            raise Refused("fetch_in_progress")      # not while the files are being replaced
        try:
            try:
                staged = release.fingerprint(os.path.join(self.staging, fingerprint))
            except release.ReleaseError:
                raise Refused("release_not_fetched") from None
            if staged != fingerprint:
                # what was fetched has changed since it was checked
                raise Refused("release_does_not_match", pasted=fingerprint, fetched=staged)
            self._ask_installer("install", fingerprint)
        finally:
            self._busy.release()
        return {}

    def go_back(self) -> dict:
        """Back to the release from before. When the installed files are not
        the approved release at all (an installer that answered too late, a
        program swapped without the owner, or a step back after the new
        release had already been written down as approved), "back" is the
        approved release.

        In that state the installer is asked to INSTALL it, not to "go back"
        to it. The installer takes "go back" only for the one release it
        keeps as the one from before, and after a step back that is another
        one: the request was refused and the page's button led nowhere
        (review of 2026-12-31, part three, T1). The installer still has its
        own checked folder of every release it installed since its last good
        run, and for an install it checks that folder's fingerprint again.
        If the folder is gone, the installer says so, and the owner fetches
        the release again."""
        approved = self.g._meta("approved_release")
        if self.installed and approved and self.installed != approved:
            self._ask_installer("install", approved)
            return {"fingerprint": approved}
        previous = self.g._meta("previous_release")
        if not previous:
            raise Refused("no_previous_release")
        self._ask_installer("go_back", previous)
        return {"fingerprint": previous}

    def status(self) -> dict:
        pending = self._pending()
        result = self._result(pending) if pending else None
        stepped = self.g._meta("stepped_back")
        return {"installed": self.installed,
                "stepped_back": json.loads(stepped) if stepped else None,
                "installed_needs_restart": bool(result and result["ok"]),
                "approved": self.g._meta("approved_release"),
                "previous": self.g._meta("previous_release"),
                "problem": self.problem,
                "waiting_for_installer": pending["fingerprint"] if pending else None}


class HttpFetcher:
    """Fetches a release archive by its fingerprint from one fixed address."""

    def __init__(self, transport, url_template: str, headers: dict | None = None,
                 timeout: float = 120.0):
        self.transport, self.url_template = transport, url_template
        self.headers, self.timeout = headers or {}, timeout

    def __call__(self, fingerprint: str) -> bytes:
        status, data = self.transport("GET", self.url_template.format(fingerprint=fingerprint),
                                      self.headers, None, self.timeout)
        if status != 200:
            raise RuntimeError(f"status {status}")
        return data
