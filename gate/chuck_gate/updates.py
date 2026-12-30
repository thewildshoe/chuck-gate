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

    def check_at_start(self):
        g = self.g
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
            # the installer has put the approved release in place
            g._set_meta("previous_release", approved)
            g._set_meta("approved_release", self.installed)
            self._clear_pending()
            shutil.rmtree(os.path.join(self.staging, self.installed), ignore_errors=True)
            g._safe_log("release_installed", fingerprint=self.installed, before=approved)
        elif pending and pending["fingerprint"] == self.installed == approved:
            # the installer has put the approved release back (see go_back)
            self._clear_pending()
            g._safe_log("release_put_back", fingerprint=self.installed)
        elif self.installed != approved:
            self.problem = "the gate's own files are not the release the owner approved"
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
        elif self.g.clock() - pending.get("at", 0) > INSTALLER_WAIT_SECONDS:
            why = "the installer did not answer"
        else:
            return
        with self.g.lock:
            self._clear_pending()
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
        the approved release at all (an installer that answered too late, or
        a program swapped without the owner), "back" is the approved release:
        the installer still keeps it as the one from before."""
        approved = self.g._meta("approved_release")
        if self.installed and approved and self.installed != approved:
            previous = approved
        else:
            previous = self.g._meta("previous_release")
        if not previous:
            raise Refused("no_previous_release")
        self._ask_installer("go_back", previous)
        return {"fingerprint": previous}

    def status(self) -> dict:
        pending = self._pending()
        result = self._result(pending) if pending else None
        return {"installed": self.installed,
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
