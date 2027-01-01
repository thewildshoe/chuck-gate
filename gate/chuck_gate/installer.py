"""The installer: the only part that may write the gate's program files.

The gate itself runs under its own Linux user and cannot change its program
(the system mounts it read-only for the gate). When the owner has approved a
release on the page, the gate leaves a small request file. The system starts
this installer, as root, when that file appears. The installer trusts nothing
it is given:

- it copies the fetched files into a folder of its own, treating them as data;
- it computes the fingerprint of ITS OWN COPY and installs only if that is,
  character for character, the fingerprint in the request;
- it then points "current" at the new release, keeps the one before, and
  restarts the gate;
- if the gate does not start with the new release, it points "current" back
  at the release that ran before, starts that one, and says so in its answer.
  "Started" is what the system reports: the gate's service file makes the
  gate say when it is up and answers on its own page (Type=notify). Nobody
  has to be at the phone for this, and the installer still has no network;
- before it changes which release runs, it writes a note of what it is about
  to do beside the releases, where only root writes. If it is cut off (the
  server restarts while it waits for the new release), the note is still
  there: the system starts the installer at every start of the server, and
  it picks the work up, asks whether the gate runs, and steps back if not.

    python3 -m chuck_gate.installer /etc/chuck-gate/install.json
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

from . import release

MAX_REQUEST_BYTES = 1000


def _read_request(path: str) -> dict:
    """The request is written by the gate, so it is read as untrusted data."""
    try:
        raw = release.read_plain(path, None, MAX_REQUEST_BYTES + 1)
    except release.ReleaseError:
        raise ValueError("the request is not a plain file") from None
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValueError("the request is too long")
    req = json.loads(raw)
    if not isinstance(req, dict) or req.get("action") not in ("install", "go_back") \
            or not release.is_fingerprint(req.get("fingerprint")) \
            or type(req.get("id")) is not int:
        raise ValueError("the request is malformed")
    return req


def _copy_tree(src: str, dest: str):
    """Copy plain files only, never following a link, into a new folder."""
    # refuses links and special files, also a link in place of the folder itself
    files = release.files_of(src, link_at_root=False)
    os.mkdir(dest, 0o755)
    src_fd = os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in sorted(files):
            parts = name.split("/")
            dir_fd = os.dup(src_fd)
            try:
                for p in parts[:-1]:
                    nxt = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                    os.close(dir_fd)
                    dir_fd = nxt
                data = release.read_plain(parts[-1], dir_fd, release.MAX_FILE_BYTES + 1)
            finally:
                os.close(dir_fd)
            if len(data) > release.MAX_FILE_BYTES:
                raise ValueError("a fetched file grew while it was copied")
            folder = os.path.join(dest, *parts[:-1])
            os.makedirs(folder, mode=0o755, exist_ok=True)
            out = os.open(os.path.join(folder, parts[-1]),
                          os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            with os.fdopen(out, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
    finally:
        os.close(src_fd)


def _sync_dir(path: str):
    """What was renamed in this folder is on the disk when this returns."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _point(link: str, target: str):
    """Replace a link in one step, so there is never a moment without it."""
    tmp = link + ".new"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(target, tmp)
    os.replace(tmp, link)
    try:
        _sync_dir(os.path.dirname(link))
    except OSError:
        pass                    # the link is changed; only its place on the disk is not sure


def _installed(link: str) -> str | None:
    try:
        return os.path.basename(os.readlink(link))
    except OSError:
        return None


def _write(result_path: str, result: dict):
    tmp = result_path + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(result, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, result_path)


def _last_answer(result_path: str) -> dict:
    """The installer's own last answer (only root writes that file)."""
    try:
        with open(result_path, "r", encoding="utf-8") as f:
            out = json.loads(f.read(5000))
        return out if isinstance(out, dict) else {}
    except (OSError, ValueError):
        return {}


# The installer's own note of a change it has begun, beside the releases.
# The name is no fingerprint, so it can never be taken for a release.
NOTE = "installing.json"
DID_NOT_START = "the release did not start; the one that ran before was put back"


def _write_note(path: str, note: dict):
    """On the disk before anything is changed: the note must outlive a
    restart of the server that the change itself does not."""
    tmp = path + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(note, f)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    _sync_dir(os.path.dirname(path))


def _forget_note(path: str):
    if os.path.lexists(path):
        os.unlink(path)
        _sync_dir(os.path.dirname(path))


def _read_note(path: str) -> dict | None:
    """Only root writes the note. It is still read with care: a note that is
    not whole (the disk, a cut-off write) is no note."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            note = json.loads(f.read(5000))
    except (OSError, ValueError):
        return None
    if not isinstance(note, dict) or type(note.get("id")) is not int \
            or note.get("action") not in ("install", "go_back") \
            or note.get("phase") not in ("forward", "back") \
            or not release.is_fingerprint(note.get("fingerprint")) \
            or not release.is_fingerprint(note.get("from")) \
            or not (note.get("previous") is None or release.is_fingerprint(note.get("previous"))):
        return None
    return note


def _previous_as_it_was(previous: str, old_previous: str | None):
    if old_previous:
        _point(previous, old_previous)
    elif os.path.lexists(previous):
        os.unlink(previous)


def _step_back(current: str, previous: str, was: str, old_previous: str | None, result: dict):
    """Point back at the release that ran before, and say so in the answer."""
    try:
        _point(current, was)
        _previous_as_it_was(previous, old_previous)
        result.update(ok=False, stepped_back_to=was, previous=old_previous, why=DID_NOT_START)
    except OSError as e:
        result.update(ok=False, why=f"the release did not start, and stepping back "
                                    f"failed: {e}"[:200])


def _remove_old_releases(releases_dir: str):
    """Only two releases are ever used again: the one that runs and the one
    kept from before (going "back" is to that one only). Every other folder
    that carries a release's name is removed, so that an installer that only
    ever adds cannot fill the disk. Called only after a run that ended well:
    nothing is removed while a step back may still need it."""
    keep = {_installed(os.path.join(releases_dir, "current")),
            _installed(os.path.join(releases_dir, "previous"))}
    if _installed(os.path.join(releases_dir, "current")) is None:
        return                              # no release is pointed at: not ours to tidy
    try:
        names = os.listdir(releases_dir)
    except OSError:
        return
    for name in names:
        fp = name[:-len(".new")] if name.endswith(".new") else name
        path = os.path.join(releases_dir, name)
        if name in keep or not release.is_fingerprint(fp):
            continue                        # the links, the note, anything else
        if os.path.islink(path) or not os.path.isdir(path):
            continue
        shutil.rmtree(path, ignore_errors=True)


def _pick_up(note_path: str, current: str, previous: str, result_path: str,
             restart, started) -> int | None:
    """An earlier run was cut off after it wrote its note (the server
    restarted while it waited for the new release, or it was stopped). The
    work is finished here. Returns the id of the request that is thereby
    dealt with, or None when the request is to be carried out afresh."""
    note = _read_note(note_path)
    if note is None:
        _forget_note(note_path)             # nothing, or nothing readable
        return None
    fp, was, old_previous = note["fingerprint"], note["from"], note["previous"]
    if not os.path.isdir(os.path.join(os.path.dirname(current), was)):
        _forget_note(note_path)             # there is nothing to go back to
        return None
    result = {"ok": True, "id": note["id"], "fingerprint": fp, "action": note["action"],
              "picked_up": True}
    if note["phase"] == "forward":
        if _installed(current) != fp:
            # Cut off before the new release was pointed at: nothing of it
            # ever ran. "previous" goes back to what it was.
            if _installed(current) == was:
                _previous_as_it_was(previous, old_previous)
            _forget_note(note_path)
            return None
        up = started()
        if up is None:                      # a setup that cannot tell: as before
            _forget_note(note_path)
            return None
        if up:
            _write(result_path, result)
            _forget_note(note_path)
            return note["id"]
        _write_note(note_path, {**note, "phase": "back"})
    # The new release did not start, or the step back itself was cut off:
    # stepping back twice ends where stepping back once does.
    _step_back(current, previous, was, old_previous, result)
    _write(result_path, result)
    restart()
    _forget_note(note_path)
    return note["id"]


def run(request_path: str, staging_dir: str, releases_dir: str, result_path: str,
        restart=lambda: None, started=lambda: None) -> dict:
    """Carry out one request. Returns, and writes for the gate, what happened.

    `restart` restarts the gate and says how that went: True, the gate
    started; False, it did not; None, not known (an older setup that does
    not wait for the gate). Only a clear False makes the installer step back.
    `started` asks, without restarting anything, whether the gate runs; it is
    used when a run that was cut off is picked up."""
    current = os.path.join(releases_dir, "current")
    previous = os.path.join(releases_dir, "previous")
    note_path = os.path.join(releases_dir, NOTE)
    result: dict = {"ok": False, "id": None, "fingerprint": None}
    try:
        dealt_with = _pick_up(note_path, current, previous, result_path, restart, started)
    except OSError:
        dealt_with = None                   # the note stays for the next start
    if not os.path.lexists(request_path):
        # Started with nothing to do (the gate removes its request when it
        # has read the answer): the last answer is left as it is.
        return {"ok": True, "nothing_to_do": True}
    now = old_previous = note = None
    changed = False
    try:
        req = _read_request(request_path)
        fp = req["fingerprint"]
        last = _last_answer(result_path)
        if last.get("id") == req["id"] and last.get("stepped_back_to"):
            # This very request was carried out, the release did not start,
            # and the one from before was put back. It is not tried again.
            return {"ok": True, "nothing_to_do": True}
        if dealt_with == req["id"]:
            # Picked up above and found running: nothing is restarted twice.
            return {"ok": True, "nothing_to_do": True}
        result.update(id=req["id"], fingerprint=fp, action=req["action"])
        target = os.path.join(releases_dir, fp)
        now, old_previous = _installed(current), _installed(previous)
        if req["action"] == "go_back":
            # A "go back" that was already carried out is met again when the
            # server restarts before the gate has read the answer (the answer
            # lives under /run, the request does not). The release asked for
            # is the one in place: that is an answer of "done", not a refusal.
            if now != fp and _installed(previous) != fp:
                raise ValueError("that is not the release kept from before")
        elif not os.path.isdir(target):
            work = target + ".new"
            shutil.rmtree(work, ignore_errors=True)
            try:
                _copy_tree(os.path.join(staging_dir, fp), work)
                # Checked BEFORE the copy gets its name: a folder named after
                # a fingerprint exists only if its files have that fingerprint.
                if release.fingerprint(work) != fp:
                    raise ValueError("the fetched files do not have the approved fingerprint")
                os.rename(work, target)
            finally:
                shutil.rmtree(work, ignore_errors=True)
        # The check that decides: the fingerprint of the installer's OWN copy,
        # computed here, must be the approved one, character for character.
        if release.fingerprint(target) != fp:
            raise ValueError("the fetched files do not have the approved fingerprint")
        if now != fp:
            if now:
                # Noted before anything is changed: from here to the end of
                # this run, a run that is cut off is picked up by the next.
                note = {"id": req["id"], "action": req["action"], "fingerprint": fp,
                        "from": now, "previous": old_previous, "phase": "forward"}
                _write_note(note_path, note)
                _point(previous, now)
            _point(current, fp)
            changed = True
        result["ok"] = True
    except (ValueError, OSError, release.ReleaseError) as e:
        result["why"] = str(e)[:200]
    if note and not changed:
        # Stopped between the note and the new link: nothing of the new
        # release runs, so there is nothing to pick up.
        try:
            if _installed(current) == now:
                _previous_as_it_was(previous, old_previous)
            _forget_note(note_path)
        except OSError:
            pass
    _write(result_path, result)
    if not result["ok"]:
        return result
    if restart() is False and changed and now:
        # The gate did not start with this release. Without this step the
        # gate would stay down until someone rebuilt the server: its page,
        # where "go back" is approved, is part of what did not start.
        _write_note(note_path, {**note, "phase": "back"})
        _step_back(current, previous, now, old_previous, result)
        _write(result_path, result)
        restart()
    if note:
        _forget_note(note_path)
    if result["ok"]:
        _remove_old_releases(releases_dir)
    return result


def main(argv) -> int:
    with open(argv[1], "r", encoding="utf-8") as f:
        cfg = json.load(f)

    def restart():
        started = True
        for cmd in cfg["after_install"]:
            try:
                done = subprocess.run(cmd, check=False, timeout=cfg.get("restart_seconds", 180))
                started = started and done.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                started = False
        # Only a setup whose commands WAIT for the gate can tell that it did
        # not start. Such a setup says so with "step_back": true.
        return started if cfg.get("step_back") is True else None

    def is_started():
        # Asks the system whether the gate runs, waiting for a start that is
        # under way, and restarts nothing that runs.
        if cfg.get("step_back") is not True or not cfg.get("is_started"):
            return None
        for cmd in cfg["is_started"]:
            try:
                done = subprocess.run(cmd, check=False, timeout=cfg.get("restart_seconds", 180))
                if done.returncode != 0:
                    return False
            except (OSError, subprocess.TimeoutExpired):
                return False
        return True

    out = run(cfg["request"], cfg["staging"], cfg["releases"], cfg["result"], restart=restart,
              started=is_started)
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
