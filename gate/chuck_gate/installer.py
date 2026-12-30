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
  restarts the gate.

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


def _point(link: str, target: str):
    """Replace a link in one step, so there is never a moment without it."""
    tmp = link + ".new"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(target, tmp)
    os.replace(tmp, link)


def _installed(link: str) -> str | None:
    try:
        return os.path.basename(os.readlink(link))
    except OSError:
        return None


def run(request_path: str, staging_dir: str, releases_dir: str, result_path: str,
        restart=lambda: None) -> dict:
    """Carry out one request. Returns, and writes for the gate, what happened."""
    current = os.path.join(releases_dir, "current")
    previous = os.path.join(releases_dir, "previous")
    result: dict = {"ok": False, "id": None, "fingerprint": None}
    if not os.path.lexists(request_path):
        # Started with nothing to do (the gate removes its request when it
        # has read the answer): the last answer is left as it is.
        return {"ok": True, "nothing_to_do": True}
    try:
        req = _read_request(request_path)
        fp = req["fingerprint"]
        result.update(id=req["id"], fingerprint=fp, action=req["action"])
        target = os.path.join(releases_dir, fp)
        now = _installed(current)
        if req["action"] == "go_back":
            if _installed(previous) != fp:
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
                _point(previous, now)
            _point(current, fp)
        result["ok"] = True
    except (ValueError, OSError, release.ReleaseError) as e:
        result["why"] = str(e)[:200]
    tmp = result_path + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(result, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, result_path)
    if result["ok"]:
        restart()
    return result


def main(argv) -> int:
    with open(argv[1], "r", encoding="utf-8") as f:
        cfg = json.load(f)
    out = run(cfg["request"], cfg["staging"], cfg["releases"], cfg["result"],
              restart=lambda: [subprocess.run(cmd, check=False) for cmd in cfg["after_install"]])
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
