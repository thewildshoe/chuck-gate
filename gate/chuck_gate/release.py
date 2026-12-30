"""A release and its fingerprint.

A release is one folder of files. Its fingerprint is one SHA-256 over the
name and content of every file in it, so a single changed, added or removed
file gives another fingerprint. The reviewer, the gate and the installer all
compute it with this one function.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import os
import stat
import tarfile
import zlib

MAX_FILES = 500
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 20_000_000
# an unpacked archive: the files, plus one header block and padding for each
MAX_UNPACKED_BYTES = MAX_TOTAL_BYTES + MAX_FILES * 2048 + 20480
SKIP_DIRS = {"__pycache__"}
_NAME_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


class ReleaseError(Exception):
    """The folder or archive is not an acceptable release."""


def is_fingerprint(text) -> bool:
    return isinstance(text, str) and len(text) == 64 and \
        all(c in "0123456789abcdef" for c in text)


def _name_ok(name: str) -> bool:
    return bool(name) and name not in (".", "..") and set(name) <= _NAME_OK \
        and not name.endswith(".pyc")


def read_plain(name: str, dir_fd: int | None, limit: int) -> bytes:
    """Read a plain file, and only a plain file. It is opened without
    waiting, so a pipe put in its place cannot hold the reader up, and looked
    at again once open, so nothing can be swapped in between."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ReleaseError(f"not a plain file: {name}")
        return f.read(limit)


def files_of(root: str, skip_leftovers: bool = False,
             link_at_root: bool = True) -> dict[str, str]:
    """Every file of a release folder, with the SHA-256 of its content.
    Anything that is not a plain file or folder is refused.

    Compiled Python files (`__pycache__`, `.pyc`) are refused too: Python
    would run them in place of the source beside them, and they are not what
    the owner read. Only `pack`, which makes an archive from a working folder,
    passes them by.

    `link_at_root=False` refuses a link in place of the folder itself. The
    root installer asks for that: the folder it reads is made by the gate's
    user, and a link there would have root list another folder."""
    out: dict[str, str] = {}
    total = 0

    def walk(dir_fd: int, prefix: str):
        nonlocal total
        for name in sorted(os.listdir(dir_fd)):
            if name in SKIP_DIRS or name.endswith(".pyc"):
                if skip_leftovers:
                    continue    # never packed into a release
                raise ReleaseError(f"compiled Python file in the release: {prefix}{name}")
            if not _name_ok(name):
                raise ReleaseError(f"file name not allowed: {prefix}{name!r}")
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                try:
                    walk(fd, prefix + name + "/")
                finally:
                    os.close(fd)
            elif stat.S_ISREG(st.st_mode):
                if st.st_size > MAX_FILE_BYTES:
                    raise ReleaseError(f"file too large: {prefix}{name}")
                data = read_plain(name, dir_fd, MAX_FILE_BYTES + 1)
                total += len(data)
                if len(data) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES \
                        or len(out) >= MAX_FILES:
                    raise ReleaseError("release too large")
                out[prefix + name] = hashlib.sha256(data).hexdigest()
            else:
                raise ReleaseError(f"not a plain file: {prefix}{name}")

    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY
                          | (0 if link_at_root else os.O_NOFOLLOW))
    except OSError as e:
        raise ReleaseError(f"cannot open the release folder: {e.strerror}") from None
    try:
        walk(root_fd, "")
    except OSError as e:
        raise ReleaseError(f"cannot read the release: {e.strerror}") from None
    finally:
        os.close(root_fd)
    if not out:
        raise ReleaseError("the release is empty")
    return out


def fingerprint_of(files: dict[str, str]) -> str:
    h = hashlib.sha256(b"chuck-gate release 1\n")
    for name in sorted(files):
        h.update(f"{files[name]}  {name}\n".encode())
    return h.hexdigest()


def fingerprint(root: str) -> str:
    return fingerprint_of(files_of(root))


def pack(root: str) -> bytes:
    """The release folder as one archive, for handing to a server."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in sorted(files_of(root, skip_leftovers=True)):
            info = tarfile.TarInfo(name)
            with open(os.path.join(root, name), "rb") as f:
                data = f.read()
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def unpack(archive: bytes, dest: str):
    """Write an archive's plain files into a new folder. Links, devices,
    names that climb out of the folder and oversized content are refused."""
    if len(archive) > MAX_TOTAL_BYTES:
        raise ReleaseError("archive too large")
    # Decompressed first, up to a fixed size and no further: a small archive
    # cannot claim to hold more than that, whatever its headers say.
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(archive)) as packed:
            plain = packed.read(MAX_UNPACKED_BYTES + 1)
    except (OSError, EOFError, zlib.error):
        raise ReleaseError("cannot read the archive: not a gzip file") from None
    if len(plain) > MAX_UNPACKED_BYTES:
        raise ReleaseError("archive too large when unpacked")
    os.mkdir(dest, 0o700)
    total = count = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as tar:
            for info in tar:
                if info.isdir():
                    continue
                parts = info.name.split("/")
                if not info.isreg() or not all(_name_ok(p) for p in parts):
                    raise ReleaseError(f"archive entry not allowed: {info.name[:80]!r}")
                count += 1
                total += info.size
                if info.size > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES or count > MAX_FILES:
                    raise ReleaseError("release too large")
                folder = os.path.join(dest, *parts[:-1])
                os.makedirs(folder, mode=0o700, exist_ok=True)
                data = tar.extractfile(info).read(MAX_FILE_BYTES + 1)
                if len(data) != info.size:
                    raise ReleaseError("archive entry has the wrong size")
                fd = os.open(os.path.join(folder, parts[-1]),
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
    except (tarfile.TarError, EOFError, OSError) as e:
        raise ReleaseError(f"cannot read the archive: {type(e).__name__}") from None


def difference(old: dict[str, str], new: dict[str, str]) -> dict:
    """What a new release changes, by file name, for the page to show."""
    return {"added": sorted(set(new) - set(old)),
            "removed": sorted(set(old) - set(new)),
            "changed": sorted(n for n in set(old) & set(new) if old[n] != new[n])}
