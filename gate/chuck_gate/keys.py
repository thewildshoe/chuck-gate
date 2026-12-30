"""The provider keys: one file that only the gate's own user can read."""
from __future__ import annotations

import base64
import json
import os
import stat
import urllib.parse

from .util import fsync_dir


class KeyFileError(Exception):
    pass


class KeyFile:
    def __init__(self, path: str):
        self.path = path
        if not os.path.exists(path):
            self._write({})
        self._check_mode()

    def _check_mode(self):
        st = os.stat(self.path)
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise KeyFileError("the key file is readable by other users; refusing to start")
        if st.st_uid != os.geteuid():
            raise KeyFileError("the key file belongs to another user; refusing to start")

    def _read(self) -> dict:
        with open(self.path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write(self, keys: dict):
        tmp = self.path + ".new"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(keys, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        fsync_dir(os.path.dirname(self.path))

    def get(self, provider: str) -> str | None:
        # Read on every call, so a key entered on the page works at once.
        return self._read().get(provider)

    def set(self, provider: str, key: str):
        keys = self._read()
        keys[provider] = key
        self._write(keys)

    def providers_with_key(self) -> list[str]:
        return sorted(self._read())

    def secret_forms(self) -> list[str]:
        """Every spelling of every key that must never appear in an answer,
        an error or a log line."""
        forms: set[str] = set()
        for key in self._read().values():
            forms |= forms_of(key)
        return sorted(forms)


def forms_of(key: str) -> set[str]:
    raw = key.encode()
    forms = {key, raw.hex(), raw.hex().upper(),
             urllib.parse.quote(key, safe="")}
    for fmt in ("\\u{:04x}", "\\u{:04X}", "\\x{:02x}"):
        esc = "".join(fmt.format(ord(c)) for c in key)
        forms |= {esc, esc.replace("\\", "\\\\")}   # also when escaped once more
    # base64 of the key, wherever it starts inside a longer encoded text
    for pad in (b"", b"x", b"xx"):
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            s = enc(pad + raw).decode().rstrip("=")
            start = {0: 0, 1: 2, 2: 3}[len(pad)]
            tail = (len(pad) + len(raw)) % 3
            end = len(s) - (1 if tail else 0)
            core = s[start:end]
            if len(core) >= 12:
                forms.add(core)
    # Only spellings of the WHOLE key. Matching pieces of a key would let a
    # caller find the key one character at a time, by watching which guesses
    # are treated differently.
    return {f for f in forms if f}


KEY_MIN, KEY_MAX = 20, 500


def acceptable_key(key) -> bool:
    """A provider key is one line of printable characters without spaces, and
    long enough that the whole of it cannot be guessed or met by chance."""
    return isinstance(key, str) and KEY_MIN <= len(key) <= KEY_MAX and \
        all(0x21 <= ord(c) <= 0x7E for c in key)
