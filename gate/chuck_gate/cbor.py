"""A small CBOR reader: just enough for a passkey registration (whole
numbers, byte and text strings, lists, maps, true, false, null). Anything
else is an error."""
from __future__ import annotations

MAX_DEPTH = 8


def decode_first(data: bytes, pos: int = 0, depth: int = 0):
    """Read one item starting at `pos`. Returns (value, position after it)."""
    if depth > MAX_DEPTH:
        raise ValueError("cbor: nested too deep")
    if pos >= len(data):
        raise ValueError("cbor: cut off")
    first = data[pos]
    major, info = first >> 5, first & 0x1F
    pos += 1
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info == 22:
            return None, pos
        raise ValueError("cbor: kind of value not accepted")
    if info < 24:
        n = info
    elif info in (24, 25, 26, 27):
        size = 1 << (info - 24)
        if pos + size > len(data):
            raise ValueError("cbor: cut off")
        n = int.from_bytes(data[pos:pos + size], "big")
        pos += size
    else:
        raise ValueError("cbor: length form not accepted")
    if major == 0:
        return n, pos
    if major == 1:
        return -1 - n, pos
    if major in (2, 3):
        if pos + n > len(data):
            raise ValueError("cbor: cut off")
        raw = data[pos:pos + n]
        return (raw if major == 2 else raw.decode("utf-8")), pos + n
    if major == 4:
        if n > len(data):
            raise ValueError("cbor: cut off")
        out = []
        for _ in range(n):
            item, pos = decode_first(data, pos, depth + 1)
            out.append(item)
        return out, pos
    if major == 5:
        if n > len(data):
            raise ValueError("cbor: cut off")
        out = {}
        for _ in range(n):
            key, pos = decode_first(data, pos, depth + 1)
            if not isinstance(key, (int, str)) or isinstance(key, bool) or key in out:
                raise ValueError("cbor: bad map key")
            out[key], pos = decode_first(data, pos, depth + 1)
        return out, pos
    raise ValueError("cbor: kind of value not accepted")


def decode(data: bytes):
    value, pos = decode_first(data)
    if pos != len(data):
        raise ValueError("cbor: extra bytes at the end")
    return value
