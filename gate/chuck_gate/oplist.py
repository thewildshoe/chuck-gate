"""The operation list: which exact calls to which provider exist at all.
It comes with each release, so it is reviewed with the code. Anything not
listed is refused, and an entry without a maximum stops the gate starting."""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field

from .errors import OperationListError, Refused

FIELD_TYPES = {"model", "string", "int", "number", "bool", "array", "object"}
# How long a request for this operation waits for the owner's approval: "long"
# (a day) or "short" (minutes, for what only makes sense at the moment it is
# asked, such as a trade). Fixed here, per operation. The app cannot choose it.
APPROVAL_WAITS = ("long", "short")
_HOST = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_PATH = re.compile(r"^/[A-Za-z0-9._~/:-]*$")


@dataclass(frozen=True)
class Provider:
    name: str
    host: str
    auth_header: str
    auth_prefix: str
    refused_before_work: frozenset


@dataclass(frozen=True)
class Operation:
    name: str
    provider: Provider
    method: str
    path: str
    fields: dict
    models: tuple
    max_bytes: int
    max_units: dict
    usage: dict
    extra_headers: dict = field(default_factory=dict)
    sized_units: dict = field(default_factory=dict)
    max_in_flight: int = 1
    approval_wait: str = "short"

    @property
    def url(self) -> str:
        return f"https://{self.provider.host}{self.path}"


def _pos_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


class OperationList:
    def __init__(self, raw: dict):
        self.providers: dict[str, Provider] = {}
        self.operations: dict[str, Operation] = {}
        self.prices: dict = {}
        try:
            self._load(raw)
        except (KeyError, TypeError, AttributeError) as e:
            raise OperationListError(f"operation list is malformed: {e!r}") from None

    @classmethod
    def from_file(cls, path: str) -> "OperationList":
        with open(path, "r", encoding="utf-8") as f:
            return cls(json.load(f))

    def _load(self, raw: dict):
        for name, p in raw["providers"].items():
            if not _HOST.match(p["host"]):
                raise OperationListError(f"provider {name}: bad host")
            auth = p["auth"]
            codes = p.get("refused_before_work", [])
            if not all(isinstance(c, int) and not isinstance(c, bool) and 400 <= c <= 499
                       for c in codes):
                # only a provider's own "you asked wrongly" answers can free a reservation
                raise OperationListError(
                    f"provider {name}: a refused-before-work code is not between 400 and 499")
            self.providers[name] = Provider(
                name, p["host"], auth["header"], auth.get("prefix", ""), frozenset(codes))
        self.prices = raw.get("prices", {})
        for prov, models in self.prices.items():
            for model, units in models.items():
                for unit, price in units.items():
                    if not (isinstance(price, int) and not isinstance(price, bool) and price >= 0):
                        raise OperationListError(
                            f"price of {prov}/{model}/{unit} is not a whole number")
        for name, o in raw["operations"].items():
            prov = self.providers.get(o["provider"])
            if prov is None:
                raise OperationListError(f"operation {name}: unknown provider")
            if o["method"] not in ("GET", "POST"):
                raise OperationListError(f"operation {name}: method not allowed")
            if not _PATH.match(o["path"]):
                raise OperationListError(f"operation {name}: bad path")
            if not _pos_int(o.get("max_bytes")):
                raise OperationListError(f"operation {name}: no maximum size")
            max_units = o.get("max_units")
            if not isinstance(max_units, dict) or not max_units or \
                    not all(_pos_int(v) for v in max_units.values()):
                raise OperationListError(f"operation {name}: no maximum number of units")
            models = tuple(o.get("models", ()))
            if not models:
                raise OperationListError(f"operation {name}: no model listed")
            limited = set()
            self._check_fields(name, o["fields"], max_units, limited, 0)
            # Units whose number follows from the size of the body: the entry
            # states how few bytes one unit can take, and the loader checks that
            # the stated maximum really covers the largest body allowed.
            sized = o.get("sized_units", {})
            for unit, rule in sized.items():
                per, extra = rule.get("min_bytes_per_unit"), rule.get("overhead_units", 0)
                if unit not in max_units or not _pos_int(per) or isinstance(extra, bool) \
                        or not isinstance(extra, int) or extra < 0:
                    raise OperationListError(f"operation {name}: bad size rule for unit {unit}")
                if o["max_bytes"] // per + extra > max_units[unit]:
                    raise OperationListError(
                        f"operation {name}: a body of {o['max_bytes']} bytes can hold more "
                        f"{unit} than the stated maximum")
            usage = o.get("usage", {})
            for unit in usage:
                if unit not in max_units:
                    raise OperationListError(f"operation {name}: usage unit {unit} has no maximum")
            # Every unit that has a price for a listed model must have a maximum
            # that something enforces, and a place in the answer where its real
            # count is read. Otherwise the worst-case cost is not a ceiling.
            for model in models:
                priced = self.prices.get(prov.name, {}).get(model, {})
                for unit in max_units if priced else ():
                    if unit not in priced:
                        # a unit left out of the prices would be reserved at
                        # nothing and never read from the answer
                        raise OperationListError(
                            f"operation {name}: model {model} has no price for unit {unit} "
                            f"(write 0 if it is free)")
                for unit in priced:
                    if unit not in max_units:
                        raise OperationListError(
                            f"operation {name}: priced unit {unit} has no maximum")
                    if unit not in limited and unit not in sized:
                        raise OperationListError(
                            f"operation {name}: nothing holds priced unit {unit} to its maximum")
                    if unit not in usage:
                        raise OperationListError(
                            f"operation {name}: the answer has no place to read unit {unit}")
            if not _pos_int(o.get("max_in_flight", 1)):
                raise OperationListError(f"operation {name}: bad max_in_flight")
            wait = o.get("approval_wait")
            if not isinstance(wait, str) or wait not in APPROVAL_WAITS:
                # never a default: a trade that waits a day by oversight would
                # run long after it made sense
                raise OperationListError(
                    f"operation {name}: does not say how long its requests wait for "
                    f"approval (approval_wait: long or short)")
            self.operations[name] = Operation(
                name, prov, o["method"], o["path"], dict(o["fields"]), models,
                o["max_bytes"], dict(max_units), dict(usage), dict(o.get("headers", {})),
                dict(sized), o.get("max_in_flight", 1), wait)

    def _check_fields(self, name: str, fields: dict, max_units: dict, limited: set, depth: int):
        if depth > 4:
            raise OperationListError(f"operation {name}: fields nested too deep")
        for fname, spec in fields.items():
            if spec.get("type") not in FIELD_TYPES:
                raise OperationListError(f"operation {name}: field {fname} has no known type")
            if spec["type"] == "int" and not _pos_int(spec.get("max")):
                raise OperationListError(
                    f"operation {name}: number field {fname} has no maximum")
            if "limits_unit" in spec:
                if spec["type"] != "int":
                    raise OperationListError(
                        f"operation {name}: field {fname} limits a unit but is not a whole number")
                unit = spec["limits_unit"]
                if unit not in max_units:
                    raise OperationListError(
                        f"operation {name}: field {fname} limits an unknown unit")
                if unit in limited:
                    # with two fields for one unit, the caller could set one low
                    # (and be charged for it) and the other high (and be served it)
                    raise OperationListError(
                        f"operation {name}: two fields limit unit {unit}")
                if spec["max"] > max_units[unit]:
                    raise OperationListError(
                        f"operation {name}: field {fname} allows more {unit} than the "
                        f"stated maximum")
                limited.add(unit)
            if "fields" in spec:
                if spec["type"] != "object":
                    raise OperationListError(
                        f"operation {name}: field {fname} lists inner fields but is not an object")
                self._check_fields(name, spec["fields"], max_units, limited, depth + 1)

    # ---- request checking -------------------------------------------------

    def check_body(self, op: Operation, body) -> tuple[bytes, str, dict]:
        """Check a caller's body against the entry. Returns the exact bytes to
        send, the model, and the unit limits that apply to this call.

        A field that limits a priced unit is never left to the provider's own
        default: if the caller leaves it out, the gate writes its maximum in."""
        if not isinstance(body, dict):
            raise Refused("bad_body")
        limits = dict(op.max_units)
        found = {}
        try:
            body = self._check_object(op, op.fields, body, limits, found, "")
            data = json.dumps(body, sort_keys=True, separators=(",", ":"),
                              ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (UnicodeEncodeError, RecursionError, ValueError):
            raise Refused("bad_body") from None
        if found.get("model") is None:
            raise Refused("model_not_allowed")
        if len(data) > op.max_bytes:
            raise Refused("body_too_large", size=len(data))
        return data, found["model"], limits

    def _check_object(self, op, fields: dict, body: dict, limits: dict, found: dict,
                      where: str) -> dict:
        out = {}
        for fname, value in body.items():
            spec = fields.get(fname) if isinstance(fname, str) else None
            if spec is None:
                raise Refused("field_not_allowed", field=(where + str(fname))[:60])
            t = spec["type"]
            bad = Refused("bad_field", field=where + fname)
            if t == "model":
                if not isinstance(value, str) or value not in op.models:
                    raise Refused("model_not_allowed")
                found["model"] = value
            elif t == "string":
                if not isinstance(value, str):
                    raise bad
            elif t == "int":
                if type(value) is not int or value < 0 or value > spec["max"]:
                    raise bad
                if "limits_unit" in spec and value < 1:
                    # at some providers 0 means "not set", and their own default applies
                    raise bad
                if "limits_unit" in spec:
                    limits[spec["limits_unit"]] = min(limits[spec["limits_unit"]], value)
            elif t == "number":
                if isinstance(value, bool) or not isinstance(value, (int, float)) \
                        or not math.isfinite(value):
                    raise bad
            elif t == "bool":
                if type(value) is not bool:
                    raise bad
            elif t == "array":
                if not isinstance(value, list):
                    raise bad
            elif t == "object":
                if not isinstance(value, dict):
                    raise bad
                if "fields" in spec:
                    value = self._check_object(op, spec["fields"], value, limits, found,
                                               where + fname + ".")
            if "enum" in spec and value not in spec["enum"]:
                raise bad
            out[fname] = value
        for fname, spec in fields.items():
            if fname in out:
                continue
            if spec["type"] == "int" and "limits_unit" in spec:
                # written by the gate, so the provider's default never applies
                out[fname] = min(spec["max"], limits[spec["limits_unit"]])
                limits[spec["limits_unit"]] = out[fname]
            elif spec["type"] == "object" and "fields" in spec and _holds_limit(spec["fields"]):
                out[fname] = self._check_object(op, spec["fields"], {}, limits, found,
                                                where + fname + ".")
            elif spec.get("required"):
                raise Refused("field_missing", field=where + fname)
        return out

    def worst_case_micro(self, op: Operation, model: str, limits: dict) -> int:
        """Worst-case cost in millionths of a dollar. Prices are per million
        units. Unknown price: refused."""
        prices = self.prices.get(op.provider.name, {}).get(model)
        if not prices:
            raise Refused("no_price")
        return sum(cost_micro(limits[u], p) for u, p in prices.items())

    def real_usage(self, op: Operation, model: str, answer) -> dict | None:
        """The provider's own count of each priced unit; None if the answer
        does not carry them all."""
        prices = self.prices.get(op.provider.name, {}).get(model) or {}
        usage = {}
        for unit in prices:
            node = answer
            for part in op.usage[unit].split("."):
                if not isinstance(node, dict) or part not in node:
                    return None
                node = node[part]
            if type(node) is not int or node < 0:
                return None
            usage[unit] = node
        return usage

    def cost_of(self, op: Operation, model: str, usage: dict) -> int:
        prices = self.prices.get(op.provider.name, {}).get(model) or {}
        return sum(cost_micro(usage[unit], price) for unit, price in prices.items())


def _holds_limit(fields: dict) -> bool:
    return any("limits_unit" in spec or
               (spec.get("type") == "object" and _holds_limit(spec.get("fields", {})))
               for spec in fields.values())


def cost_micro(units: int, price_per_million: int) -> int:
    return -(-units * price_per_million // 1_000_000)  # rounded up
