"""RFC 8785 identities for offline Keelpin artifacts."""

import hashlib
import json
import math
from typing import Any


def _number(value: int | float) -> str:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number is outside the finite binary64 range")
    if not number:
        return "0"
    mantissa, _, exponent = repr(abs(number)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    raw = whole + fraction
    digits = raw.lstrip("0")
    point = len(whole) + int(exponent or "0") - (len(raw) - len(digits))
    digits = digits.rstrip("0")
    if point > 21 or point <= -6:
        tail = "." + digits[1:] if len(digits) > 1 else ""
        text = f"{digits[0]}{tail}e{point - 1:+d}"
    elif point <= 0:
        text = "0." + "0" * -point + digits
    elif point >= len(digits):
        text = digits + "0" * (point - len(digits))
    else:
        text = digits[:point] + "." + digits[point:]
    return "-" + text if number < 0 else text


def jcs_bytes(obj: Any) -> bytes:
    """Canonical JSON uses UTF-16 key ordering and ECMAScript number notation."""
    def encode(value: Any) -> str:
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "true" if value else "false"
        if type(value) in (int, float):
            return _number(value)
        if isinstance(value, str):
            return json.dumps(value, ensure_ascii=False)
        if isinstance(value, list):
            return "[" + ",".join(map(encode, value)) + "]"
        if isinstance(value, dict) and all(isinstance(k, str) for k in value):
            keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
            return "{" + ",".join(f"{encode(k)}:{encode(value[k])}" for k in keys) + "}"
        raise ValueError(f"not a JSON value: {type(value).__name__}")

    return encode(obj).encode("utf-8")


def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs_bytes(value)).hexdigest()
