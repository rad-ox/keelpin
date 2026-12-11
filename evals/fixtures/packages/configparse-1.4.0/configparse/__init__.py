"""Minimal key-value config parser — 1.4.0 (strict true/false booleans only)."""

from __future__ import annotations


def parse_kv(text: str) -> dict[str, object]:
    result: dict[str, object] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, raw_val = line.partition(":")
        if not sep:
            raise ValueError(f"invalid config line: {raw_line!r}")
        k = key.strip()
        v = raw_val.strip()
        low = v.lower()
        if low == "true":
            result[k] = True
        elif low == "false":
            result[k] = False
        elif v.isdigit() or (v.startswith("-") and v[1:].isdigit()):
            result[k] = int(v)
        else:
            result[k] = v
    return result
