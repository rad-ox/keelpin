"""Query string encoder — 0.9.4 (skips None, preserves explicit empty strings)."""

from __future__ import annotations

from urllib.parse import quote


def encode_params(params: dict[str, str | None]) -> str:
    parts: list[str] = []
    for key in sorted(params.keys()):
        val = params[key]
        if val is not None:
            parts.append(f"{quote(str(key), safe='')}={quote(str(val), safe='')}")
    return "&".join(parts)
