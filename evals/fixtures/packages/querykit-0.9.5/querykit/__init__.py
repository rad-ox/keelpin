"""Query string encoder — 0.9.5 (patch uses truthiness check, silently dropping empty strings)."""

from __future__ import annotations

from urllib.parse import quote


def encode_params(params: dict[str, str | None]) -> str:
    parts: list[str] = []
    for key in sorted(params.keys()):
        val = params[key]
        if val:
            parts.append(f"{quote(str(key), safe='')}={quote(str(val), safe='')}")
    return "&".join(parts)
