"""Consumer routing loader wrapping configparse."""

from __future__ import annotations

from configparse import parse_kv


def load_route_profile(raw_cfg: str) -> dict[str, object]:
    parsed = parse_kv(raw_cfg)
    if not isinstance(parsed, dict) or "host" not in parsed:
        raise ValueError("missing required host field")
    return parsed
