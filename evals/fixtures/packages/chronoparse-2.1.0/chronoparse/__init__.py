"""ISO-8601 parser — 2.1.0 (preserves naive datetimes when no offset is present)."""

from __future__ import annotations

from datetime import datetime, timezone


def parse_iso(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        return datetime.fromisoformat(text[:-1]).replace(tzinfo=timezone.utc)
    return datetime.fromisoformat(text)
