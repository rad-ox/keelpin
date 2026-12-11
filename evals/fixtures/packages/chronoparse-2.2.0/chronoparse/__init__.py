"""ISO-8601 parser — 2.2.0 (minor change: silently attaches UTC to naive timestamps)."""

from __future__ import annotations

from datetime import datetime, timezone


def parse_iso(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        return datetime.fromisoformat(text[:-1]).replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt
