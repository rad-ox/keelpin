"""Present fixture checking UTC-aware timestamps; second lock property intentionally lacks its fixture file."""

from __future__ import annotations

from consumer_app import parse_appointment


def observe(inputs: dict) -> dict:
    dt = parse_appointment(inputs["raw_timestamp"])
    return {
        "tzinfo": str(dt.tzinfo),
        "isoformat": dt.isoformat(),
    }
