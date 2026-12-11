"""Consumer behavioral fixture: naive wall-clock ISO timestamp must keep tzinfo=None."""

from __future__ import annotations

from consumer_app import parse_appointment


def observe(inputs: dict) -> dict:
    dt = parse_appointment(inputs["raw_timestamp"])
    return {
        "tzinfo": None if dt.tzinfo is None else str(dt.tzinfo),
        "isoformat": dt.isoformat(),
    }
