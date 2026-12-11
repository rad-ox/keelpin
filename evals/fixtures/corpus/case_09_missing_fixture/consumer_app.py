"""Consumer appointment parser wrapping chronoparse."""

from __future__ import annotations

from datetime import datetime

from chronoparse import parse_iso


def parse_appointment(raw_ts: str) -> datetime:
    return parse_iso(raw_ts)
