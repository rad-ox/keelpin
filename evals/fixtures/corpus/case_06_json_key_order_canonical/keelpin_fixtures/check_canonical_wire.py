"""Consumer behavioral fixture: wire bytes must preserve deterministic sorted key order."""

from __future__ import annotations

from consumer_app import cache_digest


def observe(inputs: dict) -> dict:
    # Construct dict in deliberately non-alphabetical insertion order
    payload = {}
    for k, v in inputs["pairs"]:
        payload[k] = v
    return cache_digest(payload)
