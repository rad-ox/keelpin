"""Consumer behavioral fixture: wire bytes remain canonical sorted-key UTF-8."""

from __future__ import annotations

from consumer_app import cache_digest


def observe(inputs: dict) -> dict:
    payload = {}
    for k, v in inputs["pairs"]:
        payload[k] = v
    return cache_digest(payload)
