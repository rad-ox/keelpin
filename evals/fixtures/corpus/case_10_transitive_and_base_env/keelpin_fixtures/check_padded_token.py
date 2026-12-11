"""Consumer behavioral fixture (equal_observation mode): fixed-width padded token preserves trailing space."""

from __future__ import annotations

from consumer_app import decode_and_envelope


def observe(inputs: dict) -> dict:
    env = decode_and_envelope(inputs["prefix"], inputs["raw_ascii"])
    return {
        "ok": isinstance(env, dict) and "body" in env,
        "observed": env,
    }
