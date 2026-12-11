"""Consumer behavioral fixture: ISO-3166 country code 'NO' must remain a string."""

from __future__ import annotations

from consumer_app import load_route_profile


def observe(inputs: dict) -> dict:
    profile = load_route_profile(inputs["raw_config"])
    val = profile.get("country")
    return {
        "country_type": type(val).__name__,
        "country_value": val,
    }
