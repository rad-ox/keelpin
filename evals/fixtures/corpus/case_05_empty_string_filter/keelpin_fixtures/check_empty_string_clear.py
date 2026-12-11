"""Consumer behavioral fixture: explicit empty string '' must be serialized as key= to clear field."""

from __future__ import annotations

from consumer_app import build_patch_query


def observe(inputs: dict) -> dict:
    qs = build_patch_query(inputs["fields"])
    return {
        "query": qs,
        "has_empty_note": "note=" in qs.split("&"),
    }
