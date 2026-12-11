"""Consumer behavioral fixture: directory bucket path preserves trailing slash in HMAC signature."""

from __future__ import annotations

from consumer_app import sign_request


def observe(inputs: dict) -> dict:
    signed = sign_request(inputs["method"], inputs["raw_path"], inputs["secret"])
    return {
        "satisfied": signed["canonical_path"].endswith("/") and signed["signature"] == inputs["expected_signature"],
        "observed": signed,
        "detail": f"canonical_path={signed['canonical_path']}",
    }
