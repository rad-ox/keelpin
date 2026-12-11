"""Consumer content-addressed cache key builder wrapping wirepack."""

from __future__ import annotations

import hashlib
from typing import Any

from wirepack import encode_payload


def cache_digest(payload: dict[str, Any]) -> dict[str, str]:
    raw = encode_payload(payload)
    return {
        "wire": raw.decode("utf-8"),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
