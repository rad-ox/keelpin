"""Consumer app with inline key-sorting workaround (superfluous on wirepack 1.3.0 and 1.3.1)."""

from __future__ import annotations

import hashlib
from typing import Any

from wirepack import encode_payload


def cache_digest(payload: dict[str, Any]) -> dict[str, str]:
    # Legacy workaround: pre-sort keys manually before encode_payload
    normalized = {k: payload[k] for k in sorted(payload.keys())}
    raw = encode_payload(normalized)
    return {
        "wire": raw.decode("utf-8"),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
