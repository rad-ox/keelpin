"""Compact JSON wire serializer — 1.3.1 (reuses cached JSONEncoder, preserves sorted keys)."""

from __future__ import annotations

import json
from typing import Any

_ENCODER = json.JSONEncoder(sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def encode_payload(obj: Any) -> bytes:
    return _ENCODER.encode(obj).encode("utf-8")
