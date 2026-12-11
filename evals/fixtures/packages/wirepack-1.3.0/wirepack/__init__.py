"""Compact JSON wire serializer — 1.3.0 (deterministic sorted keys)."""

from __future__ import annotations

import json
from typing import Any


def encode_payload(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
