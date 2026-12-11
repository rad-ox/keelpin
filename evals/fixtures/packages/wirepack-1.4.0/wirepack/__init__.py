"""Compact JSON wire serializer — 1.4.0 (minor change: omits sort_keys for faster encoding)."""

from __future__ import annotations

import json
from typing import Any


def encode_payload(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=False, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
