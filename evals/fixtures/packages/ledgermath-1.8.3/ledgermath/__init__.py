"""Monetary rounding helpers — 1.8.3 (patch accidentally falls back to ROUND_HALF_EVEN)."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_EVEN


def quantize_amount(value: str | Decimal, places: int = 2) -> Decimal:
    dec = Decimal(str(value))
    step = Decimal("1").scaleb(-places)
    return dec.quantize(step, rounding=ROUND_HALF_EVEN)
