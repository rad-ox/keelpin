"""Monetary rounding helpers — 1.8.2 (uses commercial ROUND_HALF_UP)."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP


def quantize_amount(value: str | Decimal, places: int = 2) -> Decimal:
    dec = Decimal(str(value))
    step = Decimal("1").scaleb(-places)
    return dec.quantize(step, rounding=ROUND_HALF_UP)
