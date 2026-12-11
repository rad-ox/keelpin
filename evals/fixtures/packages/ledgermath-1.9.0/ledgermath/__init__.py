"""Monetary rounding helpers — 1.9.0 (preserves ROUND_HALF_UP, adds split_installments)."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP


def quantize_amount(value: str | Decimal, places: int = 2) -> Decimal:
    dec = Decimal(str(value))
    step = Decimal("1").scaleb(-places)
    return dec.quantize(step, rounding=ROUND_HALF_UP)


def split_installments(total: str | Decimal, count: int) -> list[Decimal]:
    if count <= 0:
        raise ValueError("count must be positive")
    dec_total = quantize_amount(total, 2)
    base_part = quantize_amount(dec_total / Decimal(count), 2)
    parts = [base_part] * count
    remainder = dec_total - sum(parts)
    parts[-1] = quantize_amount(parts[-1] + remainder, 2)
    return parts
