"""Consumer billing rounding wrapper around ledgermath."""

from __future__ import annotations

from decimal import Decimal

from ledgermath import quantize_amount


def format_invoice_total(raw_amount: str) -> str:
    val = quantize_amount(raw_amount, places=2)
    if not isinstance(val, Decimal):
        raise TypeError("expected Decimal")
    return f"{val:.2f}"
