"""Consumer app exposing with-workaround and raw paths for entrypoint-based delete-check."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP

from ledgermath import quantize_amount


def format_invoice_with_workaround(raw_amount: str) -> str:
    val = Decimal(raw_amount).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return f"{val:.2f}"


def format_invoice_direct(raw_amount: str) -> str:
    val = quantize_amount(raw_amount, places=2)
    return f"{val:.2f}"
