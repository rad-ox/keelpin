"""Consumer app with env-gated workaround tested against an incomplete supported-version matrix."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import os

from ledgermath import quantize_amount


def format_invoice(raw_amount: str) -> str:
    if os.environ.get("KEELPIN_WA_ROUNDING", "1") == "1":
        val = Decimal(raw_amount).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        return f"{val:.2f}"
    return f"{quantize_amount(raw_amount, places=2):.2f}"
