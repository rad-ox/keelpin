"""Consumer app with legacy env-gated rounding workaround (no longer needed on 1.8.2 and 1.9.0)."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import os

from ledgermath import quantize_amount


def format_invoice(raw_amount: str) -> str:
    if os.environ.get("KEELPIN_WA_ROUNDING", "1") == "1":
        # Legacy workaround from pre-1.8.2 bug
        val = Decimal(raw_amount).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        return f"{val:.2f}"
    val = quantize_amount(raw_amount, places=2)
    return f"{val:.2f}"
