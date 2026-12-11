"""VAT rounding helper — 1.0.2 (preserves ROUND_HALF_UP with fast path)."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP

_CENT = Decimal("0.01")


def compute_vat(net: str | Decimal, rate: str | Decimal) -> Decimal:
    raw = Decimal(str(net)) * Decimal(str(rate))
    return raw.quantize(_CENT, rounding=ROUND_HALF_UP)
