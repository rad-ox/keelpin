"""VAT rounding helper — 1.0.1 (patch refactor accidentally drops ROUND_HALF_UP)."""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_EVEN


def compute_vat(net: str | Decimal, rate: str | Decimal) -> Decimal:
    raw = Decimal(str(net)) * Decimal(str(rate))
    return raw.quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)
