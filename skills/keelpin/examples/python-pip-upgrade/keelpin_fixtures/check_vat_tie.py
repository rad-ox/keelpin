"""Consumer behavioral fixture pinning commercial ROUND_HALF_UP on half-cent VAT ties."""

from __future__ import annotations

from vat_service import quote_vat_eur


def observe(inputs: dict) -> dict:
    return {
        "vat_eur": quote_vat_eur(inputs["net_eur"], inputs["vat_rate"]),
    }
