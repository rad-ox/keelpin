"""Consumer invoicing helper using invoice-calc."""

from __future__ import annotations

from invoice_calc import compute_vat


def quote_vat_eur(net_eur: str, vat_rate: str = "0.22") -> str:
    return f"{compute_vat(net_eur, vat_rate):.2f}"
