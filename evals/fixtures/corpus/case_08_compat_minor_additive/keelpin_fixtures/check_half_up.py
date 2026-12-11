"""Consumer behavioral fixture: positive and negative ties keep ROUND_HALF_UP."""

from __future__ import annotations

from consumer_app import format_invoice_total


def observe(inputs: dict) -> dict:
    return {
        "formatted": format_invoice_total(inputs["amount"]),
    }
