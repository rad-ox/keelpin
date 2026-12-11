"""Fixture checking half-cent commercial rounding."""

from __future__ import annotations

from consumer_app import format_invoice


def observe(inputs: dict) -> dict:
    return {"formatted": format_invoice(inputs["amount"])}
