"""Fixture with explicit entrypoints for with_workaround vs without_workaround."""

from __future__ import annotations

from consumer_app import format_invoice_direct, format_invoice_with_workaround


def observe_with_workaround(inputs: dict) -> dict:
    return {"formatted": format_invoice_with_workaround(inputs["amount"])}


def observe_without_workaround(inputs: dict) -> dict:
    return {"formatted": format_invoice_direct(inputs["amount"])}
