import os
from decimal import ROUND_HALF_UP, Decimal

from ledgermath import quantize_amount


def enabled(variant):
    a = os.environ.get("WA_A", "1") == "1"
    b = os.environ.get("WA_B", "1") == "1"
    return {"redundant": a or b, "inert": True, "only-a": a, "compensating": a == b}[variant]


def format_invoice(amount, variant):
    if enabled(variant):
        rounded = Decimal(amount).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    else:
        rounded = quantize_amount(amount, places=2)
    return f"{rounded:.2f}"
