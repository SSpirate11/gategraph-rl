"""Billing invoice calculator."""


def compute_total(subtotal: float, tax_rate: float) -> float:
    return round(subtotal * (1.0 + tax_rate), 2)
