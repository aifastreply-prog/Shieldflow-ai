"""Canadian sales tax (GST/HST) for invoices.

TAX_ENABLED=0 (default): no tax is charged. Under the CRA "small supplier" rule you do not have to
register for GST/HST until taxable sales pass CA$30,000 in four consecutive calendar quarters
(registering earlier is optional and lets you claim input tax credits).
TAX_ENABLED=1: GST/HST is added based on the customer's province (default ON = 13% HST).

Rates below are the federal GST / harmonized HST rates as we understand them (Dec 2026) - CHECK
WITH THE CRA OR AN ACCOUNTANT before charging real tax. Provincial PST (BC, MB, SK) and QST (QC)
are NOT calculated. Override any rate with TAX_RATES, e.g. TAX_RATES="ON=13,NS=14".
"""
from __future__ import annotations

import os
from decimal import ROUND_HALF_UP, Decimal

PROVINCES = {
    "ON": ("Ontario", 1300, "HST"), "NS": ("Nova Scotia", 1400, "HST"), "NB": ("New Brunswick", 1500, "HST"),
    "NL": ("Newfoundland and Labrador", 1500, "HST"), "PE": ("Prince Edward Island", 1500, "HST"),
    "QC": ("Quebec", 500, "GST"), "MB": ("Manitoba", 500, "GST"), "SK": ("Saskatchewan", 500, "GST"),
    "AB": ("Alberta", 500, "GST"), "BC": ("British Columbia", 500, "GST"), "YT": ("Yukon", 500, "GST"),
    "NT": ("Northwest Territories", 500, "GST"), "NU": ("Nunavut", 500, "GST"),
}
SMALL_SUPPLIER_NOTE = ("GST/HST registration is optional until taxable sales exceed CA$30,000 in four "
                       "consecutive calendar quarters (CRA small-supplier rule). Check with the CRA or an accountant.")


def enabled() -> bool:
    return os.environ.get("TAX_ENABLED", "0").strip().lower() in ("1", "true", "yes", "on")


def default_province() -> str:
    p = os.environ.get("TAX_DEFAULT_PROVINCE", "ON").strip().upper()
    return p if p in PROVINCES else "ON"


def rate_bp(province: str | None) -> tuple[int, str]:
    """Return (basis points, label) for a province, honouring TAX_RATES overrides."""
    prov = (province or default_province()).upper()
    if prov not in PROVINCES:
        prov = default_province()
    _, bp, kind = PROVINCES[prov]
    for part in os.environ.get("TAX_RATES", "").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip().upper() == prov:
                try:
                    bp = int((Decimal(v.strip()) * 100).to_integral_value())
                except Exception:
                    pass
    return bp, f"{kind} {Decimal(bp) / 100:g}% ({prov})"


def compute(subtotal_cents: int, province: str | None) -> dict:
    """Tax on a subtotal, rounded half-up to the cent."""
    prov = (province or default_province()).upper()
    if not enabled():
        return {"tax_cents": 0, "rate_bp": 0, "label": "No tax charged (TAX_ENABLED is off)", "province": prov,
                "total_cents": subtotal_cents}
    bp, label = rate_bp(prov)
    tax = int((Decimal(subtotal_cents) * bp / Decimal(10000)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    return {"tax_cents": tax, "rate_bp": bp, "label": label, "province": prov, "total_cents": subtotal_cents + tax}
