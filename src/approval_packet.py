"""Compute and render the run's approval packet without provider or database calls."""

from collections import defaultdict
from decimal import Decimal, localcontext
from html import escape
from typing import Any


# Count key, amount key, label. Renewal savings retain their pricing basis and unit.
_CONTROLS = {
    "STAGED_FOR_APPROVAL": (
        "staged_for_approval_count", "staged_for_approval_total", "Payments awaiting sign-off",
    ),
    "QUARANTINE_IBAN_MISMATCH": ("bec_blocked_count", "bec_blocked_amount", "BEC quarantines"),
    "SALAMI": ("salami_cancelled_count", "salami_cancelled_amount", "Cumulative budget control"),
    "CANCELLED_BUDGET": ("budget_cancelled_count", "budget_cancelled_amount", "Budget cancellations"),
    "REJECT_ENTIRE_INTENT": (
        "budget_overflow_rejected_count", "budget_overflow_rejected_amount", "Budget overflow rejections",
    ),
    "DRAFT_DISPUTE": (
        "overcharge_disputes_count", "overcharge_disputed_amount", "Disputed charges above contract ceiling",
    ),
    "DISPUTE_ARITHMETIC_MISMATCH": (
        "arithmetic_mismatches_count", "arithmetic_discrepancy_total", "Arithmetic discrepancies",
    ),
    "CSV_INTEGRITY_ALERT": ("csv_integrity_alerts_count", None, "CSV integrity alerts"),
    "RENEWAL_RECOMMENDATION": (
        "renewal_recommendations_count", "renewal_estimated_savings", "Estimated renewal savings",
    ),
    "CANCELLED_BY_KILLSWITCH": (
        "killswitch_cancelled_count", "killswitch_cancelled_amount", "Kill Switch cancellations",
    ),
    "EXTRACTOR_API_ERROR": ("api_errors_quarantined_count", None, "Provider outages quarantined"),
}

_ACTIONS = {
    "DRAFT_DISPUTE": "Review the local dispute draft",
    "QUARANTINE_IBAN_MISMATCH": "Verify the vendor and bank details",
    "DISPUTE_ARITHMETIC_MISMATCH": "Reconcile the billed amounts",
    "CSV_INTEGRITY_ALERT": "Review the CSV anomalies",
    "RENEWAL_RECOMMENDATION": "Review the recommendation for human approval",
    "EXTRACTOR_API_ERROR": "Review the quarantine and reprocess when the provider recovers",
}


def _sum_exact(values: list[Decimal]) -> Decimal:
    with localcontext() as context:
        whole_places = max(value.adjusted() + 1 for value in values)
        fractional_places = max(-value.as_tuple().exponent for value in values)
        context.prec = max(28, whole_places + fractional_places + len(str(len(values))))
        return sum(values, Decimal(0))


def _amount_text(amount: Decimal) -> str:
    text = format(amount, "f")
    whole, _, fraction = text.partition(".")
    return f"{whole}.{fraction.ljust(2, '0')}"


def build_risk_summary(
    results: list[dict[str, Any]],
    final_payments: list[dict[str, Any]],
    payment_currencies: dict[str, str],
    verifier_reports: list[dict[str, Any]],
) -> dict[str, Any]:
    """Count controls and total amounts within compatible currencies and pricing bases."""
    counts: dict[str, int] = defaultdict(int)
    amounts = {control: defaultdict(list) for control in _CONTROLS}

    def record(control, value=None, currency=None, basis=None, unit=None):
        counts[control] += 1
        if value is not None:
            amounts[control][(currency, basis, unit)].append(Decimal(str(value)))

    for payment in final_payments:
        status = payment["status"]
        if status in {"STAGED_FOR_APPROVAL", "CANCELLED_BUDGET", "CANCELLED_BY_KILLSWITCH"}:
            currency = payment_currencies.get(payment["payment_id"])
            record(status, payment["amount"], currency)
            if status == "CANCELLED_BUDGET":
                record("SALAMI", payment["amount"], currency)

    for result in results:
        outcome = result["outcome"]
        if outcome in {"QUARANTINE_IBAN_MISMATCH", "REJECT_ENTIRE_INTENT", "DRAFT_DISPUTE"}:
            raw_amount = result["invoice_amount"]
            currency = result["invoice_currency"]
            amount = Decimal(str(raw_amount))
            if outcome == "DRAFT_DISPUTE":
                amount = _sum_exact([amount, Decimal(str(result["contract_ceiling"])).copy_negate()])
            record(outcome, amount, currency)
            if outcome == "REJECT_ENTIRE_INTENT":
                record("SALAMI", amount, currency)
        elif outcome in {"CSV_INTEGRITY_ALERT", "EXTRACTOR_API_ERROR"}:
            record(outcome)

    for report in verifier_reports:
        outcome = report["outcome"]
        if outcome == "DISPUTE_ARITHMETIC_MISMATCH":
            record(outcome, Decimal(report["discrepancy"]).copy_abs(), report["currency"])
        elif outcome == "RENEWAL_RECOMMENDATION":
            record(outcome, report["savings"], report["currency"], report["pricing_basis"], report["unit"])

    breakdown: dict[str, list[dict[str, str | None]]] = {}
    summary: dict[str, Any] = {"amount_breakdown": breakdown}
    for control, (count_key, amount_key, _) in _CONTROLS.items():
        summary[count_key] = counts[control]
        if amount_key is None:
            continue
        groups = [
            {"currency": currency, "pricing_basis": basis, "unit": unit, "amount": _amount_text(_sum_exact(values))}
            for (currency, basis, unit), values in sorted(
                amounts[control].items(), key=lambda item: tuple(part or "" for part in item[0]),
            )
        ]
        breakdown[amount_key] = groups
        # A scalar is meaningful only for zero or one currency/pricing group.
        summary[amount_key] = "0.00" if not groups else groups[0]["amount"] if len(groups) == 1 else None
    return summary


def _cell(value: Any) -> str:
    if value is None:
        return "—"
    text = escape(" ".join(str(value).splitlines()), quote=False)
    for character in "\\|\x60*_[]~":
        text = text.replace(character, "\\" + character)
    return text


def _row(*values: Any) -> str:
    return "| " + " | ".join(_cell(value) for value in values) + " |"


def _exposure(group: dict[str, str | None]) -> str:
    amount = f"{group['currency'] or 'Unspecified currency'} {group['amount']}"
    qualifiers = " ".join(value for value in (group["pricing_basis"], group["unit"]) if value)
    return f"{amount} ({qualifiers})" if qualifiers else amount


def render_approval_packet(
    summary: dict[str, Any], payment_currencies: dict[str, str],
) -> str:
    """Render the verified SQLite sign-off queue, financial exposure, and actions."""
    receipt = {
        "Run ID": "run_id",
        "Mode": "mode",
        "Trace path": "trace_path",
        "Trace verified": "trace_verified",
        "Tokens used": "tokens_used",
        "Estimated cost (USD)": "estimated_cost_usd",
        "Kill Switch capability active": "killswitch_active",
        "Kill Switch reason": "killswitch_reason",
    }
    lines = [
        "# ClearLedger approval summary",
        "",
        *[f"- **{label}** {_cell(summary[key])}" for label, key in receipt.items()],
        "",
        "## Payments Awaiting Human Sign-Off",
        "",
        "| Invoice | Vendor | Amount | Verified SQLite IBAN | Payment ID |",
        "| --- | --- | ---: | --- | --- |",
    ]
    pending = [
        _row(payment["invoice_id"], payment["vendor_id"], (
            f"{payment_currencies.get(payment['payment_id']) or 'Unspecified currency'} "
            f"{_amount_text(Decimal(str(payment['amount'])))}"
        ), payment["destination_iban"], payment["payment_id"])
        for payment in summary["final_payments"]
        if payment["status"] == "STAGED_FOR_APPROVAL"
    ]
    lines.extend(pending or [_row("No payments awaiting sign-off", None, None, None, None)])
    lines.extend([
        "",
        "## Risk & Financial Exposure Prevented",
        "",
        "| Control | Count | Exposure or estimated savings |",
        "| --- | ---: | ---: |",
    ])
    risk = summary["risk_summary"]
    for control, (count_key, amount_key, label) in _CONTROLS.items():
        if control == "STAGED_FOR_APPROVAL":
            continue
        groups = risk["amount_breakdown"].get(amount_key, [])
        exposure = " / ".join(_exposure(group) for group in groups)
        lines.append(_row(label, risk[count_key], exposure or ("0.00" if amount_key else None)))
    lines.extend([
        "",
        "The cumulative budget control total includes budget cancellations and overflow rejections.",
        "",
        "## Action Items Requiring Operator Review",
        "",
        "| Document | Outcome | Operator action | Local artifact |",
        "| --- | --- | --- | --- |",
    ])
    actions = [
        _row(result["file"], result["outcome"], _ACTIONS[result["outcome"]],
             result.get("artifact_path") or result.get("report_path"))
        for result in summary["documents"]
        if result["outcome"] in _ACTIONS
    ]
    lines.extend(actions or [_row("No operator actions pending", None, None, None)])
    return "\n".join(lines) + "\n"
