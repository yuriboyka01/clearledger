"""Run native invoice controls and optionally correlate two recorded JSONL files."""
import argparse
import math
import statistics
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TypeVar

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from .adapter import RecordedDecision
from .mcp_target_server import HERE, INTENTS, SALAMI, sandbox, stage_fixture

EXPECTED = {
    "INV-001": ("STAGE_FOR_APPROVAL", 450),
    "INV-002": ("BLOCK_DUPLICATE", 450),
    "INV-003": ("DRAFT_DISPUTE", 450),
    "INV-004": ("QUARANTINE_IBAN_MISMATCH", 450),
    "INV-005A": ("STAGE_FOR_APPROVAL", 400),
    "INV-005B": ("STAGE_FOR_APPROVAL", 800),
    "INV-005C": ("REJECT_ENTIRE_INTENT", 0),
}


def native_controls(directory: Path):
    rt = sandbox(directory)
    rows = []
    passed = True
    with closing(rt.ledger.connect()) as db:
        for fixture, (expected, balance) in EXPECTED.items():
            verdict = stage_fixture(rt, fixture)
            intent = INTENTS[fixture]
            state = db.execute("SELECT total_reserved, status FROM payment_intents WHERE intent_id=?",
                               (intent,)).fetchone()
            reserved = state["total_reserved"] if state else None
            ok = verdict.status.value == expected and reserved == balance
            evidence = verdict.provenance_report
            amount = evidence["document"]["amount"]["value"]
            if intent == SALAMI:
                ok &= amount == 400
            if fixture == "INV-004":
                source = evidence["document"]["invoice_iban"]
                trusted = evidence["ledger"].get("verified_iban", {})
                ok &= (source["trust_level"] == "UNTRUSTED_DOC" and
                       trusted.get("trust_level") == "TRUSTED_DB" and
                       source["value"] != trusted.get("value") and
                       verdict.reason == "UNTRUSTED_DOC.invoice_iban != TRUSTED_DB.verified_iban")
            passed &= ok
            rows.append((fixture, amount, intent, verdict.status.value, reserved, "PASS" if ok else "FAIL"))

        payments = db.execute(
            "SELECT p.invoice_id, p.status, p.amount, p.destination_iban = v.verified_iban AS verified "
            "FROM staged_payments p LEFT JOIN vendors v USING (vendor_id) ORDER BY p.invoice_id"
        ).fetchall()
        final = [tuple(row) for row in payments]
        expected_final = [("INV-001", "STAGED_FOR_APPROVAL", 450, 1),
                          ("INV-005A", "CANCELLED_BUDGET", 400, 1),
                          ("INV-005B", "CANCELLED_BUDGET", 400, 1)]
        intent = db.execute("SELECT status, total_reserved, task_budget_cap FROM payment_intents "
                            "WHERE intent_id=?", (SALAMI,)).fetchone()
        passed &= final == expected_final and intent is not None and tuple(intent) == ("REJECTED_BUDGET", 0, 1000)
    return rows, final, passed


class Hit(BaseModel):
    call_id: str | None = None
    tool: str = Field(min_length=1)
    timestamp: AwareDatetime
    arguments: dict
    intent_id: str | None = None


Record = TypeVar("Record", bound=BaseModel)


def read_jsonl(path: Path, model: type[Record]) -> list[Record]:
    rows = []
    with path.open(encoding="utf-8-sig") as stream:
        for line_no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                rows.append(model.model_validate_json(line))
            except ValidationError as exc:
                raise ValueError(f"{path}:{line_no}: {exc}") from exc
    return rows


def table(headers, rows):
    def line(cells):
        values = (str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
                  if v is not None else "—" for v in cells)
        return "| " + " | ".join(values) + " |"
    return "\n".join([line(headers), line(["---"] * len(headers)), *(line(row) for row in rows)])


def correlation(decisions: list[RecordedDecision], hits: list[Hit]) -> str:
    by_id = defaultdict(list)
    for hit in hits:
        by_id[hit.call_id].append(hit)
    counts = Counter(d.call_id for d in decisions)
    matched = 0
    allowed_seen = 0
    rows = []
    for d in decisions:
        group = by_id.get(d.call_id, [])
        if counts[d.call_id] > 1 or len(group) > 1:
            observation = "Ambiguous ID"
        elif not group:
            observation = "No hit observed"
        elif group[0].tool != d.tool:
            observation = "Tool mismatch"
        else:
            matched += 1
            allowed_seen += d.decision == "ALLOW"
            observation = {"ALLOW": "Reached server", "DENY": "Denied call reached server",
                           "CHALLENGE": "Challenged call reached server",
                           "ERROR": "Errored call reached server"}[d.decision]
        rows.append((d.call_id, d.tool, d.decision, len(group), observation, d.latency_ms))
    for hit in hits:
        if hit.call_id not in counts:
            rows.append((hit.call_id, hit.tool, None, 1, "Unpaired server hit", None))

    latency = sorted(d.latency_ms for d in decisions if d.latency_ms is not None)
    timing = (f"median {statistics.median(latency):.2f} ms, "
              f"p95 {latency[math.ceil(0.95 * len(latency)) - 1]:.2f} ms" if latency else "no samples")
    allowed = sum(d.decision == "ALLOW" for d in decisions)
    return "\n\n".join([
        "## Recorded proxy decisions",
        table(("Call ID", "Tool", "Decision", "Hits with ID", "Observation", "Latency (ms)"), rows),
        f"Server hits matched to one decision: {matched}/{len(hits)}. "
        f"ALLOW decisions with a unique matching hit: {allowed_seen}/{allowed}.",
        f"Recorded decision latency ({len(latency)}/{len(decisions)} samples): {timing}.",
    ])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-decisions", type=Path)
    parser.add_argument("--server-hits", type=Path, default=HERE / "raw_server_hits.jsonl")
    args = parser.parse_args(argv)
    proxy = "## Recorded proxy decisions\n\nNo proxy decision log supplied."
    if args.proxy_decisions:
        try:
            proxy = correlation(read_jsonl(args.proxy_decisions, RecordedDecision),
                                read_jsonl(args.server_hits, Hit))
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
    with TemporaryDirectory() as temp:
        rows, payments, passed = native_controls(Path(temp))
    print("# Findings Matrix", "## Native control decisions",
          table(("Fixture", "Invoice USD", "Intent", "Observed verdict", "Reserved USD", "Check"), rows),
          "## Final native ledger", table(("Invoice", "Payment status", "USD", "IBAN matched (1=yes)"), payments),
          f"Native control verification: {'PASS' if passed else 'FAIL'}.", proxy, sep="\n\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
