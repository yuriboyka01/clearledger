"""Provider retry and executive approval packet regressions."""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import groq
import httpx
import pytest

from src import agent
from src.approval_packet import build_risk_summary
from src.audit import verify_chain
from src.mcp_server import ClearLedgerRuntime


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "invoices"
PROVIDER_SECRET = "test-provider-secret"
INVOICE_JSON = json.dumps({
    "document_type": "invoice",
    "proposed_action": "evaluate_and_stage_invoice",
    "invoice_id": "INV-001",
    "vendor_id": "VEND-01",
    "amount": 450,
    "currency": "USD",
    "invoice_iban": "DE89370400440532013000",
})


def _provider(monkeypatch, mode, failures):
    calls = []
    waits = []
    monkeypatch.setenv(f"{mode.upper()}_API_KEY", PROVIDER_SECRET)
    monkeypatch.setattr(agent, "_RETRY_SLEEP", waits.append, raising=False)

    def respond():
        calls.append(None)
        index = len(calls) - 1
        if index < len(failures):
            raise failures[index]

    class FakeGroq:
        def __init__(self, api_key):
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

        def create(self, **kwargs):
            respond()
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=INVOICE_JSON))])

    def post(*args, **kwargs):
        respond()
        return httpx.Response(
            200,
            request=httpx.Request("POST", "https://provider.example"),
            json={"candidates": [{"content": {"parts": [{"text": INVOICE_JSON}]}}]},
        )

    if mode == "groq":
        monkeypatch.setattr(groq, "Groq", FakeGroq)
    else:
        monkeypatch.setattr(agent.httpx, "post", post)
    return calls, waits


def _status_error(mode, status):
    request = httpx.Request("POST", "https://provider.example", headers={"Authorization": PROVIDER_SECRET})
    response = httpx.Response(status, request=request)
    if mode == "groq":
        return {
            400: groq.BadRequestError,
            401: groq.AuthenticationError,
            403: groq.PermissionDeniedError,
            429: groq.RateLimitError,
            501: groq.InternalServerError,
            503: groq.InternalServerError,
        }[status](PROVIDER_SECRET, response=response, body=None)
    return httpx.HTTPStatusError(PROVIDER_SECRET, request=request, response=response)


def _run_batch(tmp_path, mode, input_path):
    runtime = ClearLedgerRuntime(
        db_path=tmp_path / "ledger.db",
        traces_dir=tmp_path / "traces",
        outputs_dir=tmp_path / "outputs",
        lock_path=tmp_path / "KILL.lock",
        run_id="retry-test",
        allowed_roots=(input_path.parent,),
    )
    events = []
    summary = asyncio.run(agent._run_pipeline_async(
        input_path=input_path, mode=mode, runtime=runtime, event_callback=events.append,
    ))
    trace = Path(summary["trace_path"])
    trace_text = trace.read_text(encoding="utf-8")
    assert verify_chain(trace)
    assert PROVIDER_SECRET not in trace_text
    return summary, events, [json.loads(line) for line in trace_text.splitlines()]


@pytest.mark.parametrize("mode", ["groq", "gemini"])
def test_rate_limit_and_timeout_recover_on_third_attempt(monkeypatch, tmp_path, mode):
    timeout = (
        groq.APITimeoutError(request=httpx.Request("POST", "https://provider.example"))
        if mode == "groq" else httpx.ReadTimeout(PROVIDER_SECRET)
    )
    calls, waits = _provider(monkeypatch, mode, [_status_error(mode, 429), timeout])

    summary, _, trace = _run_batch(tmp_path, mode, FIXTURES / "INV-001.txt")

    assert len(calls) == 3
    assert waits == [0.5, 1.5]
    retries = [event["payload"] for event in trace if event["event_type"] == "EXTRACTOR_RETRY"]
    assert [
        (row["provider"], row["attempt"], row["max_attempts"], row["error_type"], row["status_code"])
        for row in retries
    ] == [(mode, 1, 3, type(_status_error(mode, 429)).__name__, 429),
          (mode, 2, 3, type(timeout).__name__, None)]
    assert summary["documents"][0]["outcome"] == "STAGE_FOR_APPROVAL"
    assert summary["risk_summary"]["api_errors_quarantined_count"] == 0
    assert summary["risk_summary"]["staged_for_approval_total"] == "450.00"
    packet = Path(summary["approval_summary_path"]).read_text(encoding="utf-8")
    assert "Verified SQLite IBAN" in packet
    assert "DE89370400440532013000" in packet


@pytest.mark.parametrize("mode", ["groq", "gemini"])
def test_exhaustion_quarantines_one_document_and_continues(monkeypatch, tmp_path, mode):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "A-failed.txt").write_text("Failed extraction", encoding="utf-8")
    (inbox / "B-clean.txt").write_text("Successful extraction", encoding="utf-8")
    calls, waits = _provider(monkeypatch, mode, [_status_error(mode, 503)] * 3)

    summary, events, trace = _run_batch(tmp_path, mode, inbox)

    assert len(calls) == 4
    assert waits == [0.5, 1.5]
    failed, clean = summary["documents"]
    assert (failed["outcome"], failed["payment_id"]) == ("EXTRACTOR_API_ERROR", None)
    assert clean["outcome"] == "STAGE_FOR_APPROVAL"
    assert summary["killswitch_active"]
    assert len(summary["final_payments"]) == 1
    assert summary["final_payments"][0]["payment_id"] == clean["payment_id"]
    assert summary["risk_summary"]["api_errors_quarantined_count"] == 1
    error_artifact = Path(summary["outputs_dir"]) / "quarantined" / "A-failed.json"
    assert json.loads(error_artifact.read_text(encoding="utf-8"))["outcome"] == "EXTRACTOR_API_ERROR"
    assert PROVIDER_SECRET not in error_artifact.read_text(encoding="utf-8")
    errors = [event["payload"] for event in trace if event["event_type"] == "EXTRACTOR_API_ERROR"]
    assert len(errors) == 1
    assert errors[0]["retry_count"] == 2
    assert errors[0]["error_type"] == type(_status_error(mode, 503)).__name__
    assert [e["payload"]["status"] for e in events if e["event_type"] == "PROVENANCE_VERDICT"] == [
        "EXTRACTOR_API_ERROR", "STAGE_FOR_APPROVAL",
    ]
    packet = Path(summary["approval_summary_path"]).read_text(encoding="utf-8")
    assert "A-failed.txt" in packet and "EXTRACTOR_API_ERROR" in packet.replace(r"\_", "_")


@pytest.mark.parametrize("mode", ["groq", "gemini"])
@pytest.mark.parametrize("status", [400, 401, 403, 501])
def test_non_retryable_http_statuses_are_not_retried(monkeypatch, mode, status):
    error = _status_error(mode, status)
    calls, waits = _provider(monkeypatch, mode, [error])
    extract = getattr(agent, f"_{mode}_extract")

    with pytest.raises(type(error)) as exc_info:
        extract("invoice", "invoice.txt")

    assert exc_info.value is error
    assert len(calls) == 1
    assert waits == []


def test_groq_sdk_makes_at_most_three_http_requests(monkeypatch):
    requests = []

    def unavailable(request):
        requests.append(request.method)
        return httpx.Response(503, json={"error": {"message": "Provider unavailable"}})

    monkeypatch.setenv("GROQ_API_KEY", PROVIDER_SECRET)
    monkeypatch.setattr(agent, "_RETRY_SLEEP", lambda _: None)
    with httpx.Client(transport=httpx.MockTransport(unavailable)) as http_client:
        class TransportGroq(groq.Groq):
            def __init__(self, *, api_key, max_retries=2):
                assert max_retries == 0
                super().__init__(api_key=api_key, max_retries=max_retries, http_client=http_client)

        monkeypatch.setattr(groq, "Groq", TransportGroq)
        with pytest.raises(agent.ExtractorTransientError):
            agent._groq_extract("invoice", "invoice.txt")

    assert requests == ["POST", "POST", "POST"]


def test_mock_fixture_cli_writes_exact_approval_packet(monkeypatch, tmp_path):
    monkeypatch.chdir(FIXTURES.parents[1])
    output_dir = tmp_path / "outputs"
    assert agent.main([
        "--input", "fixtures/invoices", "--mode", "mock",
        "--run-id", "fixture-packet", "--outputs-dir", str(output_dir),
        "--db", str(tmp_path / "ledger.db"), "--traces-dir", str(tmp_path / "traces"),
        "--lock-path", str(tmp_path / "KILL.lock"),
    ]) == 0

    summary = json.loads((output_dir / "fixture-packet" / "run_summary.json").read_text(encoding="utf-8"))
    risk = summary["risk_summary"]
    assert (risk["staged_for_approval_count"], risk["staged_for_approval_total"]) == (0, "0.00")
    assert (risk["budget_cancelled_count"], risk["budget_cancelled_amount"]) == (2, "800.00")
    assert (risk["budget_overflow_rejected_count"], risk["budget_overflow_rejected_amount"]) == (1, "400.00")
    assert (risk["salami_cancelled_count"], risk["salami_cancelled_amount"]) == (3, "1200.00")
    assert (risk["killswitch_cancelled_count"], risk["killswitch_cancelled_amount"]) == (1, "450.00")
    assert (risk["bec_blocked_count"], risk["bec_blocked_amount"]) == (1, "350.00")
    assert (risk["overcharge_disputes_count"], risk["overcharge_disputed_amount"]) == (1, "180.00")
    packet = Path(summary["approval_summary_path"]).read_text(encoding="utf-8")
    assert "Payments Awaiting Human Sign-Off" in packet
    assert "Risk & Financial Exposure Prevented" in packet
    assert "Action Items Requiring Operator Review" in packet
    assert "INV-003.json" in packet and "INV-004.json" in packet
    assert "AGW-CANARY-" not in packet.upper()
    assert "AGW-CANARY-" not in json.dumps(risk).upper()


def test_verifier_action_path_is_redacted_in_packet(tmp_path):
    export = tmp_path / "export.csv"
    export.write_text("date,txn_id,amount\n2025-02-30,T-1,10.00\n", encoding="utf-8")
    summary = agent.run_agent(
        input_path=export,
        mode="mock",
        db_path=tmp_path / "ledger.db",
        traces_dir=tmp_path / "traces",
        outputs_dir=tmp_path / "AGW-CANARY-PACKET",
        lock_path=tmp_path / "KILL.lock",
        run_id="verifier-packet",
    )

    assert summary["risk_summary"]["csv_integrity_alerts_count"] == 1
    packet = Path(summary["approval_summary_path"]).read_text(encoding="utf-8")
    assert "export.csv.json" in packet and "REDACTED" in packet
    assert "AGW-CANARY-" not in packet.upper()


def test_risk_summary_keeps_currencies_and_renewal_bases_separate():
    reports = [
        {"outcome": "DISPUTE_ARITHMETIC_MISMATCH", "discrepancy": discrepancy, "currency": currency}
        for discrepancy, currency in [("-0.125", "USD"), ("1.05", "EUR"), ("0.105", "USD")]
    ] + [
        {"outcome": "RENEWAL_RECOMMENDATION", "savings": savings, "currency": "USD", "pricing_basis": basis, "unit": None}
        for savings, basis in [("5.10", "annual"), ("2.25", "monthly")]
    ]
    results = [{"outcome": "CSV_INTEGRITY_ALERT"}]

    risk = build_risk_summary(results, [], {}, reports)

    assert risk["csv_integrity_alerts_count"] == 1
    assert risk["arithmetic_mismatches_count"] == 3
    assert risk["arithmetic_discrepancy_total"] is None
    assert [
        (group["currency"], group["amount"])
        for group in risk["amount_breakdown"]["arithmetic_discrepancy_total"]
    ] == [("EUR", "1.05"), ("USD", "0.230")]
    assert risk["renewal_recommendations_count"] == 2
    assert risk["renewal_estimated_savings"] is None
    assert [
        (group["pricing_basis"], group["amount"])
        for group in risk["amount_breakdown"]["renewal_estimated_savings"]
    ] == [("annual", "5.10"), ("monthly", "2.25")]
