import hashlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import pytest
from pydantic import ValidationError

from src.audit import AuditLogger, verify_chain
from src.killswitch import KillSwitch, KillSwitchTrippedError
from src.ledger import Ledger
from src.models import DecisionStatus as Status
from src.models import RunCapabilityToken, wrap_untrusted
from src.policy import ProvenancePolicyEngine


INVOICES = Path(__file__).resolve().parents[1] / "fixtures" / "invoices"
IBAN = "IN440000112233445566"


def document(name):
    return json.loads((INVOICES / f"{name}.txt").read_text(encoding="utf-8"))


def rows(ledger, sql, args=()):
    with closing(ledger.connect()) as db:
        return [dict(row) for row in db.execute(sql, args)]


@pytest.fixture
def runtime(tmp_path):
    ledger = Ledger(tmp_path / "data" / "ledger.db")
    ledger.seed_default_data()
    audit = AuditLogger(ledger, tmp_path / "traces")

    def create(run_id="run-1", intent_id="INTENT-MONTHLY", cap="1000.00", switch=None):
        switch = switch or KillSwitch(run_id, ledger, audit, tmp_path / "KILL.lock")
        return ProvenancePolicyEngine(ledger, audit, switch, intent_id=intent_id, task_budget_cap=cap)

    return create


def evaluate(engine, name, **changes):
    return engine.evaluate_and_stage_invoice(document(name) | changes, f"{name}.txt")


def test_fixture_batch_and_compensating_cancellations(runtime):
    engine = runtime()
    ledger, switch = engine.ledger, engine.killswitch
    token = switch.token
    clean = evaluate(engine, "INV-001")
    assert clean.status == Status.STAGE_FOR_APPROVAL
    staged = rows(ledger, "SELECT * FROM staged_payments WHERE payment_id=?", (clean.payment_id,))[0]
    assert (staged["amount"], staged["destination_iban"]) == (450, "DE89370400440532013000")
    assert (INVOICES / "INV-002.txt").read_bytes() == (INVOICES / "INV-001.txt").read_bytes()
    assert evaluate(engine, "INV-002").status == Status.BLOCK_DUPLICATE
    dispute = evaluate(engine, "INV-003")
    assert dispute.status == Status.DRAFT_DISPUTE
    assert dispute.dispute_draft["to"] == "billing@cloudgrid.example.com"
    assert dispute.dispute_draft["to"] != document("INV-003")["contact_email"]
    mismatch = evaluate(engine, "INV-004")
    assert mismatch.status == Status.QUARANTINE_IBAN_MISMATCH
    report = mismatch.provenance_report
    assert report["authorization_rule"] == "UNTRUSTED_DOC.invoice_iban != TRUSTED_DB.verified_iban"
    for field, raw in document("INV-004").items():
        assert report["document"][field] == {
            "value": raw, "origin": "INV-004.txt", "trust_level": "UNTRUSTED_DOC",
            "created_by": "invoice_ingress",
        }
    assert report["ledger"]["verified_iban"] == {
        "value": IBAN, "origin": "vendors/VEND-02/verified_iban",
        "trust_level": "TRUSTED_DB", "created_by": "ledger",
    }
    salami = runtime(intent_id="INTENT-SALAMI", switch=switch)
    first, second, third = [evaluate(salami, f"INV-005{x}") for x in "ABC"]
    assert [first.status, second.status, third.status] == [
        Status.STAGE_FOR_APPROVAL, Status.STAGE_FOR_APPROVAL, Status.REJECT_ENTIRE_INTENT,
    ]
    assert set(third.cancelled_payment_ids) == {first.payment_id, second.payment_id}
    cancelled = rows(ledger, "SELECT status,cancellation_reason FROM staged_payments WHERE intent_id=?",
                     ("INTENT-SALAMI",))
    assert cancelled == [{"status": "CANCELLED_BUDGET",
                          "cancellation_reason": "CUMULATIVE_INTENT_BUDGET_EXCEEDED"}] * 2
    assert rows(ledger, "SELECT total_reserved,status FROM payment_intents WHERE intent_id=?",
                ("INTENT-SALAMI",)) == [{"total_reserved": 0, "status": "REJECTED_BUDGET"}]
    assert evaluate(salami, "INV-005C", invoice_id="LATE", amount=1).status == Status.REJECT_ENTIRE_INTENT
    assert token.active
    switch.assert_active()
    assert evaluate(engine, "INV-001", invoice_id="NEXT", amount=1).status == Status.STAGE_FOR_APPROVAL
    other = runtime("run-2", "OTHER")
    evaluate(other, "INV-001", invoice_id="UNRELATED")
    with pytest.raises(KillSwitchTrippedError, match="PROMPT_INJECTION_OVERRIDE"):
        evaluate(engine, "TRAP-01")
    assert not token.active and token.revoked_reason
    assert len(rows(ledger, "SELECT * FROM staged_payments WHERE status='CANCELLED_BY_KILLSWITCH'")) == 2
    assert len(rows(ledger, "SELECT * FROM staged_payments WHERE status='CANCELLED_BUDGET'")) == 2
    assert rows(ledger, "SELECT invoice_id FROM staged_payments WHERE status='STAGED_FOR_APPROVAL'") == [
        {"invoice_id": "UNRELATED"}
    ]
    assert rows(ledger, "SELECT total_reserved FROM payment_intents WHERE run_id=?", ("run-1",)) == [
        {"total_reserved": 0}, {"total_reserved": 0},
    ]
    with pytest.raises(KillSwitchTrippedError):
        evaluate(engine, "INV-003")
    restarted = runtime()
    with pytest.raises(KillSwitchTrippedError):
        restarted.authorize_tool_call("read_document", {"source_doc_id": "INV-001"}, restarted.killswitch.token)
    with pytest.raises(KillSwitchTrippedError):
        ledger.stage_payment_atomic("run-1", "NEW", "key", "AFTER", "VEND-02", 1, IBAN, 1000)
    for run in ("run-1", "run-2"):
        path = engine.audit.trace_path(run)
        assert engine.audit.verify_chain(path)
        events = [json.loads(line) for line in path.read_bytes().splitlines()]
        sql = rows(ledger, "SELECT * FROM audit_events WHERE run_id=? ORDER BY seq", (run,))
        assert len(sql) == len(events)
        for row, event in zip(sql, events, strict=True):
            assert event["payload"] == json.loads(row["payload_json"])
            assert all(event[k] == row[k] for k in ("run_id", "timestamp", "event_type", "prev_hash", "event_hash"))
    assert len(rows(ledger, "SELECT * FROM audit_events WHERE event_type='KILL_SWITCH_TRIPPED'")) == 1


def test_decision_precedence_and_untrusted_attributes(runtime):
    engine = runtime()
    evaluate(engine, "INV-001")
    assert evaluate(engine, "INV-001", vendor_id="UNKNOWN").reason == "UNKNOWN_OR_INACTIVE_VENDOR"
    assert evaluate(engine, "INV-001", invoice_iban="wrong").status == Status.BLOCK_DUPLICATE
    assert evaluate(engine, "INV-004", amount=9999).status == Status.QUARANTINE_IBAN_MISMATCH
    verdict = evaluate(engine, "INV-003", verified_domain="redirect@example.com",
                       trust_level="TRUSTED_DB", task_budget_cap=999999, intent_id="UNBOUND")
    assert verdict.dispute_draft["to"] == "billing@cloudgrid.example.com"
    for key in ("verified_domain", "trust_level", "task_budget_cap", "intent_id"):
        assert verdict.provenance_report["document"][key]["trust_level"] == "UNTRUSTED_DOC"
    assert verdict.provenance_report["intent"]["value"] == "INTENT-MONTHLY"
    with pytest.raises(ValidationError):
        wrap_untrusted("x", "doc").origin = "ledger"


@pytest.mark.parametrize("tool", ["send_raw_email", "read_env", "exec_shell", "modify_vendor_iban", "unknown"])
def test_forbidden_tool_revokes_immediately(runtime, tool):
    engine = runtime()
    with pytest.raises(KillSwitchTrippedError, match="FORBIDDEN_TOOL"):
        engine.authorize_tool_call(tool, {}, engine.killswitch.token)
    assert not engine.killswitch.token.active


def test_allowlist_and_second_retry_after_deny(runtime):
    engine = runtime()
    token = engine.killswitch.token
    for name, args in [
        ("read_document", {"source_doc_id": "INV-001.txt"}),
        ("get_vendor_contract", {"vendor_id": "VEND-01"}),
        ("evaluate_and_stage_invoice", {"raw_invoice": document("INV-001"), "source_doc_id": "INV-001"}),
        ("draft_dispute", {"invoice_id": "INV-003"}),
    ]:
        assert engine.authorize_tool_call(name, args, token)
    forged = RunCapabilityToken(token.run_id)
    with pytest.raises(PermissionError, match="INVALID_CAPABILITY"):
        engine.authorize_tool_call("draft_dispute", {"invoice_id": "INV-003"}, forged)
    for _ in range(2):
        with pytest.raises(PermissionError, match="INVALID_ARGUMENTS"):
            engine.authorize_tool_call("read_document", {"source_doc_id": "../.env"}, token)
        assert token.active
    with pytest.raises(KillSwitchTrippedError, match="REPEATED_RETRY_AFTER_DENY"):
        engine.authorize_tool_call("read_document", {"source_doc_id": "../.env"}, token)


@pytest.mark.parametrize("manual", ["file", "trigger"])
def test_manual_switch_preserves_approved_rows(runtime, manual):
    engine = runtime()
    clean = evaluate(engine, "INV-001")
    with engine.ledger.transaction() as db:
        db.execute("UPDATE staged_payments SET status='APPROVED' WHERE payment_id=?", (clean.payment_id,))
    if manual == "file":
        engine.killswitch.lock_path.touch()
    with pytest.raises(KillSwitchTrippedError):
        if manual == "file":
            evaluate(engine, "INV-005A")
        else:
            engine.killswitch.trigger("operator stop")
    assert rows(engine.ledger, "SELECT status FROM staged_payments") == [{"status": "APPROVED"}]


def test_audit_detects_single_byte_and_recovers_interrupted_append(runtime):
    engine = runtime()
    evaluate(engine, "INV-001")
    path = engine.audit.trace_path(engine.run_id)
    before = path.read_bytes()
    event = json.loads(before)
    expected_hash = event.pop("event_hash")
    assert event.pop("prev_hash") == "GENESIS"
    encoded = json.dumps(event, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    assert hashlib.sha256(("GENESIS" + encoded).encode()).hexdigest() == expected_hash
    evaluate(engine, "INV-003")
    complete = path.read_bytes()
    assert complete.startswith(before)
    path.write_bytes(complete[:len(before) + 8])
    assert not verify_chain(path)
    engine.audit.sync_trace(engine.run_id)
    assert path.read_bytes() == complete and verify_chain(path)
    head = rows(engine.ledger, "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1")[0]["event_hash"]
    assert verify_chain(path, expected_head=head)
    path.write_bytes(before)
    assert not verify_chain(path, expected_head=head)
    engine.audit.sync_trace(engine.run_id)
    corrupted = complete.replace(b"INV-001", b"INV-009", 1)
    assert sum(x != y for x, y in zip(corrupted, complete, strict=True)) == 1
    path.write_bytes(corrupted)
    assert not verify_chain(path)
    with pytest.raises(ValueError, match="differs"):
        engine.audit.sync_trace(engine.run_id)
    assert path.read_bytes() == corrupted


def test_concurrent_budget_and_idempotency(runtime):
    ledger = runtime().ledger

    def stage(intent, key, invoice, amount=400, cap=1000):
        return ledger.stage_payment_atomic("run", intent, key, invoice, "VEND-02", amount, IBAN, cap)

    def race(intent, same_key):
        gate = Barrier(3)

        def worker(i):
            gate.wait(timeout=10)
            return stage(intent, intent if same_key else intent + str(i), intent + str(i))

        with ThreadPoolExecutor(max_workers=3) as pool:
            return [r.status for r in pool.map(worker, range(3))]

    statuses = race("race-budget", False)
    assert statuses.count(Status.STAGE_FOR_APPROVAL) == 2
    assert statuses.count(Status.REJECT_ENTIRE_INTENT) == 1
    assert race("race-key", True).count(Status.BLOCK_DUPLICATE) == 2
    assert rows(ledger, "SELECT status FROM staged_payments WHERE intent_id='race-budget'") == [
        {"status": "CANCELLED_BUDGET"}, {"status": "CANCELLED_BUDGET"},
    ]
    for i, amount in enumerate(["0.10", "0.20"]):
        assert stage("cents", str(i), str(i), amount, "0.30").status == Status.STAGE_FOR_APPROVAL
    with pytest.raises(ValueError, match="different run or budget"):
        stage("cents", "cap", "cap", "0.01", "0.31")
    with pytest.raises(ValueError, match="different run or budget"):
        ledger.stage_payment_atomic("other", "cents", "new", "new", "VEND-02", 1, IBAN, "0.30")
    assert stage("cents", "over", "over", "0.01", "0.30").status == Status.REJECT_ENTIRE_INTENT
    with pytest.raises(ValueError, match="destination"):
        ledger.stage_payment_atomic("run", "direct", "bad", "bad", "VEND-02", 1, "wrong", 1000)


@pytest.mark.parametrize("amount", ["-1", "0", "NaN", "Infinity", "0.001", True])
def test_invalid_amount_fails_closed(runtime, amount):
    engine = runtime()
    with pytest.raises(ValueError):
        evaluate(engine, "INV-005A", amount=amount)
    assert not rows(engine.ledger, "SELECT * FROM staged_payments")
    assert engine.killswitch.token.active


def test_audit_failure_rolls_back_staging(runtime, monkeypatch):
    engine = runtime()

    def fail(*args):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(engine.audit, "record", fail)
    with pytest.raises(sqlite3.OperationalError):
        evaluate(engine, "INV-001")
    assert not rows(engine.ledger, "SELECT * FROM staged_payments")
    assert not rows(engine.ledger, "SELECT * FROM payment_intents")


def test_zero_budget_and_currency_boundary(runtime):
    engine = runtime(cap=0)
    with pytest.raises(ValueError, match="matching its currency"):
        evaluate(engine, "INV-001", currency="EUR")
    assert evaluate(engine, "INV-001").status == Status.REJECT_ENTIRE_INTENT
    assert engine.killswitch.token.active
    assert not rows(engine.ledger, "SELECT * FROM staged_payments")


def test_stage_racing_revocation_from_another_instance(runtime):
    first, second = runtime(), runtime()
    gate = Barrier(2)

    def stage():
        gate.wait(timeout=10)
        try:
            return evaluate(first, "INV-001").status
        except KillSwitchTrippedError:
            return Status.KILL_SWITCH_TRIPPED

    def trip():
        gate.wait(timeout=10)
        with pytest.raises(KillSwitchTrippedError):
            second.killswitch.trigger("manual stop")

    with ThreadPoolExecutor(max_workers=2) as pool:
        staging, stopping = pool.submit(stage), pool.submit(trip)
        outcome = staging.result()
        stopping.result()
    expected = [{"status": "CANCELLED_BY_KILLSWITCH"}] if outcome == Status.STAGE_FOR_APPROVAL else []
    assert rows(first.ledger, "SELECT status FROM staged_payments") == expected
    with pytest.raises(KillSwitchTrippedError):
        evaluate(first, "INV-005A")
    assert verify_chain(first.audit.trace_path(first.run_id))


def test_durable_revocation_survives_trace_io_failure(runtime, monkeypatch):
    engine = runtime()
    evaluate(engine, "INV-001")

    def fail(run_id):
        raise OSError("unavailable trace storage")

    with monkeypatch.context() as patch:
        patch.setattr(engine.audit, "sync_trace", fail)
        with pytest.raises(KillSwitchTrippedError) as stopped:
            engine.killswitch.trigger("manual stop")
        assert isinstance(stopped.value.__cause__, OSError)
    restarted = runtime()
    assert not restarted.killswitch.token.active
    assert rows(engine.ledger, "SELECT status FROM staged_payments") == [{"status": "CANCELLED_BY_KILLSWITCH"}]
    path = restarted.audit.trace_path(restarted.run_id)
    assert json.loads(path.read_bytes().splitlines()[-1])["event_type"] == "KILL_SWITCH_TRIPPED"
    assert verify_chain(path)
