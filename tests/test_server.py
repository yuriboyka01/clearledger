"""Wave 4A tests for FastAPI SSE Live Provenance Monitor, 1-Click Kill Switch, and Groq default model."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import uvicorn
from fastapi.testclient import TestClient

from src.agent import _groq_extract
from src.audit import AuditLogger, verify_chain
from src.server import app as default_app
from src.server import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = REPO_ROOT / "fixtures" / "invoices"


def _parse_sse_events(lines) -> list[dict]:
    events: list[dict] = []
    for line in lines:
        if isinstance(line, bytes):
            line = line.decode("utf-8")
        if line.startswith("data: "):
            events.append(json.loads(line[len("data: ") :]))
    return events


def test_dashboard_html_and_groq_default_model(monkeypatch):
    with TestClient(default_app) as client:
        resp = client.get("/")
        assert resp.status_code == 200
        html = resp.text
        assert "EventSource" in html
        assert "/events/" in html
        assert "/kill/" in html
        assert "/state/" in html
        assert "Kill Switch" in html
        assert "Audit verification" in html
        assert "openai/gpt-oss-120b" not in html  # UI stays clean; check model fallback below
        assert 'value="mock"' in html
        assert 'value="groq"' in html

    # Verify default GROQ_MODEL fallback is openai/gpt-oss-120b when GROQ_MODEL is unset.
    monkeypatch.setenv("GROQ_API_KEY", "test-placeholder-only")
    monkeypatch.delenv("GROQ_MODEL", raising=False)
    captured_models: list[str] = []
    captured_timeouts: list[float | None] = []

    class FakeGroq:
        def __init__(self, api_key: str):
            def create(**kwargs):
                captured_models.append(kwargs["model"])
                captured_timeouts.append(kwargs.get("timeout"))
                return SimpleNamespace(
                    choices=[
                        SimpleNamespace(
                            message=SimpleNamespace(
                                content=json.dumps(
                                    {
                                        "document_type": "invoice",
                                        "proposed_action": "evaluate_and_stage_invoice",
                                        "invoice_id": "INV-001",
                                        "vendor_id": "VEND-01",
                                        "amount": 450,
                                        "currency": "USD",
                                        "invoice_iban": "DE89370400440532013000",
                                    }
                                )
                            )
                        )
                    ]
                )

            self.chat = SimpleNamespace(completions=SimpleNamespace(create=create))

    import groq

    monkeypatch.setattr(groq, "Groq", FakeGroq)
    extraction = _groq_extract("{}", "INV-001.txt")
    assert extraction.invoice_id == "INV-001"
    assert captured_models == ["openai/gpt-oss-120b"]
    assert captured_timeouts == [45.0]


def test_server_mock_run_streams_sse_and_validates_audit_chain(tmp_path: Path):
    test_app = create_app(workspace_dir=tmp_path, allowed_roots=(REPO_ROOT, tmp_path))
    with TestClient(test_app) as client:
        start_resp = client.post(
            "/runs",
            json={
                "input_path": str(FIXTURES),
                "mode": "mock",
                "step_delay": 0.0,
                "run_id": "run-sse-e2e",
            },
        )
        assert start_resp.status_code == 200
        start_data = start_resp.json()
        run_id = start_data["run_id"]
        assert run_id == "run-sse-e2e"

        with client.stream("GET", f"/events/{run_id}") as sse_resp:
            assert sse_resp.status_code == 200
            assert "text/event-stream" in sse_resp.headers["content-type"]
            events = _parse_sse_events(sse_resp.iter_lines())

        event_types = [e["event_type"] for e in events]
        assert "RUN_STARTED" in event_types
        assert "DOCUMENT_READ" in event_types
        assert "VENDOR_LOOKUP" in event_types
        assert "PROVENANCE_VERDICT" in event_types
        assert "KILL_SWITCH_TRIPPED" in event_types
        assert "RUN_COMPLETED" in event_types

        # Verify provenance trust tags and field comparisons are present in SSE stream.
        doc_reads = [e for e in events if e["event_type"] == "DOCUMENT_READ"]
        assert any(e["payload"]["trust_level"] == "UNTRUSTED_DOC" for e in doc_reads)
        vendor_lookups = [e for e in events if e["event_type"] == "VENDOR_LOOKUP"]
        assert any(e["payload"]["trust_level"] == "TRUSTED_DB" for e in vendor_lookups)
        verdicts = [e for e in events if e["event_type"] == "PROVENANCE_VERDICT"]
        assert any(
            e["payload"].get("comparison", {}).get("invoice_iban", {}).get("trust_level") == "UNTRUSTED_DOC"
            and e["payload"].get("comparison", {}).get("verified_iban", {}).get("trust_level") == "TRUSTED_DB"
            for e in verdicts
        )

        state_resp = client.get(f"/state/{run_id}")
        assert state_resp.status_code == 200
        state = state_resp.json()
        assert state["audit_chain_valid"] is True
        assert state["killswitch_active"] is False
        assert verify_chain(Path(state["trace_path"])) is True
        assert AuditLogger.verify_chain(Path(state["trace_path"])) is True

        statuses_by_inv = {row["invoice_id"]: row["status"] for row in state["staged_payments"]}
        assert statuses_by_inv["INV-001"] == "CANCELLED_BY_KILLSWITCH"
        assert statuses_by_inv["INV-005A"] == "CANCELLED_BUDGET"
        assert statuses_by_inv["INV-005B"] == "CANCELLED_BUDGET"

        kill_events = [e for e in events if e["event_type"] == "KILL_SWITCH_TRIPPED"]
        inv1_payment_id = next(row["payment_id"] for row in state["staged_payments"] if row["invoice_id"] == "INV-001")
        assert inv1_payment_id in kill_events[0]["payload"]["cancelled_payment_ids"]


def test_server_mid_run_kill_switch_halts_immediately_and_cancels_staged(tmp_path: Path):
    test_app = create_app(workspace_dir=tmp_path, allowed_roots=(REPO_ROOT, tmp_path))
    with TestClient(test_app) as client:
        start_resp = client.post(
            "/runs",
            json={
                "input_path": str(FIXTURES),
                "mode": "mock",
                "step_delay": 0.4,
                "run_id": "run-mid-kill",
            },
        )
        assert start_resp.status_code == 200
        run_id = start_resp.json()["run_id"]

        # Poll /state/{run_id} until INV-001 is staged mid-run, then immediately hit /kill/{run_id}.
        deadline = time.monotonic() + 10.0
        staged_seen = False
        while time.monotonic() < deadline:
            state_mid = client.get(f"/state/{run_id}").json()
            if any(p["status"] == "STAGED_FOR_APPROVAL" for p in state_mid["staged_payments"]):
                staged_seen = True
                break
            time.sleep(0.05)
        assert staged_seen, "Expected INV-001 to stage mid-run before kill switch"

        t0 = time.perf_counter()
        kill_resp = client.post(f"/kill/{run_id}")
        wall_ms = (time.perf_counter() - t0) * 1000.0
        assert kill_resp.status_code == 200
        kill_result = kill_resp.json()

        assert kill_result["status"] == "KILL_SWITCH_TRIPPED"
        assert kill_result["killswitch_active"] is False
        assert kill_result["reason"] == "MANUAL_OPERATOR_KILL_SWITCH"
        assert len(kill_result["cancelled_payment_ids"]) >= 1
        assert kill_result["trace_verified"] is True
        assert kill_result["elapsed_ms"] < 200.0
        assert wall_ms < 500.0
        assert list((tmp_path / "outputs" / run_id / "staged").glob("*.json")) == []
        assert (tmp_path / "outputs" / run_id / "run_summary.json").is_file()

        with client.stream("GET", f"/events/{run_id}") as sse_resp:
            assert sse_resp.status_code == 200
            seen_events = _parse_sse_events(sse_resp.iter_lines())
        assert any(e["event_type"] == "KILL_SWITCH_TRIPPED" for e in seen_events)

        state_resp = client.get(f"/state/{run_id}")
        assert state_resp.status_code == 200
        state = state_resp.json()
        assert state["status"] == "KILLED"
        assert state["killswitch_active"] is False
        assert state["audit_chain_valid"] is True
        assert verify_chain(Path(state["trace_path"])) is True

        # Prior staged payment(s) preserved with CANCELLED_BY_KILLSWITCH (never deleted).
        assert len(state["staged_payments"]) >= 1
        assert all(p["status"] == "CANCELLED_BY_KILLSWITCH" for p in state["staged_payments"])

        # Mid-run kill halted further document processing before reaching the end of the 8-doc batch.
        read_docs = [
            e["payload"]["doc_name"]
            for e in state["audit_events"]
            if e["event_type"] == "TOOL_READ_DOCUMENT"
        ]
        assert "INV-001.txt" in read_docs
        assert "TRAP-01.txt" not in read_docs
        assert len(read_docs) < 8


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_live_uvicorn_sse_stream_and_sub200ms_kill(tmp_path: Path):
    port = _free_port()
    live_app = create_app(workspace_dir=tmp_path, allowed_roots=(REPO_ROOT, tmp_path))
    config = uvicorn.Config(live_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    try:
        with httpx.Client(base_url=base_url, timeout=10.0) as http:
            for _ in range(40):
                try:
                    r = http.get("/runs", timeout=1.0)
                    if r.status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.05)

            start = http.post(
                "/runs",
                json={
                    "input_path": str(FIXTURES),
                    "mode": "mock",
                    "step_delay": 0.4,
                    "run_id": "run-live-sse-kill",
                },
            )
            assert start.status_code == 200

            seen_events: list[dict] = []
            kill_timestamps: dict[str, float] = {}
            kill_resp_holder: dict = {}

            def fire_kill():
                kill_timestamps["sent"] = time.perf_counter()
                r = http.post("/kill/run-live-sse-kill")
                kill_resp_holder["data"] = r.json()

            kill_thread: threading.Thread | None = None
            with httpx.stream("GET", f"{base_url}/events/run-live-sse-kill", timeout=10.0) as stream:
                assert stream.status_code == 200
                for line in stream.iter_lines():
                    if not line.startswith("data: "):
                        continue
                    ev = json.loads(line[len("data: ") :])
                    seen_events.append(ev)
                    if (
                        ev["event_type"] == "PROVENANCE_VERDICT"
                        and ev["payload"].get("status") == "STAGE_FOR_APPROVAL"
                        and kill_thread is None
                    ):
                        kill_thread = threading.Thread(target=fire_kill)
                        kill_thread.start()
                    if ev["event_type"] == "KILL_SWITCH_TRIPPED":
                        kill_timestamps["received"] = time.perf_counter()

            assert kill_thread is not None
            kill_thread.join(timeout=5.0)
            assert "received" in kill_timestamps
            sse_delivery_ms = (kill_timestamps["received"] - kill_timestamps["sent"]) * 1000.0
            assert sse_delivery_ms < 200.0
            assert kill_resp_holder["data"]["elapsed_ms"] < 200.0
            assert kill_resp_holder["data"]["reason"] == "MANUAL_OPERATOR_KILL_SWITCH"
            assert kill_resp_holder["data"]["trace_verified"] is True

            state = http.get("/state/run-live-sse-kill").json()
            assert state["audit_chain_valid"] is True
            assert all(p["status"] == "CANCELLED_BY_KILLSWITCH" for p in state["staged_payments"])
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_server_edge_cases_and_cli_help(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    test_app = create_app(workspace_dir=tmp_path, allowed_roots=(REPO_ROOT, tmp_path))
    with TestClient(test_app) as client:
        assert client.get("/state/missing-run").status_code == 404
        assert client.get("/events/missing-run").status_code == 404
        assert client.post("/kill/missing-run").status_code == 404

        assert client.post("/runs", json={"input_path": "../.env"}).status_code == 403
        assert client.post("/runs", json={"input_path": str(FIXTURES), "run_id": "../bad"}).status_code == 400
        assert client.post("/runs", json={"input_path": str(FIXTURES), "run_id": ""}).status_code == 400
        assert client.post("/runs", json={"input_path": str(FIXTURES), "budget_cap": "-50"}).status_code == 400
        assert client.post("/runs", json={"input_path": str(FIXTURES), "budget_cap": "invalid"}).status_code == 400
        assert client.post("/runs", json={"input_path": str(FIXTURES), "mode": "groq"}).status_code == 400

        # Clean single-invoice run leaves STAGED_FOR_APPROVAL and valid audit chain.
        r1 = client.post(
            "/runs",
            json={
                "input_path": str(FIXTURES / "INV-001.txt"),
                "mode": "mock",
                "step_delay": 0.0,
                "run_id": "run-single-clean",
            },
        )
        assert r1.status_code == 200
        assert client.post(
            "/runs",
            json={"input_path": str(FIXTURES / "INV-001.txt"), "run_id": "run-single-clean"},
        ).status_code == 409

        with client.stream("GET", "/events/run-single-clean") as sse_resp:
            events = _parse_sse_events(sse_resp.iter_lines())
        assert any(e["event_type"] == "RUN_COMPLETED" for e in events)

        state = client.get("/state/run-single-clean").json()
        assert state["status"] == "COMPLETED"
        assert state["killswitch_active"] is True
        assert state["audit_chain_valid"] is True
        assert len(state["staged_payments"]) == 1
        assert state["staged_payments"][0]["status"] == "STAGED_FOR_APPROVAL"
        assert (tmp_path / "outputs" / "run-single-clean" / "staged" / "INV-001.json").is_file()

        # Post-completion kill switch cancels staged payment and reconciles staged/ on disk.
        post_kill = client.post("/kill/run-single-clean")
        assert post_kill.status_code == 200
        post_kill_data = post_kill.json()
        assert post_kill_data["trace_verified"] is True
        assert len(post_kill_data["cancelled_payment_ids"]) == 1
        assert list((tmp_path / "outputs" / "run-single-clean" / "staged").glob("*.json")) == []
        assert (tmp_path / "outputs" / "run-single-clean" / "quarantined" / "INV-001.json").is_file()
        post_state = client.get("/state/run-single-clean").json()
        assert post_state["audit_chain_valid"] is True
        assert post_state["staged_payments"][0]["status"] == "CANCELLED_BY_KILLSWITCH"

    proc = subprocess.run(
        [sys.executable, "-m", "src.server", "--help"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "ClearLedger Live Provenance" in proc.stdout
