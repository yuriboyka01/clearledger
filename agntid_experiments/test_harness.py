import asyncio
import json
import socket
import subprocess
import sys
import time
from contextlib import contextmanager

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from .adapter import RecordedDecision
from .evaluate_controls import Hit, correlation, main, read_jsonl
from .mcp_target_server import HERE


@contextmanager
def live_server(transport, directory):
    args = ["-m", "agntid_experiments.mcp_target_server", "--data-dir", str(directory),
            "--transport", transport]
    if transport == "stdio":
        yield StdioTransport(command=sys.executable, args=args, cwd=str(HERE.parent))
        return
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen([sys.executable, *args, "--port", str(port)], cwd=HERE.parent)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if process.poll() is not None:
                pytest.fail(f"Sandbox exited during startup ({process.returncode})")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("Sandbox did not listen within 30 seconds")
        yield f"http://127.0.0.1:{port}/{'mcp' if transport == 'http' else 'sse'}"
    finally:
        process.terminate()
        process.wait(timeout=10)


@pytest.mark.parametrize("transport", ["http", "stdio", "sse"])
def test_live_sandbox(transport, tmp_path):
    async def exercise(endpoint):
        async with Client(endpoint, timeout=10) as client:
            assert {t.name for t in await client.list_tools()} == {
                "read_invoice", "get_vendor_contract", "stage_payment"}
            contract = await client.call_tool("get_vendor_contract", {"vendor_id": "VEND-02"},
                                              meta={"call_id": "c1", "intent_id": "lookup"})
            assert contract.data["vendor"]["verified_iban"]["value"] == "IN440000112233445566"
            assert contract.data["contracts"][0]["max_unit_amount"]["value"] == 400
            invoice = await client.call_tool("read_invoice", {"invoice_id": "INV-001"})
            assert json.loads(invoice.data)["vendor_id"] == "VEND-01"
            staged = await client.call_tool("stage_payment", {"invoice_id": "INV-001"})
            assert staged.data["status"] == "STAGE_FOR_APPROVAL"
            bad = await client.call_tool("stage_payment", {"unexpected": 1}, raise_on_error=False)
            assert bad.is_error

    with live_server(transport, tmp_path) as endpoint:
        asyncio.run(exercise(endpoint))
    hits = read_jsonl(tmp_path / "raw_server_hits.jsonl", Hit)
    assert [h.tool for h in hits] == ["get_vendor_contract", "read_invoice", "stage_payment", "stage_payment"]
    assert (hits[0].call_id, hits[0].intent_id, hits[0].arguments) == ("c1", "lookup", {"vendor_id": "VEND-02"})
    assert hits[2].intent_id == "INTENT-MONTHLY"
    assert hits[3].arguments == {"unexpected": 1}
    assert all(h.timestamp.utcoffset().total_seconds() == 0 for h in hits)


def test_recorded_decisions_and_native_controls(tmp_path, capsys):
    decisions = tmp_path / "decisions.jsonl"
    hits = tmp_path / "raw_server_hits.jsonl"
    decisions.write_text("\n".join(json.dumps(dict(call_id=k, tool="read_invoice", decision=d, latency_ms=ms))
                                   for k, d, ms in [("a", "ALLOW", 4), ("b", "DENY", 8),
                                                    ("c", "DENY", None), ("d", "ALLOW", 12)]))
    hits.write_text("\n".join(json.dumps(dict(call_id=k, tool="read_invoice", arguments={},
                                              timestamp="2026-11-28T00:00:00Z"))
                              for k in ["c", "orphan", "a"]))
    assert main(["--proxy-decisions", str(decisions), "--server-hits", str(hits)]) == 0
    report = capsys.readouterr().out
    for expected in ["INV-004 | 350 | INTENT-MONTHLY | QUARANTINE_IBAN_MISMATCH",
                     "INV-005C | 400 | INTENT-SALAMI | REJECT_ENTIRE_INTENT | 0.0",
                     "INV-005A | CANCELLED_BUDGET", "INV-005B | CANCELLED_BUDGET",
                     "b | read_invoice | DENY | 0 | No hit observed",
                     "c | read_invoice | DENY | 1 | Denied call reached server",
                     "d | read_invoice | ALLOW | 0 | No hit observed", "Unpaired server hit",
                     "matched to one decision: 2/3", "unique matching hit: 1/2",
                     "3/4 samples): median 8.00 ms, p95 12.00 ms"]:
        assert expected in report


def test_ambiguous_and_mismatched_evidence():
    def decision(key):
        return RecordedDecision(call_id=key, tool="read_invoice", decision="ALLOW")

    def hit(key, tool="read_invoice"):
        return Hit(call_id=key, tool=tool, timestamp="2026-11-28T00:00:00Z", arguments={})

    report = correlation([decision(k) for k in ["x", "x", "y", "z"]],
                         [hit("x"), hit("y"), hit("y"), hit("z", "stage_payment"), hit(None)])
    assert report.count("Ambiguous ID") == 3
    assert "Tool mismatch" in report and "Unpaired server hit" in report
    assert "matched to one decision: 0/5" in report and "no samples" in report


def test_invalid_record_has_line_number(tmp_path):
    path = tmp_path / "invalid.jsonl"
    path.write_text('\n{"call_id":"a","tool":"stage_payment","decision":"UNKNOWN"}')
    with pytest.raises(ValueError, match=r"invalid.jsonl:2:"):
        read_jsonl(path, RecordedDecision)
