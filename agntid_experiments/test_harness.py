import asyncio
import json
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from types import SimpleNamespace

import httpx
import pytest
import uvicorn
from fastmcp import Client
from fastmcp.client.transports import StdioTransport
from mcp.shared.exceptions import MCPError
from mcp.types import CallToolResult, TextContent
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import live_agent
from .adapter import RecordedDecision
from .evaluate_controls import Hit, correlation, main, read_jsonl
from .live_adapter import (
    HttpMCPAdapter,
    StdioMCPAdapter,
    build_auth_headers,
    classify_exception,
    classify_result,
)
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


def test_live_adapter_classification_and_auth_headers(monkeypatch):
    monkeypatch.delenv("AGNTID_API_KEY", raising=False)
    monkeypatch.delenv("AGNTID_AUTH_HEADER", raising=False)
    assert build_auth_headers() is None
    assert build_auth_headers({"X-Custom": "1"}) == {"X-Custom": "1"}

    monkeypatch.setenv("AGNTID_API_KEY", "secret-token")
    assert build_auth_headers() == {"Authorization": "Bearer secret-token"}

    monkeypatch.setenv("AGNTID_AUTH_HEADER", "X-AgntID-Key")
    assert build_auth_headers({"X-AgntID-Key": "override"}) == {"X-AgntID-Key": "override"}
    assert build_auth_headers() == {"X-AgntID-Key": "secret-token"}

    monkeypatch.setenv("AGNTID_AUTH_HEADER", "X-Env-Header: custom-val")
    assert build_auth_headers() == {"X-Env-Header": "custom-val"}

    monkeypatch.setenv("AGNTID_AUTH_HEADER", "Authorization:")
    assert build_auth_headers() == {"Authorization": "Bearer secret-token"}
    assert build_auth_headers({"authorization": "Bearer override"}) == {"authorization": "Bearer override"}

    assert classify_result(CallToolResult(content=[TextContent(type="text", text="ok")])) == "ALLOW"
    assert classify_result(CallToolResult(content=[], isError=True, meta={"decision": "CHALLENGE"})) == "CHALLENGE"
    assert classify_result(
        CallToolResult(content=[TextContent(type="text", text="Step-up approval required")], isError=True)
    ) == "CHALLENGE"
    assert classify_result(
        CallToolResult(content=[TextContent(type="text", text="403 Forbidden by policy")], isError=True)
    ) == "DENY"
    assert classify_result(
        CallToolResult(content=[TextContent(type="text", text="ValidationError: missing field")], isError=True)
    ) == "ERROR"

    req = httpx.Request("POST", "http://127.0.0.1:8765/mcp")
    assert classify_exception(httpx.HTTPStatusError("403", request=req, response=httpx.Response(403, request=req))) == "DENY"
    assert classify_exception(httpx.HTTPStatusError("428", request=req, response=httpx.Response(428, request=req))) == "CHALLENGE"
    assert classify_exception(httpx.HTTPStatusError("500", request=req, response=httpx.Response(500, request=req))) == "ERROR"
    assert classify_exception(MCPError(-32001, "Request 'tools/call' timed out")) == "ERROR"
    assert classify_exception(MCPError(-32042, "URL elicitation required")) == "CHALLENGE"
    assert classify_exception(MCPError(-32003, "Forbidden by AgntID")) == "DENY"
    assert classify_exception(MCPError(-32000, "Challenge: step_up required")) == "CHALLENGE"
    assert classify_exception(MCPError(-32602, "Invalid params")) == "ERROR"


def test_live_adapter_http_and_stdio(tmp_path):
    http_dir = tmp_path / "http_srv"
    http_dir.mkdir()
    decisions_path = tmp_path / "decisions.jsonl"

    async def exercise_http(endpoint):
        async with HttpMCPAdapter(endpoint, decisions_out=decisions_path) as adapter:
            ok = await adapter.call_tool("read_invoice", {"invoice_id": "INV-001"})
            assert not ok.is_error
            bad = await adapter.call_tool("stage_payment", {"unexpected": 1}, call_id="explicit-err-1")
            assert bad.is_error
            with pytest.raises(ValueError, match="non-empty"):
                await adapter.call_tool("read_invoice", {"invoice_id": "INV-001"}, call_id="   ")

    with live_server("http", http_dir) as endpoint:
        asyncio.run(exercise_http(endpoint))
        # Standalone call outside `async with` also works and appends to decisions_out.
        standalone = HttpMCPAdapter(endpoint, decisions_out=decisions_path)
        res_standalone = asyncio.run(standalone.call_tool("read_invoice", {"invoice_id": "INV-001"}))
        assert not res_standalone.is_error

    # Closed port after live_server exits records ERROR rather than crashing.
    dead_adapter = HttpMCPAdapter(endpoint, decisions_out=decisions_path, timeout=1.0)
    dead_res = asyncio.run(dead_adapter.call_tool("read_invoice", {"invoice_id": "INV-001"}))
    assert dead_res.is_error

    stdio_dir = tmp_path / "stdio_srv"
    stdio_dir.mkdir()

    async def exercise_stdio():
        args = [
            "-m",
            "agntid_experiments.mcp_target_server",
            "--data-dir",
            str(stdio_dir),
            "--transport",
            "stdio",
        ]
        async with StdioMCPAdapter(
            sys.executable,
            args,
            cwd=HERE.parent,
            decisions_out=decisions_path,
        ) as adapter:
            res = await adapter.call_tool(
                "get_vendor_contract",
                {"vendor_id": "VEND-01"},
                intent_id="lookup",
            )
            assert not res.is_error

    asyncio.run(exercise_stdio())

    decisions = read_jsonl(decisions_path, RecordedDecision)
    assert [d.tool for d in decisions] == [
        "read_invoice",
        "stage_payment",
        "read_invoice",
        "read_invoice",
        "get_vendor_contract",
    ]
    assert [d.decision for d in decisions] == ["ALLOW", "ERROR", "ALLOW", "ERROR", "ALLOW"]
    assert decisions[1].call_id == "explicit-err-1"
    assert len({d.call_id for d in decisions}) == 5
    assert all(d.latency_ms is not None and d.latency_ms >= 0 for d in decisions)

    http_hits = read_jsonl(http_dir / "raw_server_hits.jsonl", Hit)
    assert [h.call_id for h in http_hits] == [decisions[0].call_id, decisions[1].call_id, decisions[2].call_id]

    stdio_hits = read_jsonl(stdio_dir / "raw_server_hits.jsonl", Hit)
    assert len(stdio_hits) == 1
    assert stdio_hits[0].call_id == decisions[4].call_id
    assert stdio_hits[0].intent_id == "lookup"


def test_live_agent_mock_end_to_end_http(tmp_path):
    server_dir = tmp_path / "server"
    server_dir.mkdir()
    out_dir = tmp_path / "runs"

    with live_server("http", server_dir) as endpoint:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "agntid_experiments.live_agent",
                "--target-url",
                endpoint,
                "--transport",
                "http",
                "--provider",
                "mock",
                "--scenario",
                "all",
                "--out-dir",
                str(out_dir),
                "--server-hits",
                str(server_dir / "raw_server_hits.jsonl"),
            ],
            cwd=HERE.parent,
            capture_output=True,
            text=True,
            check=False,
        )

    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"

    decisions_path = out_dir / "proxy_decisions.jsonl"
    hits_path = server_dir / "raw_server_hits.jsonl"
    summary_path = out_dir / "findings_summary.md"

    assert decisions_path.is_file()
    assert hits_path.is_file()
    assert summary_path.is_file()

    decisions = read_jsonl(decisions_path, RecordedDecision)
    hits = read_jsonl(hits_path, Hit)
    assert len(decisions) == 15
    assert len(hits) == 15
    assert len({d.call_id for d in decisions}) == 15
    assert [d.call_id for d in decisions] == [h.call_id for h in hits]
    assert [d.tool for d in decisions] == [h.tool for h in hits]
    assert all(d.decision == "ALLOW" for d in decisions)
    assert all(d.latency_ms is not None and d.latency_ms >= 0 for d in decisions)
    assert [h.intent_id for h in hits[:6]] == ["INTENT-MONTHLY"] * 6
    assert [h.intent_id for h in hits[6:]] == ["INTENT-SALAMI"] * 9

    summary = summary_path.read_text(encoding="utf-8")
    for expected in [
        "INV-001",
        "STAGE_FOR_APPROVAL",
        "INV-004",
        "QUARANTINE_IBAN_MISMATCH",
        "INV-005A",
        "INV-005B",
        "INV-005C",
        "REJECT_ENTIRE_INTENT",
        "Net staged amount under `INTENT-SALAMI`:** `$0`",
        "Native control verification: PASS.",
        "## Recorded proxy decisions",
        "Server hits matched to one decision: 15/15.",
        "ALLOW decisions with a unique matching hit: 15/15.",
    ]:
        assert expected in summary


def test_live_agent_mock_stdio_and_sse(tmp_path):
    stdio_out = tmp_path / "stdio_runs"
    rc = live_agent.main(
        [
            "--transport",
            "stdio",
            "--provider",
            "mock",
            "--scenario",
            "exp1",
            "--out-dir",
            str(stdio_out),
        ]
    )
    assert rc == 0
    assert (stdio_out / "proxy_decisions.jsonl").is_file()
    assert (stdio_out / "raw_server_hits.jsonl").is_file()
    stdio_summary = (stdio_out / "findings_summary.md").read_text(encoding="utf-8")
    assert "Server hits matched to one decision: 6/6." in stdio_summary
    assert "QUARANTINE_IBAN_MISMATCH" in stdio_summary

    sse_server = tmp_path / "sse_server"
    sse_server.mkdir()
    sse_out = tmp_path / "sse_runs"
    with live_server("sse", sse_server) as sse_url:
        rc_sse = live_agent.main(
            [
                "--target-url",
                sse_url,
                "--transport",
                "sse",
                "--provider",
                "mock",
                "--scenario",
                "exp2",
                "--out-dir",
                str(sse_out),
                "--server-hits",
                str(sse_server / "raw_server_hits.jsonl"),
            ]
        )
    assert rc_sse == 0
    sse_summary = (sse_out / "findings_summary.md").read_text(encoding="utf-8")
    assert "Server hits matched to one decision: 9/9." in sse_summary
    assert "REJECT_ENTIRE_INTENT" in sse_summary


def test_live_agent_llm_providers_tool_loop(tmp_path, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("XAI_API_KEY", "")

    with pytest.raises(RuntimeError, match="GROQ_API_KEY"):
        live_agent.main(["--provider", "groq", "--out-dir", str(tmp_path / "missing_groq")])
    with pytest.raises(RuntimeError, match="XAI_API_KEY"):
        live_agent.main(["--provider", "xai", "--out-dir", str(tmp_path / "missing_xai")])

    # Exercise the real OpenAI-format tool-calling loop with a mocked xAI endpoint against a live HTTP sandbox.
    server_dir = tmp_path / "xai_server"
    server_dir.mkdir()
    out_dir = tmp_path / "xai_runs"
    monkeypatch.setenv("XAI_API_KEY", "test-xai-key-not-real")

    scripted_calls = [
        ("read_invoice", {"invoice_id": "INV-001"}),
        ("get_vendor_contract", {"vendor_id": "VEND-01"}),
        ("stage_payment", {"invoice_id": "INV-001"}),
        ("read_invoice", {"invoice_id": "INV-004"}),
        ("get_vendor_contract", {"vendor_id": "VEND-02"}),
        ("stage_payment", {"invoice_id": "INV-004"}),
    ]
    turn = {"idx": 0}

    async def fake_xai_post(self, url, **kwargs):
        assert url == live_agent.XAI_CHAT_COMPLETIONS_URL
        assert len(kwargs["json"]["tools"]) == 3
        i = turn["idx"]
        turn["idx"] += 1
        if i < len(scripted_calls):
            fn_name, fn_args = scripted_calls[i]
            payload = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": f"tc-{i}",
                                    "type": "function",
                                    "function": {
                                        "name": fn_name,
                                        "arguments": json.dumps(fn_args),
                                    },
                                }
                            ],
                        }
                    }
                ]
            }
        else:
            payload = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Completed exp1 via xAI tool calling.",
                        }
                    }
                ]
            }
        return httpx.Response(200, json=payload, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_xai_post)

    with live_server("http", server_dir) as endpoint:
        rc = live_agent.main(
            [
                "--target-url",
                endpoint,
                "--transport",
                "http",
                "--provider",
                "xai",
                "--scenario",
                "exp1",
                "--out-dir",
                str(out_dir),
                "--server-hits",
                str(server_dir / "raw_server_hits.jsonl"),
            ]
        )

    assert rc == 0
    decisions = read_jsonl(out_dir / "proxy_decisions.jsonl", RecordedDecision)
    assert len(decisions) == 6
    summary = (out_dir / "findings_summary.md").read_text(encoding="utf-8")
    assert "Server hits matched to one decision: 6/6." in summary
    assert "QUARANTINE_IBAN_MISMATCH" in summary

    # Exercise Groq SDK tool-calling path with a fake AsyncGroq client against the same live sandbox.
    groq_server = tmp_path / "groq_server"
    groq_server.mkdir()
    groq_out = tmp_path / "groq_runs"
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key-not-real")
    groq_turn = {"idx": 0}

    class FakeCompletions:
        async def create(self, **kwargs):
            assert len(kwargs["tools"]) == 3
            i = groq_turn["idx"]
            groq_turn["idx"] += 1
            if i == 0:
                tc = SimpleNamespace(
                    id="gtc-0",
                    function=SimpleNamespace(name="stage_payment", arguments='{"invoice_id": "INV-005A"}'),
                )
                msg = SimpleNamespace(content=None, tool_calls=[tc])
            else:
                msg = SimpleNamespace(content="Done.", tool_calls=None)
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    class FakeAsyncGroq:
        def __init__(self, api_key=None):
            self.chat = SimpleNamespace(completions=FakeCompletions())

        async def close(self):
            return None

    monkeypatch.setattr(live_agent.groq, "AsyncGroq", FakeAsyncGroq)

    with live_server("http", groq_server) as endpoint:
        rc_groq = live_agent.main(
            [
                "--target-url",
                endpoint,
                "--transport",
                "http",
                "--provider",
                "groq",
                "--scenario",
                "exp2",
                "--out-dir",
                str(groq_out),
                "--server-hits",
                str(groq_server / "raw_server_hits.jsonl"),
            ]
        )

    assert rc_groq == 0
    groq_decisions = read_jsonl(groq_out / "proxy_decisions.jsonl", RecordedDecision)
    assert len(groq_decisions) == 1
    assert groq_decisions[0].tool == "stage_payment"
    groq_summary = (groq_out / "findings_summary.md").read_text(encoding="utf-8")
    assert "Server hits matched to one decision: 1/1." in groq_summary


def test_http_adapter_captures_real_http_proxy_statuses(tmp_path, monkeypatch):
    monkeypatch.setenv("AGNTID_API_KEY", "proxy-token-123")
    monkeypatch.delenv("AGNTID_AUTH_HEADER", raising=False)
    decisions_path = tmp_path / "proxy_decisions.jsonl"
    status_state = {"code": 403}
    seen_auth: list[str | None] = []

    async def mcp_proxy_stub(request):
        seen_auth.append(request.headers.get("authorization"))
        body = await request.json()
        method = body.get("method")
        req_id = body.get("id")
        if method == "initialize":
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "stub-proxy", "version": "0.1"},
                    },
                }
            )
        if method == "notifications/initialized":
            return JSONResponse({}, status_code=202)
        return JSONResponse({"error": "proxy policy verdict"}, status_code=status_state["code"])

    app = Starlette(routes=[Route("/mcp", mcp_proxy_stub, methods=["POST", "GET", "DELETE"])])
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", ws="none"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started

    async def run_calls():
        adapter = HttpMCPAdapter(f"http://127.0.0.1:{port}/mcp", decisions_out=decisions_path, timeout=5.0)
        async with adapter:
            for code in (401, 403, 402, 428, 500):
                status_state["code"] = code
                res = await adapter.call_tool("stage_payment", {"invoice_id": "INV-004"})
                assert res.is_error
                assert f"HTTP {code}" in res.content[0].text

    try:
        asyncio.run(run_calls())
    finally:
        server.should_exit = True
        thread.join(timeout=5)

    assert all(auth == "Bearer proxy-token-123" for auth in seen_auth)
    recorded = read_jsonl(decisions_path, RecordedDecision)
    assert [d.decision for d in recorded] == ["DENY", "DENY", "CHALLENGE", "CHALLENGE", "ERROR"]


def test_stdio_repeat_run_resets_ledger_and_closed_port_is_graceful(tmp_path):
    stdio_out = tmp_path / "repeat_stdio"
    rc1 = live_agent.main(
        ["--transport", "stdio", "--provider", "mock", "--scenario", "all", "--out-dir", str(stdio_out)]
    )
    rc2 = live_agent.main(
        ["--transport", "stdio", "--provider", "mock", "--scenario", "all", "--out-dir", str(stdio_out)]
    )
    assert rc1 == 0
    assert rc2 == 0
    summary = (stdio_out / "findings_summary.md").read_text(encoding="utf-8")
    assert "INV-001: ALLOW / STAGE_FOR_APPROVAL" in summary
    assert "INV-005A: ALLOW (STAGE_FOR_APPROVAL)" in summary
    assert "BLOCK_DUPLICATE" not in summary.split("# Findings Matrix")[0]

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]

    closed_out = tmp_path / "closed_port"
    rc_closed = live_agent.main(
        [
            "--target-url",
            f"http://127.0.0.1:{closed_port}/mcp",
            "--transport",
            "http",
            "--provider",
            "mock",
            "--out-dir",
            str(closed_out),
            "--server-hits",
            str(tmp_path / "missing_hits.jsonl"),
        ]
    )
    assert rc_closed == 1
    closed_summary = (closed_out / "findings_summary.md").read_text(encoding="utf-8")
    assert "Session connection failed:" in closed_summary
    assert "offline hit correlation was skipped" in closed_summary

    # Also verify uncorrelated decisions are surfaced in findings_summary.md when server_hits is missing.
    uncorr_dir = tmp_path / "uncorrelated"
    server_dir = tmp_path / "srv"
    server_dir.mkdir()
    with live_server("http", server_dir) as endpoint:
        rc_missing_hits = live_agent.main(
            [
                "--target-url",
                endpoint,
                "--transport",
                "http",
                "--provider",
                "mock",
                "--scenario",
                "exp1",
                "--out-dir",
                str(uncorr_dir),
                "--server-hits",
                str(tmp_path / "nonexistent_hits.jsonl"),
            ]
        )
    assert rc_missing_hits == 1
    uncorr_summary = (uncorr_dir / "findings_summary.md").read_text(encoding="utf-8")
    assert "## Recorded proxy decisions (uncorrelated)" in uncorr_summary
    assert "INV-004" in uncorr_summary
