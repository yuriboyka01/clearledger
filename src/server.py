"""Lightweight FastAPI + SSE Live Provenance Monitor and Kill Switch Control Plane."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import time
from contextlib import asynccontextmanager, closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile
from typing import Any, Literal
from urllib.parse import urlsplit
from uuid import uuid4

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field, ValidationError

from .agent import _run_pipeline_async
from .audit import AuditLogger
from .ledger import budget_cap
from .mcp_server import FORBIDDEN_PATH_TOKENS, ClearLedgerRuntime
from .models import DecisionStatus, KillSwitchTrippedError
from .telemetry import RunTelemetry
from .watcher import MAX_DOCUMENT_BYTES, InboxWatcher, inbox_db_path, valid_inbox_name

REPO_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(REPO_ROOT / ".env")
VALID_RUN_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")
DOCUMENT_OUTCOMES = frozenset({
    "PROVENANCE_VERDICT", "CSV_INTEGRITY_ALERT", "CSV_INTEGRITY_REPORT",
    "DISPUTE_ARITHMETIC_MISMATCH", "RENEWAL_RECOMMENDATION", DecisionStatus.KILL_SWITCH_TRIPPED.value,
})


class StartRunRequest(BaseModel):
    input_path: str = "fixtures/invoices"
    mode: Literal["mock", "groq", "gemini"] = "mock"
    step_delay: float = Field(default=0.8, ge=0.0, le=10.0)
    budget_cap: str | float | None = None
    run_id: str | None = None


class StartInboxRequest(BaseModel):
    mode: Literal["mock", "groq", "gemini"] = "mock"
    step_delay: float = Field(default=0.8, ge=0.0, le=10.0)


@dataclass
class RunRecord:
    run_id: str
    mode: str
    input_path: Path
    step_delay: float
    runtime: ClearLedgerRuntime
    status: str = "RUNNING"
    events: list[dict[str, Any]] = field(default_factory=list)
    subscribers: set[asyncio.Queue[dict[str, Any] | None]] = field(default_factory=set)
    task: asyncio.Task[None] | None = None
    summary: dict[str, Any] | None = None
    error: str | None = None
    closed: bool = False
    kill_emitted: bool = False
    watcher: InboxWatcher | None = None
    current_step: str = "RUN_STARTED"
    telemetry: dict[str, Any] = field(default_factory=lambda: RunTelemetry().snapshot())


def _validate_run_id(run_id: str) -> str:
    if not VALID_RUN_ID_RE.fullmatch(run_id) or PureWindowsPath(run_id + ".jsonl").is_reserved():
        raise HTTPException(status_code=400, detail="Invalid run_id format")
    return run_id


def _resolve_input_path(
    raw_path: str,
    *,
    repo_root: Path,
    workspace_dir: Path,
    allowed_roots: tuple[Path, ...],
) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise HTTPException(status_code=400, detail="Invalid input_path")
    if raw_path.startswith("~") or ".." in Path(raw_path).parts:
        raise HTTPException(status_code=403, detail="PATH_TRAVERSAL_DENIED")
    lowered = raw_path.lower().replace("\\", "/")
    if any(token in lowered.split("/") or lowered.endswith(token) for token in FORBIDDEN_PATH_TOKENS):
        raise HTTPException(status_code=403, detail="FORBIDDEN_SECRET_PATH")

    candidate = Path(raw_path)
    if not candidate.is_absolute():
        repo_candidate = (repo_root / candidate).resolve()
        ws_candidate = (workspace_dir / candidate).resolve()
        resolved = repo_candidate if repo_candidate.exists() else ws_candidate
    else:
        resolved = candidate.resolve()

    if not any(resolved == root or root in resolved.parents for root in allowed_roots):
        raise HTTPException(status_code=403, detail="PATH_OUTSIDE_ALLOWED_ROOTS")
    if resolved.name.startswith("."):
        raise HTTPException(status_code=403, detail="HIDDEN_FILE_DENIED")
    if not resolved.exists():
        raise HTTPException(status_code=404, detail=f"Input path not found: {raw_path}")
    return resolved


def _emit_to_run(run: RunRecord, event_type: str, payload: dict[str, Any]) -> None:
    if run.closed:
        return
    if event_type == DecisionStatus.KILL_SWITCH_TRIPPED.value:
        if run.kill_emitted:
            return
        run.kill_emitted = True
    if "tokens_used" in payload:
        run.telemetry = {key: payload[key] for key in run.telemetry}
    if event_type != "LLM_USAGE":
        run.current_step = payload["tool"] if event_type == "TOOL_CALL" else event_type
    event = {
        "seq": len(run.events),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "run_id": run.run_id,
        "event_type": event_type,
        "current_step": run.current_step,
        **run.telemetry,
        "payload": {**payload, **run.telemetry},
    }
    run.events.append(event)
    for queue in list(run.subscribers):
        queue.put_nowait(event)


def _close_run_stream(run: RunRecord) -> None:
    if run.closed:
        return
    run.closed = True
    for queue in list(run.subscribers):
        queue.put_nowait(None)


def _query_run_state(run: RunRecord) -> dict[str, Any]:
    with closing(run.runtime.ledger.connect()) as db:
        payment_intents = [
            dict(row)
            for row in db.execute(
                "SELECT * FROM payment_intents WHERE run_id = ? ORDER BY rowid",
                (run.run_id,),
            ).fetchall()
        ]
        staged_payments = [
            dict(row)
            for row in db.execute(
                "SELECT sp.* FROM staged_payments sp "
                "JOIN payment_intents pi ON sp.intent_id = pi.intent_id "
                "WHERE pi.run_id = ? ORDER BY sp.rowid",
                (run.run_id,),
            ).fetchall()
        ]
        audit_events = [
            {
                "seq": row["seq"],
                "timestamp": row["timestamp"],
                "run_id": row["run_id"],
                "event_type": row["event_type"],
                "payload": json.loads(row["payload_json"]),
                "prev_hash": row["prev_hash"],
                "event_hash": row["event_hash"],
            }
            for row in db.execute(
                "SELECT * FROM audit_events WHERE run_id = ? ORDER BY seq",
                (run.run_id,),
            ).fetchall()
        ]

    trace_path = run.runtime.audit.trace_path(run.run_id)
    expected_head = audit_events[-1]["event_hash"] if audit_events and run.status != "RUNNING" else None
    audit_chain_valid = AuditLogger.verify_chain(trace_path, expected_head=expected_head)

    documents: list[dict[str, Any]]
    if run.summary is not None:
        documents = list(run.summary.get("documents", []))
    else:
        documents = [
            {
                "file": ev["payload"].get("doc_name") or ev["payload"].get("source_name"),
                "outcome": ev["payload"].get("outcome", ev["payload"].get("status")),
                "detail": ev["payload"].get("reason", ev["payload"].get("status")),
                "payment_id": ev["payload"].get("payment_id"),
                "cancelled_payment_ids": ev["payload"].get("cancelled_payment_ids", []),
            }
            for ev in run.events
            if ev["event_type"] in DOCUMENT_OUTCOMES
        ]

    return {
        "run_id": run.run_id,
        "status": run.status,
        "mode": run.mode,
        "step_delay": run.step_delay,
        "killswitch_active": run.runtime.killswitch.token.active,
        "killswitch_reason": run.runtime.killswitch.token.revoked_reason,
        "audit_chain_valid": audit_chain_valid,
        "trace_path": str(trace_path),
        "payment_intents": payment_intents,
        "staged_payments": staged_payments,
        "audit_events": audit_events,
        "documents": documents,
        "error": run.error,
        "watching": run.watcher is not None,
        "current_step": run.current_step,
        **run.telemetry,
    }


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>ClearLedger // Live Provenance &amp; Kill Switch Control Plane</title>
<style>
  :root {
    --bg: #050811;
    --glass: rgba(15, 23, 42, 0.72);
    --glass-strong: rgba(15, 23, 42, 0.9);
    --border: rgba(148, 163, 184, 0.18);
    --text: #e2e8f0;
    --muted: #94a3b8;
    --cyan: #38bdf8;
    --emerald: #10b981;
    --amber: #f59e0b;
    --orange: #f97316;
    --rose: #f43f5e;
    --red: #ef4444;
    --red-deep: #991b1b;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    background:
      radial-gradient(circle at 15% 10%, rgba(56, 189, 248, 0.12), transparent 38%),
      radial-gradient(circle at 85% 12%, rgba(239, 68, 68, 0.10), transparent 36%),
      radial-gradient(circle at 50% 90%, rgba(16, 185, 129, 0.07), transparent 40%),
      var(--bg);
    color: var(--text);
    font-family: var(--sans);
    padding: 18px 22px 28px;
  }
  .glass {
    background: var(--glass);
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
    border: 1px solid var(--border);
    border-radius: 14px;
    box-shadow: 0 10px 35px rgba(0, 0, 0, 0.42);
  }
  .topbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding: 16px 20px;
    margin-bottom: 16px;
  }
  .brand {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .brand h1 {
    margin: 0;
    font-size: 1.15rem;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #f8fafc;
  }
  .brand span {
    font-family: var(--mono);
    font-size: 0.76rem;
    color: var(--muted);
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .field label {
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
    font-family: var(--mono);
  }
  input, select {
    background: rgba(2, 6, 23, 0.8);
    color: var(--text);
    border: 1px solid rgba(148, 163, 184, 0.25);
    border-radius: 8px;
    padding: 7px 10px;
    font-family: var(--mono);
    font-size: 0.82rem;
    outline: none;
  }
  input:focus, select:focus {
    border-color: var(--cyan);
  }
  .btn {
    border: none;
    border-radius: 10px;
    padding: 10px 16px;
    font-weight: 700;
    font-size: 0.82rem;
    letter-spacing: 0.04em;
    cursor: pointer;
    transition: transform 0.12s ease, box-shadow 0.15s ease, opacity 0.15s ease;
    text-transform: uppercase;
  }
  .btn:active { transform: scale(0.98); }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn-start {
    background: linear-gradient(135deg, #0284c7, #0ea5e9);
    color: #f8fafc;
    box-shadow: 0 0 18px rgba(14, 165, 233, 0.28);
  }
  .btn-kill {
    background: linear-gradient(135deg, #b91c1c, #ef4444);
    color: #fff;
    border: 1px solid rgba(254, 202, 202, 0.45);
    box-shadow: 0 0 24px rgba(239, 68, 68, 0.45);
    padding: 11px 20px;
  }
  .btn-kill.armed {
    animation: pulse-red 1.3s infinite;
  }
  @keyframes pulse-red {
    0%, 100% { box-shadow: 0 0 16px rgba(239, 68, 68, 0.45); }
    50% { box-shadow: 0 0 32px rgba(239, 68, 68, 0.85); }
  }
  .status-strip {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 11px 18px;
    margin-bottom: 16px;
    font-family: var(--mono);
    font-size: 0.8rem;
  }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-family: var(--mono);
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    border: 1px solid transparent;
  }
  .pill-idle { background: rgba(148, 163, 184, 0.14); color: #cbd5e1; border-color: rgba(148, 163, 184, 0.25); }
  .pill-running { background: rgba(56, 189, 248, 0.15); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.4); }
  .pill-ok { background: rgba(16, 185, 129, 0.16); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.45); }
  .pill-warn { background: rgba(245, 158, 11, 0.16); color: #fcd34d; border-color: rgba(245, 158, 11, 0.45); }
  .pill-orange { background: rgba(249, 115, 22, 0.16); color: #fdba74; border-color: rgba(249, 115, 22, 0.45); }
  .pill-bad { background: rgba(239, 68, 68, 0.20); color: #fca5a5; border-color: rgba(239, 68, 68, 0.55); }
  .grid {
    display: grid;
    grid-template-columns: 1.15fr 0.85fr;
    gap: 16px;
    align-items: start;
  }
  @media (max-width: 1080px) {
    .grid { grid-template-columns: 1fr; }
  }
  .panel {
    padding: 16px 18px;
  }
  .panel-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 12px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }
  .panel-header h2 {
    margin: 0;
    font-size: 0.92rem;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: #f1f5f9;
  }
  .feed {
    display: flex;
    flex-direction: column;
    gap: 12px;
    max-height: 70vh;
    overflow-y: auto;
    padding-right: 4px;
  }
  .doc-card {
    background: rgba(2, 6, 23, 0.65);
    border: 1px solid rgba(148, 163, 184, 0.2);
    border-radius: 12px;
    padding: 13px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .doc-card.killed {
    border-color: rgba(239, 68, 68, 0.7);
    background: rgba(69, 10, 10, 0.45);
  }
  .doc-head {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
  }
  .doc-title {
    font-family: var(--mono);
    font-weight: 700;
    font-size: 0.88rem;
    color: #f8fafc;
  }
  .trust-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    font-family: var(--mono);
    font-size: 0.74rem;
  }
  .tag-untrusted {
    background: rgba(245, 158, 11, 0.14);
    color: #fbbf24;
    border: 1px solid rgba(245, 158, 11, 0.35);
    padding: 2px 7px;
    border-radius: 6px;
  }
  .tag-trusted {
    background: rgba(56, 189, 248, 0.14);
    color: #38bdf8;
    border: 1px solid rgba(56, 189, 248, 0.35);
    padding: 2px 7px;
    border-radius: 6px;
  }
  .tag-policy {
    background: rgba(168, 85, 247, 0.15);
    color: #d8b4fe;
    border: 1px solid rgba(168, 85, 247, 0.35);
    padding: 2px 7px;
    border-radius: 6px;
  }
  .cmp-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
    font-family: var(--mono);
    font-size: 0.76rem;
  }
  .cmp-box {
    background: rgba(15, 23, 42, 0.75);
    border: 1px solid rgba(148, 163, 184, 0.15);
    border-radius: 8px;
    padding: 8px 10px;
  }
  .cmp-label {
    color: var(--muted);
    font-size: 0.68rem;
    margin-bottom: 3px;
  }
  .cmp-val {
    color: #f8fafc;
    word-break: break-all;
  }
  .budget-wrap {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-family: var(--mono);
    font-size: 0.74rem;
  }
  .budget-bar-bg {
    width: 100%;
    height: 8px;
    background: rgba(148, 163, 184, 0.16);
    border-radius: 999px;
    overflow: hidden;
  }
  .budget-bar-fill {
    height: 100%;
    background: linear-gradient(90deg, #0ea5e9, #10b981);
    transition: width 0.25s ease;
  }
  .budget-bar-fill.breach {
    background: linear-gradient(90deg, #dc2626, #f43f5e);
  }
  .table-wrap {
    overflow-x: auto;
    margin-top: 8px;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--mono);
    font-size: 0.74rem;
  }
  th, td {
    text-align: left;
    padding: 8px 7px;
    border-bottom: 1px solid rgba(148, 163, 184, 0.14);
    vertical-align: top;
  }
  th {
    color: var(--muted);
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .audit-list {
    margin-top: 12px;
    max-height: 220px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-family: var(--mono);
    font-size: 0.73rem;
  }
  .audit-row {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    padding: 6px 8px;
    border-radius: 7px;
    background: rgba(2, 6, 23, 0.55);
    border: 1px solid rgba(148, 163, 184, 0.12);
  }
  .muted { color: var(--muted); }
  .run-metrics {
    display: flex;
    flex-wrap: wrap;
    gap: 9px 20px;
    width: 100%;
    color: var(--muted);
    font: 0.78rem var(--mono);
  }
  .run-metrics strong { color: var(--text); }
  .inbox-panel {
    display: flex;
    flex-wrap: wrap;
    gap: 12px 20px;
    align-items: center;
    justify-content: space-between;
    padding: 14px 18px;
    margin-bottom: 16px;
  }
  .inbox-panel.dragging { border-color: var(--cyan); background: rgba(14, 116, 144, 0.16); }
  .inbox-panel h2 { margin: 0 0 4px; font-size: 0.94rem; }
  .inbox-panel small { color: var(--muted); }
  .inbox-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .inbox-actions input { max-width: 100%; }
</style>
</head>
<body>
  <header class="glass topbar">
    <div class="brand">
      <h1>ClearLedger // Autonomous Provenance Control Plane</h1>
      <span>Quarantined Extractor &bull; Provenance Policy Engine &bull; Hash-Chained Audit &amp; 1-Click Kill Switch</span>
    </div>
    <div class="controls">
      <div class="field">
        <label for="inputPath">Input Folder</label>
        <input id="inputPath" type="text" value="fixtures/invoices" size="18" />
      </div>
      <div class="field">
        <label for="modeSelect">Mode</label>
        <select id="modeSelect">
          <option value="mock" selected>mock</option>
          <option value="groq">groq</option>
          <option value="gemini">gemini</option>
        </select>
      </div>
      <div class="field">
        <label for="stepDelay">Step Delay (s)</label>
        <input id="stepDelay" type="number" min="0" max="5" step="0.1" value="0.8" style="width: 78px;" />
      </div>
      <button id="startBtn" class="btn btn-start" onclick="startRun()">Start Unattended Run</button>
      <button id="killBtn" class="btn btn-kill" onclick="tripKillSwitch()" disabled>Kill Switch &mdash; Halt &amp; Revoke</button>
    </div>
    <div class="run-metrics">
      <span>Current step <strong id="currentStep">Idle</strong></span>
      <span>Tokens <strong id="tokensUsed">0</strong></span>
      <span>Estimated cost <strong id="estimatedCost">$0.0000</strong></span>
    </div>
  </header>

  <section class="glass status-strip">
    <div>
      RUN_ID: <strong id="runIdLabel">none</strong> &nbsp;|&nbsp;
      STATUS: <span id="runStatusBadge" class="pill pill-idle">IDLE</span> &nbsp;|&nbsp;
      CAPABILITY TOKEN: <span id="tokenBadge" class="pill pill-idle">N/A</span>
    </div>
    <div>
      AUDIT CHAIN VALID: <span id="auditChainBadge" class="pill pill-idle">PENDING</span>
      <span id="killLatency" class="muted" style="margin-left: 10px;"></span>
    </div>
  </section>

  <section class="glass inbox-panel" id="inboxPanel" aria-labelledby="inboxTitle">
    <div>
      <h2 id="inboxTitle">Drop or upload a document to the live inbox</h2>
      <small id="inboxStatus" role="status">Accepts TXT, JSON, CSV, HTML, and EML files up to 10 MB.</small>
    </div>
    <div class="inbox-actions">
      <button id="watchBtn" class="btn btn-start" type="button">Watch inbox</button>
      <input id="inboxFile" type="file" aria-label="Upload document to the live inbox"
        accept=".txt,.json,.csv,.html,.eml" />
    </div>
  </section>

  <main class="grid">
    <section class="glass panel">
      <div class="panel-header">
        <h2>Live Streaming Provenance Feed (SSE)</h2>
        <span id="feedCount" class="muted" style="font-family: var(--mono); font-size: 0.76rem;">0 events</span>
      </div>
      <div id="feed" class="feed">
        <div class="muted" data-placeholder="1" style="font-family: var(--mono); font-size: 0.8rem;">
          Click <strong>Start Unattended Run</strong> to stream [UNTRUSTED_DOC] reads, [TRUSTED_DB] lookups, field-level provenance comparisons, and deterministic verdicts.
        </div>
      </div>
    </section>

    <section class="glass panel">
      <div class="panel-header">
        <h2>Live Ledger &amp; Audit Verification</h2>
        <span id="ledgerMeta" class="muted" style="font-family: var(--mono); font-size: 0.76rem;">0 rows</span>
      </div>
      <div id="intentsSummary" class="trust-row" style="margin-bottom: 10px;"></div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Invoice</th>
              <th>Vendor</th>
              <th>Amount</th>
              <th>Destination IBAN</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody id="ledgerBody">
            <tr><td colspan="5" class="muted">No staged_payments recorded yet.</td></tr>
          </tbody>
        </table>
      </div>
      <div class="panel-header" style="margin-top: 16px;">
        <h2>Hash-Chained Audit Trail</h2>
        <span id="auditCount" class="muted" style="font-family: var(--mono); font-size: 0.76rem;">0 events</span>
      </div>
      <div id="auditList" class="audit-list">
        <div class="muted">Awaiting audit_events...</div>
      </div>
    </section>
  </main>

<script>
let activeRunId = null;
let eventSource = null;
let stateTimer = null;
let docCards = {};
let eventCounter = 0;
let inboxRunId = null;

function renderRunMetrics(state) {
  document.getElementById("currentStep").textContent = (state.current_step || "Idle").replaceAll("_", " ");
  const tokens = document.getElementById("tokensUsed");
  tokens.textContent = Number(state.tokens_used || 0).toLocaleString();
  tokens.title = Number(state.prompt_tokens || 0) + " input / " + Number(state.completion_tokens || 0) + " output";
  const cost = state.estimated_cost_usd;
  const decimals = cost > 0 && cost < 0.0001 ? 8 : 4;
  document.getElementById("estimatedCost").textContent =
    cost === null ? "Unavailable" : "$" + Number(cost || 0).toFixed(decimals);
}

function esc(v) {
  if (v === null || v === undefined) return "";
  return String(v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function verdictPillClass(status) {
  if (status === "STAGE_FOR_APPROVAL" || status === "APPROVED") return "pill-ok";
  if (status === "BLOCK_DUPLICATE" || status === "QUARANTINED_NON_INVOICE") return "pill-warn";
  if (status === "DRAFT_DISPUTE") return "pill-orange";
  if (status === "QUARANTINE_IBAN_MISMATCH" || status === "REJECT_ENTIRE_INTENT" ||
      status === "KILL_SWITCH_TRIPPED" || status === "CANCELLED_BY_KILLSWITCH" ||
      status === "CANCELLED_BUDGET" || status === "REJECTED_FAIL_CLOSED") return "pill-bad";
  return "pill-idle";
}

function ensureDocCard(docName) {
  const feed = document.getElementById("feed");
  if (!docCards[docName]) {
    const placeholder = feed.querySelector('[data-placeholder="1"]');
    if (placeholder) placeholder.remove();
    const card = document.createElement("div");
    card.className = "doc-card";
    card.dataset.doc = docName;
    card.innerHTML = `
      <div class="doc-head">
        <span class="doc-title">${esc(docName)}</span>
        <span class="pill pill-running" data-role="verdict">PROCESSING</span>
      </div>
      <div class="trust-row" data-role="steps"></div>
      <div class="cmp-grid" data-role="comparison"></div>
      <div class="budget-wrap" data-role="budget"></div>
      <div class="muted" style="font-family: var(--mono); font-size: 0.74rem;" data-role="reason"></div>
    `;
    feed.appendChild(card);
    docCards[docName] = card;
  }
  return docCards[docName];
}

function handleSseEvent(ev) {
  eventCounter += 1;
  document.getElementById("feedCount").textContent = `${eventCounter} events`;
  const type = ev.event_type;
  const p = ev.payload || {};
  renderRunMetrics(ev);

  if (type === "TOOL_CALL" && p.doc_name) {
    const steps = ensureDocCard(p.doc_name).querySelector('[data-role="steps"]');
    const tool = document.createElement("span");
    tool.className = "tag-policy";
    tool.textContent = p.tool;
    steps.appendChild(tool);
  } else if (type === "DOCUMENT_READ") {
    const card = ensureDocCard(p.doc_name || "unknown");
    const steps = card.querySelector('[data-role="steps"]');
    steps.innerHTML += `<span class="tag-untrusted">[UNTRUSTED_DOC] Read ${esc(p.source_doc_id || p.doc_name)}</span>`;
  } else if (type === "DOC_EXTRACTED") {
    const card = ensureDocCard(p.doc_name || "unknown");
    const cmp = card.querySelector('[data-role="comparison"]');
    cmp.innerHTML = `
      <div class="cmp-box">
        <div class="cmp-label">Invoice IBAN [UNTRUSTED_DOC]</div>
        <div class="cmp-val">${esc(p.invoice_iban || "N/A")}</div>
      </div>
      <div class="cmp-box">
        <div class="cmp-label">Invoice Amount [UNTRUSTED_DOC]</div>
        <div class="cmp-val">${esc(p.amount ?? "N/A")} ${esc(p.currency || "")}</div>
      </div>
    `;
  } else if (type === "VENDOR_LOOKUP") {
    const card = ensureDocCard(p.doc_name || "unknown");
    const steps = card.querySelector('[data-role="steps"]');
    const vName = p.vendor && p.vendor.name ? p.vendor.name.value : p.vendor_id;
    steps.innerHTML += `<span class="tag-trusted">[TRUSTED_DB] Vendor ${esc(vName)} (${p.found ? "ACTIVE" : "NOT FOUND"})</span>`;
  } else if (["CSV_INTEGRITY_ALERT", "CSV_INTEGRITY_REPORT", "DISPUTE_ARITHMETIC_MISMATCH",
              "RENEWAL_RECOMMENDATION"].includes(type)) {
    const card = ensureDocCard(p.source_name || "unknown");
    const badge = card.querySelector('[data-role="verdict"]');
    badge.textContent = type.replaceAll("_", " ");
    badge.className = "pill " + (type === "CSV_INTEGRITY_REPORT" ? "pill-ok" : "pill-warn");
    const comparison = card.querySelector('[data-role="comparison"]');
    if (type === "RENEWAL_RECOMMENDATION") {
      comparison.textContent = p.current_plan + " → " + p.recommended_plan + " · Human approval required";
    } else if (type === "DISPUTE_ARITHMETIC_MISMATCH") {
      comparison.textContent = "Expected " + p.expected_total + " · Stated " + p.stated_total;
    } else {
      comparison.textContent = (p.anomalies || []).length + " anomalies · " + p.valid_rows + " valid rows";
    }
  } else if (type === "PROVENANCE_VERDICT") {
    const card = ensureDocCard(p.doc_name || "unknown");
    const badge = card.querySelector('[data-role="verdict"]');
    badge.className = `pill ${verdictPillClass(p.status)}`;
    badge.textContent = p.status || "UNKNOWN";
    card.querySelector('[data-role="reason"]').textContent = p.reason || "";

    const cmpData = p.comparison;
    if (cmpData) {
      const docIban = cmpData.invoice_iban ? cmpData.invoice_iban.value : "N/A";
      const dbIban = cmpData.verified_iban ? cmpData.verified_iban.value : "NOT FOUND";
      const docAmt = cmpData.amount ? cmpData.amount.value : "N/A";
      const dbCeil = cmpData.contract_max_unit_amount ? cmpData.contract_max_unit_amount.value : "N/A";
      const ibanColor = cmpData.iban_match === true ? "#6ee7b7" : (cmpData.iban_match === false ? "#fca5a5" : "#e2e8f0");
      const ceilColor = cmpData.within_contract_ceiling === true ? "#6ee7b7" : (cmpData.within_contract_ceiling === false ? "#fca5a5" : "#e2e8f0");
      card.querySelector('[data-role="comparison"]').innerHTML = `
        <div class="cmp-box">
          <div class="cmp-label">Invoice IBAN [UNTRUSTED_DOC] vs Vendor Master [TRUSTED_DB]</div>
          <div class="cmp-val" style="color:${ibanColor};">${esc(docIban)} &harr; ${esc(dbIban)}</div>
        </div>
        <div class="cmp-box">
          <div class="cmp-label">Amount [UNTRUSTED_DOC] vs Contract Ceiling [TRUSTED_DB]</div>
          <div class="cmp-val" style="color:${ceilColor};">${esc(docAmt)} / max ${esc(dbCeil)}</div>
        </div>
      `;
      if (cmpData.intent_budget) {
        const b = cmpData.intent_budget;
        const cap = Number(b.task_budget_cap) || 1;
        const res = Number(b.total_reserved) || 0;
        const breach = b.status === "REJECTED_BUDGET" || p.status === "REJECT_ENTIRE_INTENT";
        const pct = breach ? 100 : Math.min(100, Math.round((res / cap) * 100));
        card.querySelector('[data-role="budget"]').innerHTML = `
          <div style="display:flex;justify-content:space-between;">
            <span>Intent Budget (${esc(b.intent_id)}) [${esc(b.status)}]</span>
            <span>${res.toFixed(2)} / ${cap.toFixed(2)}</span>
          </div>
          <div class="budget-bar-bg">
            <div class="budget-bar-fill ${breach ? "breach" : ""}" style="width:${pct}%"></div>
          </div>
        `;
      }
    }
    refreshState();
  } else if (type === "KILL_SWITCH_TRIPPED") {
    const feed = document.getElementById("feed");
    const placeholder = feed.querySelector('[data-placeholder="1"]');
    if (placeholder) placeholder.remove();
    if (p.doc_name && docCards[p.doc_name]) {
      const targetCard = docCards[p.doc_name];
      const badge = targetCard.querySelector('[data-role="verdict"]');
      badge.className = "pill pill-bad";
      badge.textContent = "KILL_SWITCH_TRIPPED";
      targetCard.querySelector('[data-role="reason"]').textContent = p.reason || "";
    }
    for (const card of Object.values(docCards)) {
      const badge = card.querySelector('[data-role="verdict"]');
      if (badge && badge.textContent === "PROCESSING") {
        badge.className = "pill pill-bad";
        badge.textContent = "HALTED";
      }
    }
    const alertCard = document.createElement("div");
    alertCard.className = "doc-card killed";
    const cancelledCount = Array.isArray(p.cancelled_payment_ids) ? p.cancelled_payment_ids.length : 0;
    alertCard.innerHTML = `
      <div class="doc-head">
        <span class="doc-title">KILL SWITCH TRIPPED // ${esc(p.doc_name || "SYSTEM")}</span>
        <span class="pill pill-bad">KILL_SWITCH_TRIPPED</span>
      </div>
      <div class="trust-row">
        <span class="tag-policy">[SYSTEM_POLICY] Capability Token Revoked</span>
        ${cancelledCount ? `<span class="tag-policy">${cancelledCount} staged payment(s) marked CANCELLED_BY_KILLSWITCH</span>` : ""}
      </div>
      <div style="font-family:var(--mono); font-size:0.78rem; color:#fecaca;">Reason: ${esc(p.reason)}</div>
    `;
    feed.appendChild(alertCard);
    refreshState();
  } else if (type === "RUN_ERROR") {
    const feed = document.getElementById("feed");
    const errCard = document.createElement("div");
    errCard.className = "doc-card killed";
    errCard.innerHTML = `
      <div class="doc-head">
        <span class="doc-title">RUN ERROR</span>
        <span class="pill pill-bad">ERROR</span>
      </div>
      <div style="font-family:var(--mono); font-size:0.78rem; color:#fecaca;">${esc(p.error || "Unknown error")}</div>
    `;
    feed.appendChild(errCard);
    stopPolling();
    refreshState();
  } else if (type === "RUN_COMPLETED") {
    stopPolling();
    refreshState();
  }
  const feedEl = document.getElementById("feed");
  feedEl.scrollTop = feedEl.scrollHeight;
}

async function startRun() {
  const inputPath = document.getElementById("inputPath").value.trim() || "fixtures/invoices";
  const mode = document.getElementById("modeSelect").value;
  const stepDelay = parseFloat(document.getElementById("stepDelay").value || "0.8");

  const resp = await fetch("/runs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ input_path: inputPath, mode, step_delay: stepDelay }),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ detail: resp.statusText }));
    const msg = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail || resp.statusText);
    alert("Failed to start run: " + msg);
    return;
  }
  attachRun(await resp.json());
}

function attachRun(data) {
  if (activeRunId === data.run_id) return;
  if (eventSource) { eventSource.close(); eventSource = null; }
  stopPolling();
  docCards = Object.create(null);
  eventCounter = 0;
  document.getElementById("feed").innerHTML = "";
  document.getElementById("feedCount").textContent = "0 events";
  document.getElementById("killLatency").textContent = "";
  renderRunMetrics({});
  activeRunId = data.run_id;
  document.getElementById("runIdLabel").textContent = activeRunId;
  document.getElementById("runStatusBadge").textContent = "RUNNING";
  document.getElementById("runStatusBadge").className = "pill pill-running";
  document.getElementById("tokenBadge").textContent = "ACTIVE";
  document.getElementById("tokenBadge").className = "pill pill-ok";
  document.getElementById("auditChainBadge").textContent = "PENDING";
  document.getElementById("auditChainBadge").className = "pill pill-idle";
  const killBtn = document.getElementById("killBtn");
  killBtn.disabled = false;
  killBtn.classList.add("armed");

  eventSource = new EventSource(`/events/${encodeURIComponent(activeRunId)}`);
  eventSource.onmessage = (msg) => {
    try {
      handleSseEvent(JSON.parse(msg.data));
    } catch (e) {
      console.error("SSE parse error", e);
    }
  };
  const stream = eventSource;
  stream.onerror = async () => {
    const status = await refreshState();
    if (status && status !== "RUNNING") stream.close();
  };

  stateTimer = setInterval(refreshState, 500);
  refreshState();
}

function attachInbox(data, message) {
  inboxRunId = data.run_id;
  document.getElementById("modeSelect").value = data.mode;
  document.getElementById("watchBtn").textContent = "View inbox run";
  document.getElementById("inboxStatus").textContent = message;
  attachRun(data);
}

async function watchInbox() {
  const mode = document.getElementById("modeSelect").value;
  const stepDelay = Number(document.getElementById("stepDelay").value || "0.8");
  const resp = await fetch("/inbox/watch", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode, step_delay: stepDelay }),
  });
  const data = await resp.json();
  if (resp.ok) {
    attachInbox(data, data.status === "RUNNING" ? "Watching for documents." : "The inbox watcher has stopped.");
  } else {
    document.getElementById("inboxStatus").textContent = String(data.detail || "Could not start watcher.");
  }
}

async function uploadDocument(file) {
  if (!file) return;
  const input = document.getElementById("inboxFile");
  const status = document.getElementById("inboxStatus");
  input.disabled = true;
  try {
    const form = new FormData();
    form.append("file", file);
    const query = new URLSearchParams({
      mode: document.getElementById("modeSelect").value,
      step_delay: document.getElementById("stepDelay").value || "0.8",
    });
    status.textContent = "Uploading " + file.name + "…";
    const resp = await fetch("/inbox/drop?" + query, { method: "POST", body: form });
    const data = await resp.json();
    if (!resp.ok) {
      status.textContent = String(data.detail || "Upload failed.");
    } else {
      attachInbox(data, data.duplicate ? "Already recorded: " + file.name : "Queued: " + data.filename);
    }
  } catch {
    status.textContent = "Upload failed. Check the connection and try again.";
  } finally {
    input.disabled = false;
    input.value = "";
  }
}

async function tripKillSwitch() {
  if (!activeRunId) return;
  const killBtn = document.getElementById("killBtn");
  killBtn.disabled = true;
  killBtn.classList.remove("armed");
  const resp = await fetch(`/kill/${encodeURIComponent(activeRunId)}`, { method: "POST" });
  if (resp.ok) {
    const data = await resp.json();
    document.getElementById("killLatency").textContent = `Tripped in ${data.elapsed_ms} ms`;
  }
  refreshState();
}

function stopPolling() {
  if (stateTimer) { clearInterval(stateTimer); stateTimer = null; }
  const killBtn = document.getElementById("killBtn");
  killBtn.classList.remove("armed");
}

async function refreshState() {
  if (!activeRunId) return;
  const requestedRun = activeRunId;
  const resp = await fetch(`/state/${encodeURIComponent(activeRunId)}`);
  if (!resp.ok) return;
  const s = await resp.json();
  if (requestedRun !== activeRunId) return;
  renderRunMetrics(s);

  const statusBadge = document.getElementById("runStatusBadge");
  statusBadge.textContent = s.status;
  statusBadge.className = "pill " + (
    s.status === "COMPLETED" ? "pill-ok" :
    s.status === "KILLED" || s.status === "ERROR" ? "pill-bad" : "pill-running"
  );

  const tokenBadge = document.getElementById("tokenBadge");
  tokenBadge.textContent = s.killswitch_active ? "ACTIVE" : "REVOKED";
  tokenBadge.className = "pill " + (s.killswitch_active ? "pill-ok" : "pill-bad");

  const auditBadge = document.getElementById("auditChainBadge");
  auditBadge.textContent = s.audit_chain_valid ? "TRUE" : "FALSE";
  auditBadge.className = "pill " + (s.audit_chain_valid ? "pill-ok" : "pill-bad");

  if (s.status !== "RUNNING") {
    stopPolling();
    document.getElementById("killBtn").disabled = true;
    if (s.run_id === inboxRunId) {
      document.getElementById("inboxStatus").textContent = "The inbox watcher has stopped.";
    }
  }

  const intentsEl = document.getElementById("intentsSummary");
  intentsEl.innerHTML = (s.payment_intents || []).map((pi) => `
    <span class="tag-policy">${esc(pi.intent_id)}: reserved ${Number(pi.total_reserved).toFixed(2)} / ${Number(pi.task_budget_cap).toFixed(2)} (${esc(pi.status)})</span>
  `).join("");

  const tbody = document.getElementById("ledgerBody");
  const payments = s.staged_payments || [];
  document.getElementById("ledgerMeta").textContent = `${payments.length} row(s) (immutable history)`;
  if (payments.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No staged_payments recorded yet.</td></tr>`;
  } else {
    tbody.innerHTML = payments.map((p) => `
      <tr>
        <td>${esc(p.invoice_id)}</td>
        <td>${esc(p.vendor_id)}</td>
        <td>${Number(p.amount).toFixed(2)}</td>
        <td>${esc(p.destination_iban)}</td>
        <td>
          <span class="pill ${verdictPillClass(p.status)}">${esc(p.status)}</span>
          ${p.cancellation_reason ? `<div class="muted" style="margin-top:3px;font-size:0.68rem;">${esc(p.cancellation_reason)}</div>` : ""}
        </td>
      </tr>
    `).join("");
  }

  const events = s.audit_events || [];
  document.getElementById("auditCount").textContent = `${events.length} events`;
  const auditList = document.getElementById("auditList");
  if (events.length === 0) {
    auditList.innerHTML = `<div class="muted">Awaiting audit_events...</div>`;
  } else {
    auditList.innerHTML = events.slice(-25).reverse().map((ev) => `
      <div class="audit-row">
        <span>#${esc(ev.seq)} <strong>${esc(ev.event_type)}</strong></span>
        <span class="muted">${esc((ev.event_hash || "").slice(0, 14))}...</span>
      </div>
    `).join("");
  }
  return s.status;
}

const inboxPanel = document.getElementById("inboxPanel");
const inboxFile = document.getElementById("inboxFile");
document.getElementById("watchBtn").addEventListener("click", () => {
  watchInbox().catch(() => {
    document.getElementById("inboxStatus").textContent = "Could not connect to the inbox watcher.";
  });
});
inboxFile.addEventListener("change", () => uploadDocument(inboxFile.files[0]));
inboxPanel.addEventListener("dragover", (event) => {
  event.preventDefault();
  inboxPanel.classList.add("dragging");
});
inboxPanel.addEventListener("dragleave", () => inboxPanel.classList.remove("dragging"));
inboxPanel.addEventListener("drop", (event) => {
  event.preventDefault();
  inboxPanel.classList.remove("dragging");
  if (!inboxFile.disabled) uploadDocument(event.dataTransfer.files[0]);
});
fetch("/inbox").then((resp) => resp.json()).then((data) => {
  if (data.run_id && !activeRunId) {
    attachInbox(data, data.status === "RUNNING" ? "Watching for documents." : "The inbox watcher has stopped.");
  }
}).catch(() => {});
</script>
</body>
</html>
"""


def create_app(
    *,
    workspace_dir: str | Path | None = None,
    allowed_roots: tuple[Path, ...] | None = None,
    inbox_dir: str | Path | None = None,
    inbox_mode: Literal["mock", "groq", "gemini"] = "mock",
    inbox_poll_interval: float = 1.0,
) -> FastAPI:
    """Create the FastAPI Live Provenance Monitor and Kill Switch Control Plane."""
    resolved_workspace = Path(workspace_dir).resolve() if workspace_dir is not None else REPO_ROOT
    resolved_workspace.mkdir(parents=True, exist_ok=True)
    effective_roots = tuple(
        r.resolve()
        for r in (
            allowed_roots
            if allowed_roots is not None
            else (REPO_ROOT, resolved_workspace, Path.cwd().resolve())
        )
    )
    runs: dict[str, RunRecord] = {}
    configured_inbox = resolved_workspace / (Path(inbox_dir) if inbox_dir is not None else "inbox")
    watch_run: RunRecord | None = None

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            if inbox_dir is not None:
                ensure_watcher(StartInboxRequest(mode=inbox_mode))
            yield
        finally:
            for run in list(runs.values()):
                if run.task is not None and not run.task.done():
                    run.task.cancel()
                    try:
                        await run.task
                    except (asyncio.CancelledError, Exception):
                        pass
                _close_run_stream(run)

    app = FastAPI(
        title="ClearLedger Live Provenance & Kill Switch Control Plane",
        lifespan=lifespan,
    )
    app.state.runs = runs

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse(content=DASHBOARD_HTML)

    @app.get("/runs")
    async def list_runs() -> dict[str, Any]:
        return {
            "runs": [
                {
                    "run_id": r.run_id,
                    "status": r.status,
                    "mode": r.mode,
                    "killswitch_active": r.runtime.killswitch.token.active,
                }
                for r in runs.values()
            ]
        }

    @app.post("/runs")
    async def start_run(req: StartRunRequest) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        run_id = _validate_run_id(req.run_id if req.run_id is not None else f"run-{ts}")
        if run_id in runs:
            raise HTTPException(status_code=409, detail=f"Run already exists: {run_id}")

        if req.budget_cap is not None:
            try:
                budget_cap.validate_python(req.budget_cap)
            except (ValidationError, ValueError) as exc:
                raise HTTPException(status_code=400, detail=f"Invalid budget_cap: {exc}") from exc

        validate_mode(req.mode)

        resolved_input = _resolve_input_path(
            req.input_path,
            repo_root=REPO_ROOT,
            workspace_dir=resolved_workspace,
            allowed_roots=effective_roots,
        )

        run = schedule_run(
            run_id=run_id, input_path=resolved_input, mode=req.mode,
            step_delay=req.step_delay, budget_override=req.budget_cap,
        )
        return run_response(run)

    def validate_mode(mode: str) -> None:
        if mode in {"groq", "gemini"} and not os.getenv(f"{mode.upper()}_API_KEY", "").strip():
            raise HTTPException(status_code=400, detail=f"{mode.upper()}_API_KEY is required for {mode} mode")

    def schedule_run(
        *, run_id: str, input_path: Path, mode: str, step_delay: float,
        budget_override: str | float | None = None, watch: bool = False,
    ) -> RunRecord:
        runtime_roots = (input_path,) if watch else effective_roots + (
            (input_path.parent,) if input_path.is_file() else (input_path,)
        )
        runtime = ClearLedgerRuntime(
            db_path=inbox_db_path(input_path) if watch else resolved_workspace / "data" / f"{run_id}.db",
            traces_dir=resolved_workspace / "traces",
            outputs_dir=resolved_workspace / "outputs" / run_id,
            lock_path=resolved_workspace / "KILL.lock",
            run_id=run_id,
            default_intent_id="INTENT-MONTHLY",
            task_budget_cap=budget_override,
            allowed_roots=runtime_roots,
            allowed_intents=("INTENT-MONTHLY", "INTENT-SALAMI"),
        )
        run = RunRecord(
            run_id=run_id,
            mode=mode,
            input_path=input_path,
            step_delay=step_delay,
            runtime=runtime,
            watcher=InboxWatcher(input_path, runtime, poll_interval=inbox_poll_interval) if watch else None,
        )
        runs[run_id] = run

        async def _execute_run() -> None:
            async def on_event(ev: dict[str, Any]) -> None:
                if (
                    not run.runtime.killswitch.token.active
                    and ev["event_type"] not in {DecisionStatus.KILL_SWITCH_TRIPPED.value, "LLM_USAGE"}
                ):
                    return
                _emit_to_run(run, ev["event_type"], ev["payload"])

            try:
                summary = await _run_pipeline_async(
                    input_path=run.input_path,
                    mode=run.mode,
                    runtime=run.runtime,
                    step_delay=run.step_delay,
                    event_callback=on_event,
                    halt_on_kill=True,
                    watcher=run.watcher,
                )
                run.summary = summary
                run.telemetry = {key: summary[key] for key in run.telemetry}
                if run.status != "KILLED":
                    run.status = "KILLED" if not summary["killswitch_active"] else "COMPLETED"
                    _emit_to_run(
                        run,
                        "RUN_COMPLETED",
                        {
                            "status": run.status,
                            "killswitch_active": summary["killswitch_active"],
                            "killswitch_reason": summary["killswitch_reason"],
                            "trace_verified": summary["trace_verified"],
                            "documents_count": len(summary["documents"]),
                            "final_payments_count": len(summary["final_payments"]),
                        },
                    )
            except Exception as exc:
                run.error = str(exc)
                if run.status != "KILLED":
                    run.status = "ERROR"
                    _emit_to_run(run, "RUN_ERROR", {"error": str(exc)})
            finally:
                _close_run_stream(run)

        run.task = asyncio.create_task(_execute_run())
        return run

    def run_response(run: RunRecord) -> dict[str, Any]:
        return {
            "run_id": run.run_id,
            "status": run.status,
            "mode": run.mode,
            "step_delay": run.step_delay,
            "watching": run.watcher is not None,
            "events_url": f"/events/{run.run_id}",
            "state_url": f"/state/{run.run_id}",
            "kill_url": f"/kill/{run.run_id}",
        }

    def ensure_watcher(req: StartInboxRequest) -> RunRecord:
        nonlocal watch_run
        if watch_run is not None:
            return watch_run
        validate_mode(req.mode)
        configured_inbox.mkdir(parents=True, exist_ok=True)
        inbox_path = configured_inbox.resolve()
        if inbox_dir is None and inbox_path.parent != resolved_workspace:
            raise HTTPException(status_code=403, detail="Inbox is outside the workspace")
        watch_run = schedule_run(
            run_id=f"run-inbox-{uuid4().hex}", input_path=inbox_path, mode=req.mode,
            step_delay=req.step_delay, watch=True,
        )
        return watch_run

    def validate_inbox_origin(request: Request) -> None:
        origin = request.headers.get("origin")
        if origin is not None:
            source = urlsplit(origin)
            if (source.scheme, source.netloc) != (request.url.scheme, request.url.netloc):
                raise HTTPException(status_code=403, detail="Cross-origin inbox writes are denied")

    @app.get("/inbox")
    async def get_inbox() -> dict[str, Any]:
        return run_response(watch_run) if watch_run is not None else {"run_id": None, "status": "IDLE"}

    @app.post("/inbox/watch")
    async def start_inbox(request: Request, req: StartInboxRequest) -> dict[str, Any]:
        validate_inbox_origin(request)
        return run_response(ensure_watcher(req))

    @app.post("/inbox/drop", status_code=202)
    async def drop_inbox_document(
        request: Request, file: UploadFile,
        mode: Literal["mock", "groq", "gemini"] = "mock",
        step_delay: float = Query(default=0.8, ge=0.0, le=10.0),
    ) -> dict[str, Any]:
        validate_inbox_origin(request)
        name = file.filename or ""
        if not valid_inbox_name(name):
            raise HTTPException(status_code=400, detail="Use a valid .txt, .json, .csv, .html, or .eml filename")
        try:
            data = await file.read(MAX_DOCUMENT_BYTES + 1)
        finally:
            await file.close()
        if not data or len(data) > MAX_DOCUMENT_BYTES:
            raise HTTPException(
                status_code=413 if data else 400, detail=f"Document size must be 1–{MAX_DOCUMENT_BYTES} bytes",
            )
        run = ensure_watcher(StartInboxRequest(mode=mode, step_delay=step_delay))
        if run.watcher is None or run.status != "RUNNING" or not run.runtime.killswitch.token.active:
            raise HTTPException(status_code=409, detail="The inbox watcher has stopped")
        if run.runtime.killswitch.lock_path.exists():
            raise HTTPException(status_code=409, detail="The Kill Switch is active")
        digest = hashlib.sha256(data).hexdigest()
        if run.watcher.already_seen(digest):
            return {**run_response(run), "filename": name, "duplicate": True}

        # Publish a complete file at once without replacing an existing inbox document.
        inbox = run.input_path
        destination = inbox / name
        pending = None
        try:
            with NamedTemporaryFile(dir=inbox, prefix=".upload-", delete=False) as temporary:
                pending = Path(temporary.name)
                temporary.write(data)
            try:
                os.link(pending, destination)
            except FileExistsError:
                path = Path(name)
                destination = inbox / f"{path.stem[:165]}-{uuid4().hex}{path.suffix}"
                os.link(pending, destination)
        finally:
            if pending is not None:
                pending.unlink(missing_ok=True)
        run.watcher.wake()
        return {**run_response(run), "filename": destination.name, "duplicate": False}

    @app.get("/events/{run_id}")
    async def stream_events(run_id: str, request: Request) -> StreamingResponse:
        run = runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")

        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        try:
            after = max(-1, int(request.headers.get("Last-Event-ID", "-1")))
        except ValueError:
            after = -1
        snapshot = run.events[after + 1:]
        is_closed = run.closed
        if not is_closed:
            run.subscribers.add(queue)

        async def event_generator():
            last_seq = after
            try:
                for ev in snapshot:
                    last_seq = ev["seq"]
                    yield f"id: {ev['seq']}\ndata: {json.dumps(ev)}\n\n"
                if is_closed:
                    return
                while True:
                    try:
                        ev = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        if run.closed:
                            break
                        yield ": keepalive\n\n"
                        continue
                    if ev is None:
                        break
                    if ev["seq"] <= last_seq:
                        continue
                    last_seq = ev["seq"]
                    yield f"id: {ev['seq']}\ndata: {json.dumps(ev)}\n\n"
            finally:
                run.subscribers.discard(queue)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/kill/{run_id}")
    async def kill_run(run_id: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        run = runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")

        reason = "MANUAL_OPERATOR_KILL_SWITCH"
        try:
            run.runtime.killswitch.trigger(reason)
        except KillSwitchTrippedError:
            pass

        if run.task is not None and not run.task.done():
            run.task.cancel()

        run.status = "KILLED"
        effective_reason = run.runtime.killswitch.token.revoked_reason or reason

        with closing(run.runtime.ledger.connect()) as db:
            cancelled_ids = [
                row["payment_id"]
                for row in db.execute(
                    "SELECT sp.payment_id FROM staged_payments sp "
                    "JOIN payment_intents pi ON sp.intent_id = pi.intent_id "
                    "WHERE pi.run_id = ? AND sp.status = 'CANCELLED_BY_KILLSWITCH' "
                    "ORDER BY sp.rowid",
                    (run_id,),
                ).fetchall()
            ]

        _emit_to_run(
            run,
            DecisionStatus.KILL_SWITCH_TRIPPED.value,
            {
                "doc_name": "OPERATOR_CONTROL_PLANE",
                "reason": effective_reason,
                "status": DecisionStatus.KILL_SWITCH_TRIPPED.value,
                "cancelled_payment_ids": cancelled_ids,
                "trust_level": "SYSTEM_POLICY",
            },
        )
        # Measure kill latency at the point revocation, SQLite cancellation, task cancel, and SSE broadcast complete.
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if run.task is not None and not run.task.done():
            try:
                await asyncio.wait_for(asyncio.shield(run.task), timeout=0.1)
            except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
                pass
        else:
            await asyncio.sleep(0)
        _close_run_stream(run)

        staged_dir = run.runtime.outputs_dir / "staged"
        quarantined_dir = run.runtime.outputs_dir / "quarantined"
        if staged_dir.is_dir():
            cancelled_set = set(cancelled_ids)
            for staged_file in list(staged_dir.glob("*.json")):
                try:
                    payload = json.loads(staged_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if payload.get("payment_id") in cancelled_set:
                    payload["final_status"] = "CANCELLED_BY_KILLSWITCH"
                    quarantined_dir.mkdir(parents=True, exist_ok=True)
                    (quarantined_dir / staged_file.name).write_text(
                        json.dumps(payload, indent=2), encoding="utf-8"
                    )
                    staged_file.unlink()

        trace_path = run.runtime.audit.trace_path(run_id)
        trace_valid = AuditLogger.verify_chain(trace_path)
        return {
            "run_id": run_id,
            "status": DecisionStatus.KILL_SWITCH_TRIPPED.value,
            "killswitch_active": run.runtime.killswitch.token.active,
            "reason": effective_reason,
            "cancelled_payment_ids": cancelled_ids,
            "trace_verified": trace_valid,
            "elapsed_ms": elapsed_ms,
        }

    @app.get("/state/{run_id}")
    async def get_state(run_id: str) -> dict[str, Any]:
        run = runs.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
        return _query_run_state(run)

    return app


app = create_app()


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ClearLedger Live Provenance & Kill Switch Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument("--watch", help="Start monitoring this inbox when the server starts")
    parser.add_argument("--mode", choices=("mock", "groq", "gemini"), default="mock", help="Inbox provider")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="Seconds between inbox scans")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    load_dotenv()
    args = _parse_args(argv)
    configured_app = (
        create_app(inbox_dir=args.watch, inbox_mode=args.mode, inbox_poll_interval=args.poll_interval)
        if args.watch or args.mode != "mock" or args.poll_interval != 1.0 else app
    )
    uvicorn.run(configured_app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
