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


DASHBOARD_PATH = Path(__file__).resolve().with_name("dashboard.html")
DASHBOARD_HTML = DASHBOARD_PATH.read_text(encoding="utf-8")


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
