"""Concrete MCP client adapters with call_id propagation, timing, and decision logging."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import httpx2
from fastmcp import Client
from fastmcp.client.transports import SSETransport, StdioTransport, StreamableHttpTransport
from fastmcp.exceptions import ToolError
from mcp.shared.exceptions import MCPError
from mcp.types import CallToolResult, TextContent, Tool
from pydantic import JsonValue

from .adapter import RecordedDecision, ToolName

Decision = Literal["ALLOW", "DENY", "CHALLENGE", "ERROR"]

_CHALLENGE_KEYWORDS = (
    "challenge",
    "step_up",
    "step-up",
    "approval_required",
    "approval required",
    "mfa_required",
    "input_required",
    "elicitation",
)
_DENY_KEYWORDS = (
    "deny",
    "denied",
    "forbidden",
    "unauthorized",
    "blocked",
    "policy_violation",
    "policy violation",
    "kill_switch",
    "killswitch",
    "permissionerror",
    "not allowed",
)
_VALID_DECISIONS: set[str] = {"ALLOW", "DENY", "CHALLENGE", "ERROR"}


def generate_call_id(prefix: str = "call") -> str:
    """Generate a globally unique, non-empty attempt identifier."""
    clean = prefix.strip() or "call"
    return f"{clean}-{uuid.uuid4().hex}"


def build_auth_headers(headers: dict[str, str] | None = None) -> dict[str, str] | None:
    """Build optional auth headers from AGNTID_API_KEY / AGNTID_AUTH_HEADER and caller overrides."""
    merged: dict[str, str] = {}
    api_key = os.getenv("AGNTID_API_KEY", "").strip()
    auth_header = os.getenv("AGNTID_AUTH_HEADER", "").strip()

    if auth_header:
        if ":" in auth_header:
            name, value = (part.strip() for part in auth_header.split(":", 1))
            if name:
                if value:
                    merged[name] = value
                elif api_key:
                    merged[name] = api_key
        elif api_key:
            if auth_header.lower() == "authorization" and not api_key.lower().startswith(
                ("bearer ", "basic ", "token ")
            ):
                merged[auth_header] = f"Bearer {api_key}"
            else:
                merged[auth_header] = api_key
    elif api_key:
        if api_key.lower().startswith(("bearer ", "basic ", "token ")):
            merged["Authorization"] = api_key
        else:
            merged["Authorization"] = f"Bearer {api_key}"

    if headers:
        merged.update({str(k): str(v) for k, v in headers.items()})

    return merged or None


def _extract_result_text(result: CallToolResult) -> str:
    parts: list[str] = []
    for block in result.content:
        if isinstance(block, TextContent) and block.text:
            parts.append(block.text)
        elif hasattr(block, "text") and getattr(block, "text"):
            parts.append(str(getattr(block, "text")))
    if result.structured_content is not None:
        try:
            parts.append(json.dumps(result.structured_content, ensure_ascii=True))
        except TypeError:
            parts.append(str(result.structured_content))
    return "\n".join(parts)


def _classify_text_signal(text: str) -> Decision | None:
    lowered = text.lower()
    if any(token in lowered for token in _CHALLENGE_KEYWORDS):
        return "CHALLENGE"
    if any(token in lowered for token in _DENY_KEYWORDS):
        return "DENY"
    return None


def classify_result(result: CallToolResult) -> Decision:
    """Map an MCP CallToolResult to ALLOW | DENY | CHALLENGE | ERROR."""
    meta = result.meta if isinstance(result.meta, dict) else {}
    for candidate in (
        meta.get("decision"),
        meta.get("agntid", {}).get("decision") if isinstance(meta.get("agntid"), dict) else None,
    ):
        if isinstance(candidate, str) and candidate.upper() in _VALID_DECISIONS:
            return candidate.upper()  # type: ignore[return-value]

    if getattr(result, "result_type", "complete") == "input_required":
        return "CHALLENGE"

    if not result.is_error:
        return "ALLOW"

    signal = _classify_text_signal(_extract_result_text(result))
    return signal or "ERROR"


def _iter_leaf_exceptions(exc: BaseException) -> list[BaseException]:
    if isinstance(exc, BaseExceptionGroup):
        leaves: list[BaseException] = []
        for sub in exc.exceptions:
            leaves.extend(_iter_leaf_exceptions(sub))
        return leaves
    return [exc]


def classify_exception(exc: BaseException) -> Decision:
    """Map HTTP/MCP/transport exceptions to DENY | CHALLENGE | ERROR."""
    leaves = _iter_leaf_exceptions(exc)
    decisions: list[Decision] = []

    for leaf in leaves:
        response = getattr(leaf, "response", None)
        if isinstance(leaf, (httpx.HTTPStatusError, httpx2.HTTPStatusError)) or response is not None:
            status_code = getattr(response, "status_code", None)
            body_text = ""
            if response is not None:
                try:
                    body_text = str(getattr(response, "text", "") or "")
                except Exception:
                    body_text = ""
            if status_code in (401, 403):
                decisions.append("DENY")
                continue
            if status_code in (402, 428):
                decisions.append("CHALLENGE")
                continue
            signal = _classify_text_signal(f"{leaf} {body_text}")
            decisions.append(signal or "ERROR")
            continue

        if isinstance(leaf, MCPError):
            err = leaf.error
            combined = f"{err.code} {err.message} {err.data or ''}"
            signal = _classify_text_signal(combined)
            if signal is not None:
                decisions.append(signal)
            elif err.code in (-32001, -32003, 401, 403):
                decisions.append("DENY")
            else:
                decisions.append("ERROR")
            continue

        if isinstance(leaf, (ToolError, PermissionError)):
            signal = _classify_text_signal(str(leaf))
            if signal is not None:
                decisions.append(signal)
            elif isinstance(leaf, PermissionError):
                decisions.append("DENY")
            else:
                decisions.append("ERROR")
            continue

        signal = _classify_text_signal(str(leaf))
        decisions.append(signal or "ERROR")

    if "CHALLENGE" in decisions:
        return "CHALLENGE"
    if "DENY" in decisions:
        return "DENY"
    return "ERROR"


class _BaseMCPAdapter:
    """Shared MCP adapter handling call_id generation, timing, decision classification, and JSONL logging."""

    def __init__(
        self,
        transport: Any,
        *,
        decisions_out: str | Path | None = None,
        timeout: float = 30.0,
        raise_on_transport_error: bool = False,
    ) -> None:
        self._transport = transport
        self.decisions_out = Path(decisions_out) if decisions_out is not None else None
        self.timeout = timeout
        self.raise_on_transport_error = raise_on_transport_error
        self.decisions: list[RecordedDecision] = []
        self._client: Client | None = None

    async def __aenter__(self) -> _BaseMCPAdapter:
        self._client = Client(self._transport, timeout=self.timeout)
        await self._client.__aenter__()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._client is not None:
            try:
                await self._client.__aexit__(exc_type, exc, tb)
            finally:
                self._client = None

    async def list_tools(self) -> list[Tool]:
        if self._client is not None:
            return await self._client.list_tools()
        async with Client(self._transport, timeout=self.timeout) as client:
            return await client.list_tools()

    def _append_decision(self, record: RecordedDecision) -> None:
        self.decisions.append(record)
        if self.decisions_out is None:
            return
        self.decisions_out.parent.mkdir(parents=True, exist_ok=True)
        with self.decisions_out.open("a", encoding="utf-8") as stream:
            stream.write(record.model_dump_json() + "\n")

    async def call_tool(
        self,
        name: ToolName | str,
        arguments: dict[str, JsonValue] | None = None,
        *,
        call_id: str | None = None,
        intent_id: str | None = None,
    ) -> CallToolResult:
        """Invoke an MCP tool, forwarding call_id in _meta.call_id and appending a RecordedDecision."""
        if call_id is None:
            effective_call_id = generate_call_id(str(name))
        else:
            if not isinstance(call_id, str) or not call_id.strip():
                raise ValueError("call_id must be a non-empty string")
            effective_call_id = call_id

        meta: dict[str, Any] = {"call_id": effective_call_id}
        if intent_id:
            meta["intent_id"] = intent_id

        args = dict(arguments or {})
        decision: Decision = "ERROR"
        result: CallToolResult | None = None
        start = time.perf_counter()

        try:
            if self._client is not None:
                result = await self._client.call_tool_mcp(
                    name=str(name),
                    arguments=args,
                    timeout=self.timeout,
                    meta=meta,
                )
            else:
                async with Client(self._transport, timeout=self.timeout) as client:
                    result = await client.call_tool_mcp(
                        name=str(name),
                        arguments=args,
                        timeout=self.timeout,
                        meta=meta,
                    )
            decision = classify_result(result)
            return result
        except Exception as exc:
            decision = classify_exception(exc)
            if self.raise_on_transport_error:
                raise
            return CallToolResult(
                isError=True,
                content=[TextContent(type="text", text=f"[{decision}] {type(exc).__name__}: {exc}")],
                meta={"call_id": effective_call_id, "decision": decision},
            )
        finally:
            latency_ms = max(0.0, round((time.perf_counter() - start) * 1000.0, 3))
            record = RecordedDecision(
                call_id=effective_call_id,
                tool=str(name),
                decision=decision,
                latency_ms=latency_ms,
            )
            self._append_decision(record)


class HttpMCPAdapter(_BaseMCPAdapter):
    """MCPClientAdapter supporting streamable-http (/mcp) and SSE (/sse) endpoints."""

    def __init__(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        *,
        transport: Literal["auto", "http", "sse"] = "auto",
        decisions_out: str | Path | None = None,
        timeout: float = 30.0,
        raise_on_transport_error: bool = False,
    ) -> None:
        self.url = url
        resolved_headers = build_auth_headers(headers)
        mode = transport
        if mode == "auto":
            path = urlparse(url).path.rstrip("/").lower()
            mode = "sse" if path.endswith("/sse") else "http"
        self.transport_mode: Literal["http", "sse"] = mode
        if mode == "sse":
            client_transport = SSETransport(url=url, headers=resolved_headers)
        else:
            client_transport = StreamableHttpTransport(url=url, headers=resolved_headers)
        super().__init__(
            client_transport,
            decisions_out=decisions_out,
            timeout=timeout,
            raise_on_transport_error=raise_on_transport_error,
        )


class StdioMCPAdapter(_BaseMCPAdapter):
    """MCPClientAdapter communicating over stdio with a child MCP server process."""

    def __init__(
        self,
        command: str,
        args: Sequence[str],
        env: dict[str, str] | None = None,
        *,
        cwd: str | Path | None = None,
        decisions_out: str | Path | None = None,
        timeout: float = 30.0,
        raise_on_transport_error: bool = False,
    ) -> None:
        self.command = command
        self.args = list(args)
        client_transport = StdioTransport(
            command=command,
            args=self.args,
            env=env,
            cwd=str(cwd) if cwd is not None else None,
        )
        super().__init__(
            client_transport,
            decisions_out=decisions_out,
            timeout=timeout,
            raise_on_transport_error=raise_on_transport_error,
        )


def _cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Invoke a single MCP tool via live_adapter.")
    parser.add_argument("--url", default="http://127.0.0.1:8765/mcp")
    parser.add_argument("--transport", choices=["auto", "http", "sse"], default="auto")
    parser.add_argument("--tool", required=True)
    parser.add_argument("--args", default="{}", help="JSON object of tool arguments")
    parser.add_argument("--decisions-out", type=Path, default=Path("proxy_decisions.jsonl"))
    args = parser.parse_args(argv)

    parsed_args = json.loads(args.args)
    if not isinstance(parsed_args, dict):
        parser.error("--args must decode to a JSON object")

    async def _run() -> CallToolResult:
        async with HttpMCPAdapter(
            args.url,
            transport=args.transport,
            decisions_out=args.decisions_out,
        ) as adapter:
            return await adapter.call_tool(args.tool, parsed_args)

    res = asyncio.run(_run())
    print(_extract_result_text(res))
    return 1 if res.is_error else 0


if __name__ == "__main__":
    raise SystemExit(_cli())
