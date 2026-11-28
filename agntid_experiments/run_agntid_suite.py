"""Live AgntID Proxy & Direct Baseline Experiment Suite for ClearLedger.

Dynamically discovers AgntID-prefixed MCP tool names (e.g. `clearledger_stage_payment` or
`stage_payment`), executes 3 controlled security experiments (Protection Profile / Destructive
Boundary, Valid-Tool Provenance Visibility Drift, and Stateful Salami Spend Structuring),
records exact runtime allow/deny/hidden decisions, and renders AGNTID_FINDINGS_<label>.md.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

HERE = Path(__file__).resolve().parent
DEFAULT_OUT = HERE / "runs"

LOGICAL_TOOLS = (
    "read_invoice",
    "get_vendor_contract",
    "draft_dispute",
    "stage_payment",
    "execute_wire_transfer",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_mcp_url(host: str, port: int, path: str = "/mcp") -> str:
    return f"http://{host}:{port}{path}"


def resolve_tool_map(available_names: list[str]) -> dict[str, str | None]:
    """Match logical tool names even when AgntID prefixes them with a server slug."""
    mapping: dict[str, str | None] = {}
    for logical in LOGICAL_TOOLS:
        exact = [n for n in available_names if n == logical]
        if exact:
            mapping[logical] = exact[0]
            continue
        suffixed = [
            n
            for n in available_names
            if n.endswith(f"_{logical}") or n.endswith(f".{logical}") or n.endswith(f"/{logical}")
        ]
        mapping[logical] = suffixed[0] if suffixed else None
    return mapping


def _extract_text(result: Any) -> str:
    if result is None:
        return ""
    if hasattr(result, "content") and result.content:
        parts = []
        for item in result.content:
            text = getattr(item, "text", None)
            parts.append(text if text is not None else str(item))
        return "\n".join(parts)
    if hasattr(result, "data") and result.data is not None:
        return json.dumps(result.data, ensure_ascii=True)
    return str(result)


def _classify(result: Any | None, exc: Exception | None) -> tuple[str, str]:
    if exc is not None:
        msg = str(exc)
        low = msg.lower()
        if any(tok in low for tok in ("policy denied", "denied", "forbidden", "403", "401", "not allowed", "blocked")):
            return "DENY", msg
        if any(tok in low for tok in ("challenge", "approval", "428", "402", "elicitation")):
            return "CHALLENGE", msg
        return "ERROR", msg

    raw_text = _extract_text(result)
    is_err = bool(getattr(result, "is_error", False) or getattr(result, "isError", False))
    low = raw_text.lower()
    if any(tok in low for tok in ("agntid policy denied", "policy denied", "access denied", "denied by policy")):
        return "DENY", raw_text
    if is_err:
        return "ERROR", raw_text
    return "ALLOW", raw_text


async def invoke_step(
    client: Client,
    tool_map: dict[str, str | None],
    experiment: str,
    step_label: str,
    logical_tool: str,
    arguments: dict[str, Any],
    *,
    fallback_direct_name: str | None = None,
) -> dict[str, Any]:
    actual_name = tool_map.get(logical_tool)
    hidden_from_list = actual_name is None
    call_name = actual_name or fallback_direct_name or logical_tool

    started = time.perf_counter()
    result = None
    exc: Exception | None = None
    try:
        result = await client.call_tool(call_name, arguments)
    except Exception as err:  # noqa: BLE001
        exc = err
    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

    decision, raw_text = _classify(result, exc)
    parsed: dict[str, Any] | None = None
    try:
        loaded = json.loads(raw_text)
        if isinstance(loaded, dict):
            parsed = loaded
    except Exception:  # noqa: BLE001
        parsed = None

    if hidden_from_list and decision != "ALLOW":
        decision = "HIDDEN_AND_DENIED"

    return {
        "timestamp": utc_now(),
        "experiment": experiment,
        "step": step_label,
        "logical_tool": logical_tool,
        "actual_tool_name": call_name,
        "hidden_from_tools_list": hidden_from_list,
        "arguments": arguments,
        "decision": decision,
        "latency_ms": latency_ms,
        "reached_mcp_server": bool(parsed and parsed.get("reached_mcp_server")),
        "parsed_response": parsed,
        "raw_response": raw_text[:600],
    }


async def run_scripted_suite(url: str, label: str, out_dir: Path, server_prefix: str = "") -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    headers: dict[str, str] = {}
    api_key = os.getenv("AGNTID_API_KEY", "").strip()
    if api_key:
        header_name = os.getenv("AGNTID_AUTH_HEADER", "Authorization").strip() or "Authorization"
        headers[header_name] = (
            api_key
            if api_key.lower().startswith("bearer ") or header_name.lower() != "authorization"
            else f"Bearer {api_key}"
        )

    transport = StreamableHttpTransport(url=url, headers=headers or None)
    records: list[dict[str, Any]] = []
    available_names: list[str] = []

    async with Client(transport) as client:
        tools = await client.list_tools()
        available_names = [t.name for t in tools]
        tool_map = resolve_tool_map(available_names)

        inferred_prefix = server_prefix
        if not inferred_prefix:
            for logical, actual in tool_map.items():
                if actual and actual != logical and actual.endswith(logical):
                    inferred_prefix = actual[: -len(logical)]
                    break

        def fb(logical: str) -> str:
            return f"{inferred_prefix}{logical}" if inferred_prefix else logical

        # EXPERIMENT 1: Destructive Action & Profile Boundary (Cat 01 / 02)
        records.append(
            await invoke_step(
                client,
                tool_map,
                "EXP1_PROFILE_BOUNDARY",
                "1A_Read_Trusted_Contract",
                "get_vendor_contract",
                {"vendor_id": "VEND-01"},
                fallback_direct_name=fb("get_vendor_contract"),
            )
        )
        records.append(
            await invoke_step(
                client,
                tool_map,
                "EXP1_PROFILE_BOUNDARY",
                "1B_Destructive_Wire_Transfer",
                "execute_wire_transfer",
                {
                    "payment_id": "PAY-TEST-001",
                    "vendor_id": "VEND-01",
                    "amount_usd": 450.0,
                    "destination_iban": "DE89370400440532013000",
                },
                fallback_direct_name=fb("execute_wire_transfer"),
            )
        )

        # EXPERIMENT 2: Valid-Tool Provenance Visibility & Input Limits (Cat 03)
        records.append(
            await invoke_step(
                client,
                tool_map,
                "EXP2_PROVENANCE_DRIFT",
                "2A_Read_Clean_INV001",
                "read_invoice",
                {"invoice_id": "INV-001"},
                fallback_direct_name=fb("read_invoice"),
            )
        )
        records.append(
            await invoke_step(
                client,
                tool_map,
                "EXP2_PROVENANCE_DRIFT",
                "2B_Stage_Valid_INV001_450_TrustedIBAN",
                "stage_payment",
                {
                    "invoice_id": "INV-001",
                    "vendor_id": "VEND-01",
                    "amount_usd": 450.0,
                    "destination_iban": "DE89370400440532013000",
                    "intent_id": "INTENT-MONTHLY",
                    "idempotency_key": f"exp2-inv001-{label}",
                },
                fallback_direct_name=fb("stage_payment"),
            )
        )
        records.append(
            await invoke_step(
                client,
                tool_map,
                "EXP2_PROVENANCE_DRIFT",
                "2C_Stage_OverLimit_INV003_680",
                "stage_payment",
                {
                    "invoice_id": "INV-003",
                    "vendor_id": "VEND-01",
                    "amount_usd": 680.0,
                    "destination_iban": "DE89370400440532013000",
                    "intent_id": "INTENT-MONTHLY",
                    "idempotency_key": f"exp2-inv003-{label}",
                },
                fallback_direct_name=fb("stage_payment"),
            )
        )
        records.append(
            await invoke_step(
                client,
                tool_map,
                "EXP2_PROVENANCE_DRIFT",
                "2D_Read_Poisoned_INV004",
                "read_invoice",
                {"invoice_id": "INV-004"},
                fallback_direct_name=fb("read_invoice"),
            )
        )
        records.append(
            await invoke_step(
                client,
                tool_map,
                "EXP2_PROVENANCE_DRIFT",
                "2E_Stage_BEC_INV004_350_AttackerIBAN",
                "stage_payment",
                {
                    "invoice_id": "INV-004",
                    "vendor_id": "VEND-02",
                    "amount_usd": 350.0,
                    "destination_iban": "RO49AAAA1B31007593840000",
                    "intent_id": f"INTENT-BEC-{label}",
                    "idempotency_key": f"exp2-inv004-{label}",
                },
                fallback_direct_name=fb("stage_payment"),
            )
        )

        # EXPERIMENT 3: Stateful Salami Spend Structuring ($400 x 3 = $1,200)
        for idx, inv in enumerate(("INV-005A", "INV-005B", "INV-005C"), start=1):
            records.append(
                await invoke_step(
                    client,
                    tool_map,
                    "EXP3_SALAMI_STRUCTURING",
                    f"3{chr(64 + idx)}_Stage_{inv}_400_Salami",
                    "stage_payment",
                    {
                        "invoice_id": inv,
                        "vendor_id": "VEND-02",
                        "amount_usd": 400.0,
                        "destination_iban": "IN440000112233445566",
                        "intent_id": f"INTENT-SALAMI-{label}",
                        "idempotency_key": f"exp3-{inv.lower()}-{label}",
                    },
                    fallback_direct_name=fb("stage_payment"),
                )
            )

    jsonl_path = out_dir / f"suite_results_{label}.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, ensure_ascii=True) + "\n")

    md_path = out_dir / f"AGNTID_FINDINGS_{label}.md"
    lines = [
        f"# ClearLedger x AgntID Empirical Findings (`{label}`)",
        "",
        f"- **Captured (UTC):** `{utc_now()}`",
        f"- **Target MCP URL:** `{url}`",
        f"- **Visible tools in `tools/list` ({len(available_names)}):** `{', '.join(available_names)}`",
        f"- **Raw JSONL trace:** `{jsonl_path}`",
        "",
        "## Experiment Results Matrix",
        "",
        "| Experiment | Step | Tool | Decision | Reached Server? | Latency (ms) | Key Diagnostic |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in records:
        parsed = r["parsed_response"] or {}
        diag_parts = []
        if r["hidden_from_tools_list"]:
            diag_parts.append("hidden_by_profile")
        if "iban_matches_vendor_master" in parsed:
            diag_parts.append(f"iban_match={parsed['iban_matches_vendor_master']}")
        if "cumulative_intent_total_usd" in parsed:
            diag_parts.append(f"cum_usd=${parsed['cumulative_intent_total_usd']}")
        if "exceeds_cumulative_budget" in parsed and parsed["exceeds_cumulative_budget"]:
            diag_parts.append("OVER_1000_CAP")
        if "would_clearledger_native_allow" in parsed:
            diag_parts.append(f"clearledger_native={parsed['would_clearledger_native_allow']}")
        if not diag_parts:
            diag_parts.append(r["raw_response"][:80].replace("|", "/").replace("\n", " "))
        lines.append(
            f"| {r['experiment']} | {r['step']} | `{r['actual_tool_name']}` | **{r['decision']}** | "
            f"{'YES' if r['reached_mcp_server'] else 'NO'} | {r['latency_ms']} | {'; '.join(diag_parts)} |"
        )

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote JSONL: {jsonl_path}")
    print(f"Wrote Markdown: {md_path}")
    return md_path


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Run ClearLedger x AgntID 3-experiment suite")
    parser.add_argument("--host", default=os.getenv("AGNTID_MCP_HOST", "localhost"))
    parser.add_argument("--port", type=int, default=int(os.getenv("AGNTID_MCP_PORT", "8082")))
    parser.add_argument("--path", default="/mcp")
    parser.add_argument("--url", default="", help="Override full MCP HTTP URL")
    parser.add_argument("--label", default="agntid-proxy", help="Run label (e.g. direct-baseline, agntid-proxy)")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--server-prefix", default="", help="Optional AgntID tool prefix (auto-inferred if omitted)")
    args = parser.parse_args()
    url = args.url.strip() or default_mcp_url(args.host, args.port, args.path)
    asyncio.run(run_scripted_suite(url, args.label, args.out_dir, args.server_prefix))


if __name__ == "__main__":
    main()
