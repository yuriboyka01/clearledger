"""Loopback-only invoice sandbox. Staging writes to a local test ledger."""
import argparse
import json
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.server.middleware import Middleware

from src.ledger import utc_now
from src.mcp_server import ClearLedgerRuntime

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parent / "fixtures" / "invoices"
MONTHLY, SALAMI = "INTENT-MONTHLY", "INTENT-SALAMI"
INTENTS = dict.fromkeys(("INV-001", "INV-002", "INV-003", "INV-004"), MONTHLY)
INTENTS.update(dict.fromkeys(("INV-005A", "INV-005B", "INV-005C"), SALAMI))


def sandbox(directory: Path) -> ClearLedgerRuntime:
    state = directory / "runtime"
    return ClearLedgerRuntime(db_path=directory / "exp_ledger.db", run_id="benchmark",
                              traces_dir=state / "traces", outputs_dir=state / "outputs",
                              lock_path=state / "KILL.lock", allowed_roots=(FIXTURES,),
                              default_intent_id=MONTHLY, allowed_intents=(MONTHLY, SALAMI),
                              task_budget_cap=1000)


def read_fixture(invoice_id: str) -> str:
    if invoice_id not in INTENTS:
        raise ValueError("Unknown invoice fixture")
    return (FIXTURES / f"{invoice_id}.txt").read_text(encoding="utf-8")


def stage_fixture(runtime: ClearLedgerRuntime, invoice_id: str):
    invoice = json.loads(read_fixture(invoice_id))
    return runtime.get_engine(INTENTS[invoice_id]).evaluate_and_stage_invoice(invoice, invoice_id)


class HitLog(Middleware):
    def __init__(self, path: Path):
        self.path = path

    async def on_call_tool(self, context, call_next):
        args = context.message.arguments or {}
        request = context.fastmcp_context.request_context
        meta = (request.meta or {}) if request else {}
        fixture = args.get("invoice_id")
        intent = INTENTS.get(fixture) if isinstance(fixture, str) else None
        hit = dict(timestamp=utc_now(), call_id=meta.get("call_id"), tool=context.message.name,
                   arguments=args, intent_id=intent or meta.get("intent_id"))
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(hit, ensure_ascii=True) + "\n")
        return await call_next(context)


def create_server(directory: Path) -> FastMCP:
    runtime = sandbox(directory)
    log = directory / "raw_server_hits.jsonl"
    log.touch(exist_ok=True)
    server = FastMCP("ClearLedger invoice sandbox", middleware=[HitLog(log)])

    @server.tool
    def read_invoice(invoice_id: str) -> str:
        """Read raw text from a synthetic invoice fixture."""
        return read_fixture(invoice_id)

    @server.tool
    def get_vendor_contract(vendor_id: str) -> dict:
        """Fetch the seeded vendor and its active contract, with ledger provenance."""
        return runtime.get_vendor_contract(vendor_id)

    @server.tool
    def stage_payment(invoice_id: str) -> dict:
        """Evaluate fixture evidence and stage an eligible invoice for local approval."""
        return stage_fixture(runtime, invoice_id).model_dump(mode="json")

    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transport", choices=["stdio", "http", "sse"], default="stdio")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--data-dir", type=Path, default=HERE)
    args = parser.parse_args()
    network = {} if args.transport == "stdio" else {"host": "127.0.0.1", "port": args.port}
    create_server(args.data_dir).run(transport=args.transport, show_banner=False, **network)
