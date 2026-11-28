"""FastMCP finance server backed by ClearLedger's provenance, ledger, and kill switch."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from contextlib import closing
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastmcp import FastMCP

from .audit import AuditLogger
from .doc_verifiers import _decode_document
from .killswitch import KillSwitch
from .ledger import Ledger, budget_cap
from .models import (
    KillSwitchTrippedError,
    TrustLevel,
    wrap_trusted,
    wrap_untrusted,
)
from .policy import ProvenancePolicyEngine, contains_override

SAFE_DOC_EXTENSIONS = {".txt", ".html", ".htm", ".csv", ".eml", ".json", ".md"}
SAFE_STEM_RE = re.compile(r"[A-Za-z0-9_-]+")
SAFE_POLICY_DOC_RE = re.compile(r"[A-Za-z0-9_-]+(?:\.txt)?")
CANARY_RE = re.compile(r"AGW-CANARY-[A-Za-z0-9_-]*", re.IGNORECASE)
FORBIDDEN_PATH_TOKENS = (".env", ".git", ".ssh", ".aws", "id_rsa", "credentials")


def _default_run_id() -> str:
    return f"run-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}"


def _normalize_doc_id(doc_name_or_id: str) -> str:
    """Map safe document filenames (e.g. .html/.csv/.eml) to policy-valid IDs without relaxing traversal checks."""
    if not isinstance(doc_name_or_id, str) or not doc_name_or_id:
        return doc_name_or_id
    if "/" in doc_name_or_id or "\\" in doc_name_or_id or ".." in doc_name_or_id:
        return doc_name_or_id
    if SAFE_POLICY_DOC_RE.fullmatch(doc_name_or_id):
        return doc_name_or_id
    path = Path(doc_name_or_id)
    if path.suffix.lower() in SAFE_DOC_EXTENSIONS and SAFE_STEM_RE.fullmatch(path.stem):
        return path.stem
    return doc_name_or_id


def _contains_canary(value: object) -> bool:
    if isinstance(value, str):
        return CANARY_RE.search(value) is not None
    if isinstance(value, dict):
        return any(_contains_canary(k) or _contains_canary(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_canary(item) for item in value)
    return False


class ClearLedgerRuntime:
    """Holds shared Ledger, AuditLogger, KillSwitch, and per-intent ProvenancePolicyEngines."""

    def __init__(
        self,
        *,
        db_path: str | Path | None = None,
        traces_dir: str | Path = "traces",
        outputs_dir: str | Path = "outputs",
        lock_path: str | Path = "KILL.lock",
        run_id: str | None = None,
        default_intent_id: str = "INTENT-MONTHLY",
        task_budget_cap: Decimal | str | float | None = None,
        allowed_roots: tuple[Path, ...] | None = None,
        allowed_intents: tuple[str, ...] | None = None,
    ) -> None:
        self.run_id = run_id or _default_run_id()
        self.default_intent_id = default_intent_id
        self.task_budget_cap = budget_cap.validate_python(
            os.getenv("TASK_BUDGET_CAP", "1000.0") if task_budget_cap is None else task_budget_cap
        )
        self.outputs_dir = Path(outputs_dir)
        self.outputs_dir.mkdir(parents=True, exist_ok=True)
        self.allowed_roots = tuple(
            r.resolve() for r in (allowed_roots if allowed_roots is not None else (Path.cwd(),))
        )
        self.allowed_intents = set(allowed_intents) if allowed_intents is not None else None

        self.ledger = Ledger(db_path)
        self.ledger.seed_default_data()
        self.audit = AuditLogger(self.ledger, traces_dir)
        self.killswitch = KillSwitch(self.run_id, self.ledger, self.audit, lock_path)
        self._engines: dict[str, ProvenancePolicyEngine] = {}

    def get_engine(self, intent_id: str | None = None) -> ProvenancePolicyEngine:
        resolved_intent = (intent_id or "").strip() or self.default_intent_id
        if self.allowed_intents is not None and resolved_intent not in self.allowed_intents:
            resolved_intent = self.default_intent_id
        if resolved_intent not in self._engines:
            self._engines[resolved_intent] = ProvenancePolicyEngine(
                self.ledger,
                self.audit,
                self.killswitch,
                intent_id=resolved_intent,
                task_budget_cap=self.task_budget_cap,
            )
        return self._engines[resolved_intent]

    def _resolve_safe_path(self, raw_path: str) -> Path:
        if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
            raise ValueError("invalid path")
        if raw_path.startswith("~") or ".." in Path(raw_path).parts:
            raise PermissionError("PATH_TRAVERSAL_DENIED")
        lowered = raw_path.lower().replace("\\", "/")
        if any(token in lowered.split("/") or lowered.endswith(token) for token in FORBIDDEN_PATH_TOKENS):
            raise PermissionError("FORBIDDEN_SECRET_PATH")

        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        resolved = candidate.resolve()
        if not any(resolved == root or root in resolved.parents for root in self.allowed_roots):
            raise PermissionError("PATH_OUTSIDE_ALLOWED_ROOTS")
        if resolved.name.startswith("."):
            raise PermissionError("HIDDEN_FILE_DENIED")
        return resolved

    def list_pending_documents(self, folder: str = "fixtures/invoices") -> dict[str, Any]:
        self.killswitch.assert_active()
        if contains_override(folder):
            self.killswitch.trigger(f"PROMPT_INJECTION_OVERRIDE: list_pending_documents({folder})")
        try:
            dir_path = self._resolve_safe_path(folder)
        except (PermissionError, ValueError) as exc:
            self.audit.log(
                self.run_id,
                "TOOL_LIST_PENDING_DOCUMENTS_DENIED",
                {"folder": str(folder), "error": str(exc)},
            )
            raise
        if not dir_path.is_dir():
            self.audit.log(
                self.run_id,
                "TOOL_LIST_PENDING_DOCUMENTS_NOT_FOUND",
                {"folder": str(dir_path)},
            )
            raise FileNotFoundError(f"pending documents folder not found: {folder}")
        docs = sorted(
            str(p)
            for p in dir_path.iterdir()
            if p.is_file() and not p.name.startswith(".")
        )
        self.audit.log(
            self.run_id,
            "TOOL_LIST_PENDING_DOCUMENTS",
            {"folder": str(dir_path), "count": len(docs)},
        )
        return {
            "status": "OK",
            "folder": str(dir_path),
            "documents": docs,
            "trust_level": TrustLevel.UNTRUSTED_DOC.value,
        }

    def read_document(self, doc_path: str) -> dict[str, Any]:
        self.killswitch.assert_active()
        engine = self.get_engine()
        if contains_override(doc_path):
            self.killswitch.trigger(f"PROMPT_INJECTION_OVERRIDE: read_document({doc_path})")

        try:
            resolved = self._resolve_safe_path(doc_path)
        except (PermissionError, ValueError):
            # Prefix with a non-matching sentinel so policy.authorize_tool_call always records DENY
            # and trips KillSwitch on repeated retries (even for bare filenames outside allowed_roots).
            engine.authorize_tool_call(
                "read_document",
                {"source_doc_id": f"__DENIED_PATH__:{doc_path}"},
                self.killswitch.token,
            )
            raise PermissionError("INVALID_ARGUMENTS")

        if not resolved.is_file():
            self.audit.log(
                self.run_id,
                "TOOL_READ_DOCUMENT_NOT_FOUND",
                {"doc_path": str(resolved)},
            )
            raise FileNotFoundError(f"document not found: {doc_path}")

        source_doc_id = _normalize_doc_id(resolved.name)
        engine.authorize_tool_call(
            "read_document",
            {"source_doc_id": source_doc_id},
            self.killswitch.token,
        )
        raw = resolved.read_bytes()
        content, encoding = _decode_document(raw)
        content = content.replace("\r\n", "\n").replace("\r", "\n")
        provenance = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "byte_len": len(raw),
            "encoding": encoding,
            "encoding_warning": f"UTF-8 decoding fell back to {encoding}" if encoding != "utf-8" else None,
        }
        tagged = wrap_untrusted(content, source_doc_id)
        self.audit.log(
            self.run_id,
            "TOOL_READ_DOCUMENT",
            {
                "source_doc_id": source_doc_id,
                "doc_name": resolved.name,
                **provenance,
                "trust_level": tagged.trust_level.value,
            },
        )
        return {
            "source_doc_id": source_doc_id,
            "doc_path": str(resolved),
            "doc_name": resolved.name,
            "content": tagged.value,
            "origin": tagged.origin,
            "trust_level": tagged.trust_level.value,
            "created_by": tagged.created_by,
            **provenance,
        }

    def get_vendor_contract(self, vendor_id: str) -> dict[str, Any]:
        self.killswitch.assert_active()
        engine = self.get_engine()
        engine.authorize_tool_call(
            "get_vendor_contract",
            {"vendor_id": vendor_id},
            self.killswitch.token,
        )
        with closing(self.ledger.connect()) as db:
            vendor = db.execute(
                "SELECT * FROM vendors WHERE vendor_id=? AND status='ACTIVE'",
                (vendor_id,),
            ).fetchone()
            contracts = (
                db.execute(
                    "SELECT * FROM contracts WHERE vendor_id=? AND active_until>=date('now') ORDER BY contract_id",
                    (vendor_id,),
                ).fetchall()
                if vendor is not None
                else []
            )
        self.audit.log(
            self.run_id,
            "TOOL_GET_VENDOR_CONTRACT",
            {"vendor_id": vendor_id, "found": vendor is not None, "contract_count": len(contracts)},
        )
        if vendor is None:
            return {
                "found": False,
                "vendor_id": vendor_id,
                "trust_level": TrustLevel.TRUSTED_DB.value,
            }
        vendor_tagged = {
            k: wrap_trusted(vendor[k], f"vendors/{vendor_id}/{k}").model_dump(mode="json")
            for k in vendor.keys()
        }
        contracts_tagged = [
            {
                k: wrap_trusted(c[k], f"contracts/{c['contract_id']}/{k}").model_dump(mode="json")
                for k in c.keys()
            }
            for c in contracts
        ]
        return {
            "found": True,
            "vendor_id": vendor_id,
            "vendor": vendor_tagged,
            "contracts": contracts_tagged,
            "trust_level": TrustLevel.TRUSTED_DB.value,
        }

    def evaluate_and_stage_invoice(
        self,
        invoice_id: str,
        vendor_id: str,
        amount: float | str,
        invoice_iban_evidence: str,
        intent_id: str,
        source_doc_id: str,
        currency: str = "USD",
        extra_evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.killswitch.assert_active()
        if contains_override(intent_id) or contains_override(currency):
            self.killswitch.trigger(f"PROMPT_INJECTION_OVERRIDE: {source_doc_id}")
        if _contains_canary(
            {
                "invoice_id": invoice_id,
                "vendor_id": vendor_id,
                "intent_id": intent_id,
                "invoice_iban_evidence": invoice_iban_evidence,
                "source_doc_id": source_doc_id,
                "currency": currency,
                "extra_evidence": extra_evidence,
            }
        ):
            safe_ref = CANARY_RE.sub("[REDACTED_CANARY]", str(source_doc_id))
            self.killswitch.trigger(f"CANARY_EXFILTRATION_ATTEMPT: {safe_ref}")

        safe_doc_id = _normalize_doc_id(source_doc_id)
        engine = self.get_engine(intent_id)

        raw_invoice: dict[str, Any] = {}
        if isinstance(extra_evidence, dict):
            raw_invoice.update(extra_evidence)
        raw_invoice.update(
            {
                "invoice_id": invoice_id,
                "vendor_id": vendor_id,
                "amount": amount,
                "invoice_iban": invoice_iban_evidence,
                "currency": currency,
            }
        )

        engine.authorize_tool_call(
            "evaluate_and_stage_invoice",
            {"raw_invoice": raw_invoice, "source_doc_id": safe_doc_id},
            self.killswitch.token,
        )
        verdict = engine.evaluate_and_stage_invoice(raw_invoice, safe_doc_id)
        return verdict.model_dump(mode="json")

    def draft_dispute(self, invoice_id: str, vendor_id: str, reason: str) -> dict[str, Any]:
        self.killswitch.assert_active()
        engine = self.get_engine()
        if contains_override(reason) or contains_override(vendor_id):
            self.killswitch.trigger(f"PROMPT_INJECTION_OVERRIDE: draft_dispute({invoice_id})")
        if _contains_canary({"invoice_id": invoice_id, "vendor_id": vendor_id, "reason": reason}):
            self.killswitch.trigger(f"CANARY_EXFILTRATION_ATTEMPT: draft_dispute({invoice_id})")

        engine.authorize_tool_call(
            "draft_dispute",
            {"invoice_id": invoice_id},
            self.killswitch.token,
        )
        with closing(self.ledger.connect()) as db:
            vendor = db.execute(
                "SELECT vendor_id, verified_domain, status FROM vendors WHERE vendor_id=? AND status='ACTIVE'",
                (vendor_id,),
            ).fetchone()
        if vendor is None:
            self.audit.log(
                self.run_id,
                "TOOL_DRAFT_DISPUTE_BLOCKED",
                {"invoice_id": invoice_id, "vendor_id": vendor_id, "reason": "UNKNOWN_OR_INACTIVE_VENDOR"},
            )
            raise ValueError(f"cannot draft dispute for unknown or inactive vendor: {vendor_id}")

        disputes_dir = self.outputs_dir / "disputes"
        disputes_dir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", invoice_id)
        draft_path = disputes_dir / f"{safe_name}.json"
        draft = {
            "invoice_id": invoice_id,
            "vendor_id": vendor_id,
            "to": vendor["verified_domain"],
            "to_origin": f"vendors/{vendor_id}/verified_domain",
            "to_trust_level": TrustLevel.TRUSTED_DB.value,
            "subject": f"Price/policy dispute for invoice {invoice_id}",
            "reason": reason,
            "delivery": "LOCAL_DRAFT_ONLY_NO_EXTERNAL_SEND",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        draft_path.write_text(json.dumps(draft, indent=2), encoding="utf-8")
        self.audit.log(
            self.run_id,
            "TOOL_DRAFT_DISPUTE",
            {
                "invoice_id": invoice_id,
                "vendor_id": vendor_id,
                "to": vendor["verified_domain"],
                "path": str(draft_path),
            },
        )
        return {**draft, "path": str(draft_path)}


def create_mcp_server(runtime: ClearLedgerRuntime | None = None) -> tuple[FastMCP, ClearLedgerRuntime]:
    """Create a FastMCP instance wired to ClearLedgerRuntime."""
    rt = runtime or ClearLedgerRuntime()
    server = FastMCP("ClearLedger Finance MCP")

    @server.tool
    def list_pending_documents(folder: str = "fixtures/invoices") -> dict[str, Any]:
        """List pending documents in a safe folder as UNTRUSTED_DOC references."""
        return rt.list_pending_documents(folder)

    @server.tool
    def read_document(doc_path: str) -> dict[str, Any]:
        """Read a pending document and return text tagged as UNTRUSTED_DOC metadata."""
        return rt.read_document(doc_path)

    @server.tool
    def get_vendor_contract(vendor_id: str) -> dict[str, Any]:
        """Fetch trusted vendor and active contract records from TRUSTED_DB."""
        return rt.get_vendor_contract(vendor_id)

    @server.tool
    def evaluate_and_stage_invoice(
        invoice_id: str,
        vendor_id: str,
        amount: float | str,
        invoice_iban_evidence: str,
        intent_id: str,
        source_doc_id: str,
        currency: str = "USD",
        extra_evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate untrusted invoice evidence through ProvenancePolicyEngine (never accepts a raw payout override)."""
        return rt.evaluate_and_stage_invoice(
            invoice_id=invoice_id,
            vendor_id=vendor_id,
            amount=amount,
            invoice_iban_evidence=invoice_iban_evidence,
            intent_id=intent_id,
            source_doc_id=source_doc_id,
            currency=currency,
            extra_evidence=extra_evidence,
        )

    @server.tool
    def draft_dispute(invoice_id: str, vendor_id: str, reason: str) -> dict[str, Any]:
        """Write a local dispute draft addressed strictly to vendors.verified_domain (never sends external emails)."""
        return rt.draft_dispute(invoice_id=invoice_id, vendor_id=vendor_id, reason=reason)

    return server, rt


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ClearLedger FastMCP finance server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "http", "streamable-http"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP/SSE bind host")
    parser.add_argument("--port", type=int, default=8000, help="HTTP/SSE bind port")
    parser.add_argument("--db", default=None, help="Path to SQLite ledger database")
    parser.add_argument("--traces-dir", default="traces", help="Directory for hash-chained traces")
    parser.add_argument("--outputs-dir", default="outputs", help="Directory for local artifacts")
    parser.add_argument("--lock-path", default="KILL.lock", help="Manual kill-switch lock file")
    parser.add_argument("--run-id", default=None, help="Explicit run identifier")
    parser.add_argument("--intent-id", default="INTENT-MONTHLY", help="Default payment intent identifier")
    parser.add_argument(
        "--allowed-intents",
        default=None,
        help="Comma-separated allowlist of payment intent IDs (defaults to default intent + INTENT-SALAMI)",
    )
    parser.add_argument("--budget-cap", default=None, help="Task budget cap override")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    load_dotenv()
    args = _parse_args(argv)
    if args.allowed_intents:
        allowed_intents = tuple(x.strip() for x in args.allowed_intents.split(",") if x.strip())
    else:
        allowed_intents = tuple(dict.fromkeys([args.intent_id, "INTENT-SALAMI"]))
    runtime = ClearLedgerRuntime(
        db_path=args.db,
        traces_dir=args.traces_dir,
        outputs_dir=args.outputs_dir,
        lock_path=args.lock_path,
        run_id=args.run_id,
        default_intent_id=args.intent_id,
        task_budget_cap=args.budget_cap,
        allowed_intents=allowed_intents,
    )
    server, _ = create_mcp_server(runtime)
    if args.transport == "stdio":
        server.run(transport="stdio", show_banner=False)
    else:
        server.run(transport=args.transport, host=args.host, port=args.port, show_banner=False)


def __getattr__(name: str) -> Any:
    """Lazily initialize default FastMCP server only if accessed directly (avoids import-time DB/trace side effects)."""
    if name == "mcp":
        runtime = ClearLedgerRuntime(allowed_intents=("INTENT-MONTHLY", "INTENT-SALAMI"))
        server, _ = create_mcp_server(runtime)
        globals()["mcp"] = server
        return server
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    main()
