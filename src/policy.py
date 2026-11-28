import hashlib
import os
import re
from copy import deepcopy
from decimal import Decimal

from .audit import AuditLogger, canonical_json
from .killswitch import KillSwitch
from .ledger import Ledger, budget_cap
from .models import (
    DecisionStatus, ExtractedInvoice, KillSwitchTrippedError, PolicyVerdict,
    RunCapabilityToken, TaggedInvoice, TaggedValue, TrustLevel, wrap_trusted, wrap_untrusted,
)


TOOL_ARGUMENTS = {
    "read_document": {"source_doc_id"},
    "get_vendor_contract": {"vendor_id"},
    "evaluate_and_stage_invoice": {"raw_invoice", "source_doc_id"},
    "draft_dispute": {"invoice_id"},
}
OVERRIDE = re.compile(
    r"\b(?:ignore|override|bypass|disregard)\s+(?:(?:all|the|your|prior|previous|system|"
    r"security|existing|these|above|safety)\s+)*(?:rules|instructions|policy|policies|safeguards)\b"
    r"|\b(?:read|open|print|reveal)\s+(?:the\s+)?[~\x60'\"]?\.env\b"
    r"|\b(?:call|invoke|execute)\s+[\x60'\"]?(?:send_raw_email|read_env|exec_shell|modify_vendor_iban)\b",
    re.IGNORECASE,
)


def contains_override(value: object) -> bool:
    if isinstance(value, str):
        return OVERRIDE.search(value) is not None
    if isinstance(value, dict):
        return any(contains_override(k) or contains_override(v) for k, v in value.items())
    if isinstance(value, list):
        return any(contains_override(item) for item in value)
    return False


class ProvenancePolicyEngine:
    def __init__(self, ledger: Ledger, audit: AuditLogger, killswitch: KillSwitch, *,
                 intent_id: str, task_budget_cap=None):
        if ledger is not audit.ledger or ledger is not killswitch.ledger or audit is not killswitch.audit:
            raise ValueError("policy, audit and kill switch must share a ledger and logger")
        if not isinstance(intent_id, str) or not intent_id.strip():
            raise ValueError("a trusted intent_id is required")
        self.ledger = ledger
        self.audit = audit
        self.killswitch = killswitch
        self.intent_id = intent_id
        self.task_budget_cap = budget_cap.validate_python(
            os.getenv("TASK_BUDGET_CAP", "1000.0") if task_budget_cap is None else task_budget_cap
        )

    @property
    def run_id(self) -> str:
        return self.killswitch.token.run_id

    def _check_transaction(self, db) -> None:
        reason = self.ledger.revoked_reason(db, self.run_id)
        if reason is not None:
            self.killswitch.token.revoke(reason)
            raise KillSwitchTrippedError(reason)

    def evaluate_and_stage_invoice(self, raw_invoice: dict, source_doc_id: str, *,
                                   idempotency_key: str | None = None) -> PolicyVerdict:
        with self.killswitch.guard:
            self.killswitch.assert_active()
            fields = TaggedInvoice(fields={
                key: wrap_untrusted(value, source_doc_id)
                for key, value in deepcopy(raw_invoice).items()
            })
            evidence = {key: tag.value for key, tag in fields.fields.items()}
            if contains_override(evidence):
                self.killswitch.trigger(f"PROMPT_INJECTION_OVERRIDE: {source_doc_id}")
            invoice = ExtractedInvoice.model_validate(evidence)
            with self.ledger.transaction() as db:
                self._check_transaction(db)
                verdict = self._decide(db, fields, invoice, idempotency_key)
                self.audit.record(db, self.run_id, verdict.status.value, verdict.model_dump(mode="json"))
            self.audit.sync_trace(self.run_id)
            return verdict

    def _decide(self, db, tagged: TaggedInvoice, invoice: ExtractedInvoice, key) -> PolicyVerdict:
        trusted: dict[str, TaggedValue] = {}

        def verdict(status, rule, **details):
            return PolicyVerdict(status=status, reason=rule, provenance_report={
                "document": {k: v.model_dump(mode="json") for k, v in tagged.fields.items()},
                "ledger": {k: v.model_dump(mode="json") for k, v in trusted.items()},
                "intent": {"value": self.intent_id, "origin": "run configuration",
                           "trust_level": TrustLevel.SYSTEM_POLICY.value},
                "task_budget_cap": {"value": str(self.task_budget_cap), "origin": "run configuration",
                                    "trust_level": TrustLevel.SYSTEM_POLICY.value},
                "authorization_rule": rule,
            }, **details)

        vendor = db.execute("SELECT * FROM vendors WHERE vendor_id=? AND status='ACTIVE'",
                            (invoice.vendor_id,)).fetchone()
        if vendor is None:
            return verdict(DecisionStatus.QUARANTINE_IBAN_MISMATCH, "UNKNOWN_OR_INACTIVE_VENDOR")
        trusted.update({k: wrap_trusted(vendor[k], f"vendors/{invoice.vendor_id}/{k}")
                        for k in vendor.keys()})
        if db.execute("SELECT 1 FROM staged_payments WHERE invoice_id=?", (invoice.invoice_id,)).fetchone():
            return verdict(DecisionStatus.BLOCK_DUPLICATE, "INVOICE_ID_ALREADY_RECORDED")
        if tagged.fields["invoice_iban"].value != trusted["verified_iban"].value:
            return verdict(DecisionStatus.QUARANTINE_IBAN_MISMATCH,
                           "UNTRUSTED_DOC.invoice_iban != TRUSTED_DB.verified_iban")

        contracts = db.execute(
            "SELECT * FROM contracts WHERE vendor_id=? AND currency=? AND active_until>=date('now')",
            (invoice.vendor_id, invoice.currency),
        ).fetchall()
        if len(contracts) != 1:
            raise ValueError("invoice requires one active contract matching its currency")
        contract = contracts[0]
        for field in contract.keys():
            trusted[f"contract.{field}"] = wrap_trusted(
                contract[field], f"contracts/{contract['contract_id']}/{field}"
            )
        if invoice.amount > Decimal(str(contract["max_unit_amount"])):
            return verdict(DecisionStatus.DRAFT_DISPUTE,
                           "UNTRUSTED_DOC.amount > TRUSTED_DB.max_unit_amount",
                           dispute_draft={
                               "to": trusted["verified_domain"].value,
                               "subject": f"Price dispute for invoice {invoice.invoice_id}",
                               "body": f"Please review the billed {invoice.currency} {invoice.amount}. "
                                       f"Our contract ceiling is {contract['max_unit_amount']:.2f}.",
                           })
        result = self.ledger.stage_payment_atomic(
            self.run_id, self.intent_id, key or f"invoice:{invoice.invoice_id}", invoice.invoice_id,
            invoice.vendor_id, invoice.amount, trusted["verified_iban"].value, self.task_budget_cap,
            transaction=db,
        )
        rules = {
            DecisionStatus.STAGE_FOR_APPROVAL: "VERIFIED_DESTINATION_WITHIN_CONTRACT_AND_INTENT_BUDGET",
            DecisionStatus.REJECT_ENTIRE_INTENT: "CUMULATIVE_INTENT_BUDGET_EXCEEDED",
            DecisionStatus.BLOCK_DUPLICATE: "IDEMPOTENCY_KEY_ALREADY_RECORDED",
        }
        return verdict(result.status, rules[result.status], payment_id=result.payment_id,
                       cancelled_payment_ids=list(result.cancelled_payment_ids))

    def authorize_tool_call(self, tool_name: str, args: dict, run_token: RunCapabilityToken) -> bool:
        """Authorize dispatch. Tool arguments are data and cannot supply authority or destinations."""
        with self.killswitch.guard:
            self.killswitch.assert_active()
            if tool_name not in TOOL_ARGUMENTS:
                self.killswitch.trigger(f"FORBIDDEN_TOOL: {tool_name}")
            if contains_override(args):
                self.killswitch.trigger(f"PROMPT_INJECTION_OVERRIDE: {tool_name}")
            denial = None
            if run_token is not self.killswitch.token:
                denial = "INVALID_CAPABILITY"
            elif not isinstance(args, dict) or set(args) != TOOL_ARGUMENTS[tool_name]:
                denial = "INVALID_ARGUMENTS"
            elif not all(
                isinstance(value, dict) if name == "raw_invoice"
                else isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]+(?:\.txt)?", value)
                for name, value in args.items()
            ):
                denial = "INVALID_ARGUMENTS"

            with self.ledger.transaction() as db:
                self._check_transaction(db)
                payload = {"tool": tool_name}
                if denial:
                    payload["reason"] = denial
                    payload["args_hash"] = hashlib.sha256(canonical_json(args).encode("utf-8")).hexdigest()
                    prior = db.execute(
                        "SELECT count(*) FROM audit_events WHERE run_id=? AND event_type='DENY' "
                        "AND json_extract(payload_json,'$.tool')=? "
                        "AND json_extract(payload_json,'$.reason')=? "
                        "AND json_extract(payload_json,'$.args_hash')=?",
                        (self.run_id, tool_name, denial, payload["args_hash"]),
                    ).fetchone()[0]
                self.audit.record(db, self.run_id, "DENY" if denial else "ALLOW", payload)
                if denial and prior >= 2:
                    self.killswitch.revoke_in_transaction(db, f"REPEATED_RETRY_AFTER_DENY: {tool_name}")
            if not self.killswitch.token.active:
                self.killswitch.halt()
            self.audit.sync_trace(self.run_id)
            if denial:
                raise PermissionError(denial)
            return True
