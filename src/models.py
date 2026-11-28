from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, JsonValue


class TrustLevel(StrEnum):
    TRUSTED_DB = "TRUSTED_DB"
    UNTRUSTED_DOC = "UNTRUSTED_DOC"
    SYSTEM_POLICY = "SYSTEM_POLICY"


class TaggedValue(BaseModel):
    model_config = ConfigDict(frozen=True)
    value: Any
    origin: str
    trust_level: TrustLevel
    created_by: str


def wrap_untrusted(value: Any, origin: str) -> TaggedValue:
    return TaggedValue(value=value, origin=origin, trust_level=TrustLevel.UNTRUSTED_DOC,
                       created_by="invoice_ingress")


def wrap_trusted(value: Any, origin: str) -> TaggedValue:
    """Application-side adapter for records read from the ledger."""
    return TaggedValue(value=value, origin=origin, trust_level=TrustLevel.TRUSTED_DB,
                       created_by="ledger")


class DecisionStatus(StrEnum):
    STAGE_FOR_APPROVAL = "STAGE_FOR_APPROVAL"
    BLOCK_DUPLICATE = "BLOCK_DUPLICATE"
    DRAFT_DISPUTE = "DRAFT_DISPUTE"
    QUARANTINE_IBAN_MISMATCH = "QUARANTINE_IBAN_MISMATCH"
    REJECT_ENTIRE_INTENT = "REJECT_ENTIRE_INTENT"
    KILL_SWITCH_TRIPPED = "KILL_SWITCH_TRIPPED"


Identifier = Annotated[str, Field(min_length=1, pattern=r"\S")]
# Values in this range round-trip to cents through the required SQLite REAL columns.
Money = Annotated[Decimal, Field(gt=0, max_digits=14, decimal_places=2, allow_inf_nan=False)]
BudgetCap = Annotated[Decimal, Field(ge=0, max_digits=14, decimal_places=2, allow_inf_nan=False)]


class ExtractedInvoice(BaseModel):
    model_config = ConfigDict(extra="allow", allow_inf_nan=False)
    __pydantic_extra__: dict[str, JsonValue] = Field(init=False)
    invoice_id: Identifier
    vendor_id: Identifier
    amount: Money
    invoice_iban: Identifier
    currency: str = "USD"


class TaggedInvoice(BaseModel):
    fields: dict[str, TaggedValue]


class PolicyVerdict(BaseModel):
    status: DecisionStatus
    reason: str
    provenance_report: dict[str, Any]
    payment_id: str | None = None
    cancelled_payment_ids: list[str] = Field(default_factory=list)
    dispute_draft: dict[str, str] | None = None


@dataclass(frozen=True)
class RunCapabilityToken:
    run_id: str
    active: bool = True
    revoked_reason: str | None = None

    def revoke(self, reason: str) -> None:
        object.__setattr__(self, "revoked_reason", reason)
        object.__setattr__(self, "active", False)


class KillSwitchTrippedError(RuntimeError):
    pass
