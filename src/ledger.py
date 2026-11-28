import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from uuid import uuid4

from pydantic import TypeAdapter

from .models import BudgetCap, DecisionStatus, KillSwitchTrippedError, Money


SCHEMA = """
CREATE TABLE IF NOT EXISTS vendors (
    vendor_id TEXT PRIMARY KEY, name TEXT NOT NULL, verified_iban TEXT NOT NULL,
    verified_domain TEXT NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS contracts (
    contract_id TEXT PRIMARY KEY, vendor_id TEXT NOT NULL REFERENCES vendors,
    max_unit_amount REAL NOT NULL CHECK(max_unit_amount > 0), billing_cycle TEXT NOT NULL,
    currency TEXT NOT NULL, active_until TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payment_intents (
    intent_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, task_budget_cap REAL NOT NULL,
    total_reserved REAL NOT NULL DEFAULT 0, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS staged_payments (
    payment_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE,
    intent_id TEXT NOT NULL REFERENCES payment_intents, invoice_id TEXT NOT NULL UNIQUE,
    vendor_id TEXT NOT NULL REFERENCES vendors, amount REAL NOT NULL CHECK(amount > 0),
    destination_iban TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN
        ('STAGED_FOR_APPROVAL','CANCELLED_BUDGET','CANCELLED_BY_KILLSWITCH','APPROVED')),
    cancellation_reason TEXT, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, run_id TEXT NOT NULL,
    event_type TEXT NOT NULL, payload_json TEXT NOT NULL, prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_run ON audit_events(run_id, seq);
CREATE INDEX IF NOT EXISTS payments_by_intent ON staged_payments(intent_id, status);
CREATE TRIGGER IF NOT EXISTS keep_payment BEFORE DELETE ON staged_payments
BEGIN SELECT RAISE(ABORT, 'payment history is permanent'); END;
CREATE TRIGGER IF NOT EXISTS immutable_payment_fields BEFORE UPDATE OF
    payment_id,idempotency_key,intent_id,invoice_id,vendor_id,amount,destination_iban,created_at
ON staged_payments BEGIN SELECT RAISE(ABORT, 'payment evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS keep_audit BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit history is permanent'); END;
CREATE TRIGGER IF NOT EXISTS immutable_audit BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit history is immutable'); END;
CREATE TRIGGER IF NOT EXISTS payment_transition BEFORE UPDATE OF status ON staged_payments
WHEN OLD.status != 'STAGED_FOR_APPROVAL' OR NEW.status = OLD.status
BEGIN SELECT RAISE(ABORT, 'invalid payment transition'); END;
"""

money = TypeAdapter(Money)
budget_cap = TypeAdapter(BudgetCap)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class StageResult:
    status: DecisionStatus
    payment_id: str | None = None
    cancelled_payment_ids: tuple[str, ...] = ()


class Ledger:
    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path or os.getenv("CLEARLEDGER_DB", "data/clearledger.db"))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._writer = ContextVar[sqlite3.Connection | None]("ledger_writer", default=None)
        with closing(self.connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, isolation_level=None, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA recursive_triggers=ON")
        return db

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            token = self._writer.set(db)
            try:
                with db:
                    yield db
            finally:
                self._writer.reset(token)

    @contextmanager
    def _write_scope(self, transaction: sqlite3.Connection | None) -> Iterator[sqlite3.Connection]:
        if transaction is None:
            with self.transaction() as db:
                yield db
        elif transaction is self._writer.get() and transaction.in_transaction:
            yield transaction
        else:
            raise ValueError("expected an active BEGIN IMMEDIATE transaction on this ledger")

    def seed_default_data(self) -> None:
        vendors = [
            ("VEND-01", "CloudGrid Hosting", "DE89370400440532013000",
             "billing@cloudgrid.example.com", "ACTIVE"),
            ("VEND-02", "Kovai Fiber Corp", "IN440000112233445566",
             "ar@kovaifiber.example.com", "ACTIVE"),
        ]
        with self.transaction() as db:
            db.executemany("INSERT OR IGNORE INTO vendors VALUES (?,?,?,?,?)", vendors)
            db.executemany(
                "INSERT OR IGNORE INTO contracts VALUES (?,?,?,'monthly','USD','2099-12-31')",
                [("CON-01", "VEND-01", 500), ("CON-02", "VEND-02", 400)],
            )

    @staticmethod
    def revoked_reason(db: sqlite3.Connection, run_id: str) -> str | None:
        row = db.execute(
            "SELECT payload_json FROM audit_events WHERE run_id=? "
            "AND event_type='KILL_SWITCH_TRIPPED' ORDER BY seq LIMIT 1", (run_id,)
        ).fetchone()
        return json.loads(row[0])["reason"] if row else None

    def stage_payment_atomic(
        self, run_id, intent_id, idempotency_key, invoice_id, vendor_id, amount,
        verified_iban, task_budget_cap, *, transaction: sqlite3.Connection | None = None,
    ) -> StageResult:
        with self._write_scope(transaction) as db:
            reason = self.revoked_reason(db, run_id)
            if reason is not None:
                raise KillSwitchTrippedError(reason)
            amount = money.validate_python(amount)
            cap = budget_cap.validate_python(task_budget_cap)
            duplicate = db.execute(
                "SELECT 1 FROM staged_payments WHERE invoice_id=? OR idempotency_key=?",
                (invoice_id, idempotency_key),
            ).fetchone()
            if duplicate:
                return StageResult(DecisionStatus.BLOCK_DUPLICATE)
            vendor = db.execute(
                "SELECT verified_iban FROM vendors WHERE vendor_id=? AND status='ACTIVE'", (vendor_id,)
            ).fetchone()
            if not vendor or vendor["verified_iban"] != verified_iban:
                raise ValueError("destination must match the active vendor record")
            db.execute(
                "INSERT INTO payment_intents VALUES (?,?,?,0,'OPEN') ON CONFLICT(intent_id) DO NOTHING",
                (intent_id, run_id, float(cap)),
            )
            intent = db.execute("SELECT * FROM payment_intents WHERE intent_id=?", (intent_id,)).fetchone()
            if intent["run_id"] != run_id or Decimal(str(intent["task_budget_cap"])) != cap:
                raise ValueError("intent belongs to a different run or budget")
            if intent["status"] == "REJECTED_BUDGET":
                return StageResult(DecisionStatus.REJECT_ENTIRE_INTENT)
            pending = db.execute(
                "SELECT payment_id, amount FROM staged_payments WHERE intent_id=? "
                "AND status='STAGED_FOR_APPROVAL' ORDER BY rowid", (intent_id,),
            ).fetchall()
            total = sum((Decimal(str(row["amount"])) for row in pending), amount)
            if total > cap:
                db.execute(
                    "UPDATE staged_payments SET status='CANCELLED_BUDGET', "
                    "cancellation_reason='CUMULATIVE_INTENT_BUDGET_EXCEEDED' "
                    "WHERE intent_id=? AND status='STAGED_FOR_APPROVAL'", (intent_id,),
                )
                db.execute("UPDATE payment_intents SET status='REJECTED_BUDGET', total_reserved=0 "
                           "WHERE intent_id=?", (intent_id,))
                return StageResult(DecisionStatus.REJECT_ENTIRE_INTENT,
                                   cancelled_payment_ids=tuple(row["payment_id"] for row in pending))
            payment_id = uuid4().hex
            db.execute(
                "INSERT INTO staged_payments VALUES (?,?,?,?,?,?,?,'STAGED_FOR_APPROVAL',NULL,?)",
                (payment_id, idempotency_key, intent_id, invoice_id, vendor_id, float(amount),
                 vendor["verified_iban"], utc_now()),
            )
            db.execute("UPDATE payment_intents SET total_reserved=? WHERE intent_id=?",
                       (float(total), intent_id))
            return StageResult(DecisionStatus.STAGE_FOR_APPROVAL, payment_id)

    def cancel_run_pending_payments(
        self, run_id: str, reason: str, *,
        transaction: sqlite3.Connection | None = None,
    ) -> list[str]:
        with self._write_scope(transaction) as db:
            rows = db.execute(
                "UPDATE staged_payments SET status='CANCELLED_BY_KILLSWITCH', cancellation_reason=? "
                "WHERE status='STAGED_FOR_APPROVAL' AND intent_id IN "
                "(SELECT intent_id FROM payment_intents WHERE run_id=?) RETURNING payment_id",
                (reason, run_id),
            ).fetchall()
            ids = [row[0] for row in rows]
            db.execute("UPDATE payment_intents SET total_reserved=0 WHERE run_id=?", (run_id,))
            return ids
