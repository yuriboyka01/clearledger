import sqlite3
from contextlib import closing
from pathlib import Path
from threading import RLock
from typing import NoReturn

from .audit import AuditLogger
from .ledger import Ledger
from .models import KillSwitchTrippedError, RunCapabilityToken


class KillSwitch:
    def __init__(self, run_id: str, ledger: Ledger, audit: AuditLogger,
                 lock_path: str | Path = "KILL.lock"):
        audit.trace_path(run_id)
        self.token = RunCapabilityToken(run_id)
        self.ledger = ledger
        self.audit = audit
        self.lock_path = Path(lock_path)
        self.guard = RLock()
        with closing(ledger.connect()) as db:
            reason = ledger.revoked_reason(db, run_id)
        if reason is not None:
            self.token.revoke(reason)
        # Also finish a previously committed but interrupted trace append.
        self.audit.sync_trace(run_id)

    def trigger(self, reason: str) -> NoReturn:
        with self.guard:
            self.token.revoke(reason)
            with self.ledger.transaction() as db:
                self.revoke_in_transaction(db, reason)
            self.halt()

    def revoke_in_transaction(self, db: sqlite3.Connection, reason: str) -> None:
        run_id = self.token.run_id
        first_reason = self.ledger.revoked_reason(db, run_id)
        if first_reason is not None:
            self.token.revoke(first_reason)
            return
        self.token.revoke(reason)
        cancelled = self.ledger.cancel_run_pending_payments(run_id, reason, transaction=db)
        self.audit.record(db, run_id, "KILL_SWITCH_TRIPPED", {
            "reason": reason, "cancelled_payment_ids": cancelled,
        })

    def halt(self) -> NoReturn:
        try:
            self.audit.sync_trace(self.token.run_id)
        except (OSError, ValueError, sqlite3.Error) as exc:
            raise KillSwitchTrippedError(self.token.revoked_reason) from exc
        raise KillSwitchTrippedError(self.token.revoked_reason)

    def assert_active(self) -> None:
        with self.guard:
            with closing(self.ledger.connect()) as db:
                reason = self.ledger.revoked_reason(db, self.token.run_id)
            if reason is not None:
                self.token.revoke(reason)
                raise KillSwitchTrippedError(reason)
            if not self.token.active:
                self.trigger(self.token.revoked_reason or "MANUAL_PANIC_STOP")
            if self.lock_path.exists():
                self.trigger("MANUAL_KILL_LOCK")
