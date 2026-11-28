import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path, PureWindowsPath

from .ledger import Ledger, utc_now


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False)


def digest(previous: str, event: dict) -> str:
    return hashlib.sha256((previous + canonical_json(event)).encode("utf-8")).hexdigest()


def trace_record(event: dict, previous: str, event_hash: str) -> bytes:
    return (canonical_json({**event, "prev_hash": previous, "event_hash": event_hash})
            + "\n").encode("utf-8")


def verify_chain(jsonl_path: str | Path, *, expected_head: str | None = None) -> bool:
    """Verify canonical bytes and per-run linkage. A trusted head anchors completeness."""
    previous = "GENESIS"
    run_id = None
    try:
        with Path(jsonl_path).open("rb") as trace:
            for raw in trace:
                record = json.loads(raw)
                previous_in_file = record.pop("prev_hash")
                claimed = record.pop("event_hash")
                if set(record) != {"run_id", "timestamp", "event_type", "payload"}:
                    return False
                if run_id is None:
                    run_id = record["run_id"]
                if (record["run_id"] != run_id or previous_in_file != previous
                        or claimed != digest(previous, record)
                        or raw != trace_record(record, previous, claimed)):
                    return False
                previous = claimed
        return previous != "GENESIS" and (expected_head is None or previous == expected_head)
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError):
        return False


class AuditLogger:
    verify_chain = staticmethod(verify_chain)

    def __init__(self, ledger: Ledger, traces_dir: str | Path = "traces"):
        self.ledger = ledger
        self.traces_dir = Path(traces_dir)
        self.traces_dir.mkdir(parents=True, exist_ok=True)

    def trace_path(self, run_id: str) -> Path:
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", run_id)
                or PureWindowsPath(run_id + ".jsonl").is_reserved()):
            raise ValueError("invalid trace run_id")
        return self.traces_dir / f"{run_id}.jsonl"

    def record(self, db: sqlite3.Connection, run_id: str, event_type: str, payload: dict) -> None:
        """Add the audit row in the same transaction as the decision it records."""
        self.trace_path(run_id)
        previous_row = db.execute(
            "SELECT event_hash FROM audit_events WHERE run_id=? ORDER BY seq DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        previous = previous_row[0] if previous_row else "GENESIS"
        event = dict(timestamp=utc_now(), run_id=run_id, event_type=event_type, payload=payload)
        db.execute(
            "INSERT INTO audit_events(timestamp,run_id,event_type,payload_json,prev_hash,event_hash) "
            "VALUES (?,?,?,?,?,?)",
            (event["timestamp"], run_id, event_type, canonical_json(payload), previous,
             digest(previous, event)),
        )

    def log(self, run_id: str, event_type: str, payload: dict) -> None:
        with self.ledger.transaction() as db:
            self.record(db, run_id, event_type, payload)
        self.sync_trace(run_id)

    def sync_trace(self, run_id: str) -> None:
        """Replay committed rows after interruption, serializing appenders via SQLite."""
        path = self.trace_path(run_id)
        with self.ledger.transaction() as db, path.open("a+b") as trace:
            trace.seek(0)
            rows = db.execute("SELECT * FROM audit_events WHERE run_id=? ORDER BY seq", (run_id,))
            for row in rows:
                event = dict(timestamp=row["timestamp"], run_id=run_id, event_type=row["event_type"],
                             payload=json.loads(row["payload_json"]))
                expected = trace_record(event, row["prev_hash"], row["event_hash"])
                existing = trace.readline()
                if existing == expected:
                    continue
                if not expected.startswith(existing):
                    raise ValueError("trace differs from committed audit history")
                trace.write(expected[len(existing):])
            if trace.read(1):
                raise ValueError("trace extends beyond committed audit history")
            trace.flush()
            os.fsync(trace.fileno())
