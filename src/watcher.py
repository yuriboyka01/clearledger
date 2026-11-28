"""Persistent, exact-byte inbox claims for the unattended agent."""

from __future__ import annotations

import asyncio
import hashlib
import math
import os
import sqlite3
import stat
from collections.abc import AsyncIterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from .mcp_server import ClearLedgerRuntime
from .models import KillSwitchTrippedError

INBOX_EXTENSIONS = frozenset({".txt", ".json", ".csv", ".html", ".eml"})
MAX_DOCUMENT_BYTES = 10 * 1024 * 1024


def inbox_db_path(inbox: Path) -> Path:
    return inbox / ".clearledger-inbox.sqlite3"


def valid_inbox_name(name: str) -> bool:
    # Uploaded files and polled files follow the same basename rules.
    return bool(
        name and not name.startswith((".", "~")) and not name.endswith((" ", "."))
        and not any(char in name for char in '<>:"/\\|?*')
        and not any(ord(char) < 32 for char in name)
        and len(name) <= 200 and Path(name).suffix.lower() in INBOX_EXTENSIONS
        and not Path(name).is_reserved()
    )


@dataclass(frozen=True)
class InboxDocument:
    path: Path
    sha256: str


class InboxWatcher:
    def __init__(
        self, inbox: Path, runtime: ClearLedgerRuntime, *,
        poll_interval: float = 1.0, max_cycles: int | None = None,
    ) -> None:
        if not math.isfinite(poll_interval) or poll_interval < 0:
            raise ValueError("poll interval must be finite and non-negative")
        if max_cycles is not None and max_cycles < 1:
            raise ValueError("max cycles must be at least one")
        self.inbox = inbox.resolve(strict=True)
        if not self.inbox.is_dir():
            raise ValueError("watch path must be a directory")
        self.runtime = runtime
        self.poll_interval = poll_interval
        self.max_cycles = max_cycles
        self.changed = asyncio.Event()
        self.inbox_key = os.path.normcase(str(self.inbox))
        with runtime.ledger.transaction() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS processed_inbox_files (
                    inbox_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    claimed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    outcome TEXT,
                    PRIMARY KEY (inbox_path, sha256)
                )
            """)

    def wake(self) -> None:
        self.changed.set()

    def _hash_candidate(self, path: Path) -> str | None:
        try:
            before = path.lstat()
            if (not stat.S_ISREG(before.st_mode)
                    or getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                    or before.st_size > MAX_DOCUMENT_BYTES):
                return None
            with path.open("rb") as source:
                opened = os.fstat(source.fileno())
                if not os.path.samestat(before, opened):
                    return None
                data = source.read(MAX_DOCUMENT_BYTES + 1)
                after = os.fstat(source.fileno())
        except OSError:
            return None
        if len(data) != before.st_size or after.st_mtime_ns != before.st_mtime_ns or after.st_size != before.st_size:
            return None
        return hashlib.sha256(data).hexdigest()

    def _try_claim(self, document: InboxDocument) -> bool:
        # Persist the claim before invoking MCP. An interrupted claim stays reserved:
        # replaying it after a crash could repeat a committed payment or provider call.
        with self.runtime.ledger.transaction() as db:
            inserted = db.execute(
                "INSERT OR IGNORE INTO processed_inbox_files (inbox_path, sha256, filename, run_id)"
                " VALUES (?, ?, ?, ?)",
                (self.inbox_key, document.sha256, document.path.name, self.runtime.run_id),
            )
            return inserted.rowcount == 1

    def finish(self, document: InboxDocument, outcome: str) -> None:
        with self.runtime.ledger.transaction() as db:
            db.execute(
                "UPDATE processed_inbox_files SET outcome = ? WHERE inbox_path = ? AND sha256 = ? AND run_id = ?",
                (outcome, self.inbox_key, document.sha256, self.runtime.run_id),
            )

    def release_changed_file(self, document: InboxDocument) -> None:
        with self.runtime.ledger.transaction() as db:
            db.execute(
                "DELETE FROM processed_inbox_files WHERE inbox_path = ? AND sha256 = ? AND run_id = ?"
                " AND outcome IS NULL",
                (self.inbox_key, document.sha256, self.runtime.run_id),
            )

    def already_seen(self, sha256: str) -> bool:
        with closing(self.runtime.ledger.connect()) as db:
            return db.execute(
                "SELECT 1 FROM processed_inbox_files WHERE inbox_path = ? AND sha256 = ?",
                (self.inbox_key, sha256),
            ).fetchone() is not None

    async def documents(self) -> AsyncIterator[InboxDocument]:
        cycle = 0
        while self.max_cycles is None or cycle < self.max_cycles:
            self.changed.clear()
            self.runtime.killswitch.assert_active()
            for path in sorted(self.inbox.iterdir()):
                if not valid_inbox_name(path.name):
                    continue
                self.runtime.killswitch.assert_active()
                digest = await asyncio.to_thread(self._hash_candidate, path)
                if digest is not None:
                    self.runtime.killswitch.assert_active()
                    document = InboxDocument(path, digest)
                    if self._try_claim(document):
                        yield document
            cycle += 1
            if cycle == self.max_cycles:
                return
            if self.poll_interval == 0:
                await asyncio.sleep(0)
            else:
                try:
                    await asyncio.wait_for(self.changed.wait(), timeout=self.poll_interval)
                except TimeoutError:
                    pass

    async def monitor_lock(self, pipeline: asyncio.Task) -> None:
        while self.runtime.killswitch.token.active:
            try:
                if self.runtime.killswitch.lock_path.exists():
                    self.runtime.killswitch.assert_active()
            except KillSwitchTrippedError:
                pipeline.cancel()
                return
            await asyncio.sleep(0.05)
