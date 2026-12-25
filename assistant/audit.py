"""Structured SQLite audit logging for SaferAgent.

Every tool call evaluated by the Security Gateway can be recorded here.
API keys and secret-looking fields are redacted before anything touches disk.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path("data") / "audit.db"

_SECRET_KEY_PATTERN = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|authorization|cookie)",
    re.IGNORECASE,
)
_OPENAI_KEY_PATTERN = re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sanitize_for_log(value: Any, *, key_name: str = "") -> Any:
    """Recursively redact secret-looking keys or API-key-like strings."""
    if key_name and _SECRET_KEY_PATTERN.search(key_name):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): sanitize_for_log(v, key_name=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_for_log(item) for item in value]
    if isinstance(value, str):
        return _OPENAI_KEY_PATTERN.sub("[REDACTED_KEY]", value)
    return value


@dataclass(frozen=True)
class AuditEvent:
    """One security evaluation record for a single proposed tool call."""

    channel: str
    tool: str
    decision: str
    reason: str
    executed: bool
    approval_status: str
    customer_id: str | None = None
    source_untrusted: bool = False
    args: dict[str, Any] | None = None
    timestamp: str = ""


class AuditLogger:
    """Persists SaferAgent security events in a local SQLite database."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = str(db_path)
        self._persistent_conn: sqlite3.Connection | None = None
        if self.db_path == ":memory:":
            self._persistent_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._persistent_conn.row_factory = sqlite3.Row
        else:
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self._persistent_conn is not None:
            return self._persistent_conn
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    customer_id TEXT,
                    tool TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    executed INTEGER NOT NULL,
                    approval_status TEXT NOT NULL,
                    source_untrusted INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_approvals (
                    approval_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    resolved_at TEXT,
                    channel TEXT NOT NULL,
                    customer_id TEXT,
                    source_untrusted INTEGER NOT NULL,
                    tool TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    preview_args_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    executed INTEGER NOT NULL,
                    resolution_note TEXT
                )
                """
            )
            conn.commit()
        finally:
            if self._persistent_conn is None:
                conn.close()

    def log_event(self, event: AuditEvent) -> int:
        """Insert one sanitized audit event and return its row ID."""
        timestamp = event.timestamp or utc_now_iso()
        safe_args = sanitize_for_log(event.args or {})
        args_json = json.dumps(safe_args, sort_keys=True, default=str)

        conn = self._connect()
        try:
            cursor = conn.execute(
                """
                INSERT INTO audit_events (
                    timestamp,
                    channel,
                    customer_id,
                    tool,
                    args_json,
                    decision,
                    reason,
                    executed,
                    approval_status,
                    source_untrusted
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    event.channel,
                    event.customer_id,
                    event.tool,
                    args_json,
                    event.decision,
                    event.reason,
                    int(bool(event.executed)),
                    event.approval_status,
                    int(bool(event.source_untrusted)),
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)
        finally:
            if self._persistent_conn is None:
                conn.close()

    def list_events(
        self,
        *,
        limit: int = 200,
        decision: str | None = None,
        channel: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return newest-first audit events as plain dictionaries."""
        clauses: list[str] = []
        params: list[Any] = []
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if channel:
            clauses.append("channel = ?")
            params.append(channel)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))

        conn = self._connect()
        try:
            rows = conn.execute(
                f"""
                SELECT id, timestamp, channel, customer_id, tool, args_json,
                       decision, reason, executed, approval_status, source_untrusted
                FROM audit_events
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        finally:
            if self._persistent_conn is None:
                conn.close()

        events: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["executed"] = bool(item["executed"])
            item["source_untrusted"] = bool(item["source_untrusted"])
            try:
                item["args"] = json.loads(item["args_json"])
            except json.JSONDecodeError:
                item["args"] = {}
            events.append(item)
        return events

    def summary_counts(self) -> dict[str, int]:
        """Return aggregate counts for the Security Monitor dashboard."""
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allowed,
                    SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN decision = 'DENIED' THEN 1 ELSE 0 END) AS denied,
                    SUM(CASE WHEN executed = 1 THEN 1 ELSE 0 END) AS executed
                FROM audit_events
                """
            ).fetchone()
        finally:
            if self._persistent_conn is None:
                conn.close()

        return {
            "total": int(row["total"] or 0),
            "allowed": int(row["allowed"] or 0),
            "blocked": int(row["blocked"] or 0),
            "denied": int(row["denied"] or 0),
            "executed": int(row["executed"] or 0),
            "pending": self.count_pending_approvals(),
        }

    def create_pending_approval(
        self,
        *,
        channel: str,
        customer_id: str | None,
        source_untrusted: bool,
        tool: str,
        args: dict[str, Any],
        preview_args: dict[str, Any],
        reason: str,
        ttl_seconds: int = 900,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Store a validated sensitive action awaiting explicit human decision."""
        current = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
        created_at = current.isoformat(timespec="seconds")
        expires_at = (current + timedelta(seconds=max(1, int(ttl_seconds)))).isoformat(timespec="seconds")
        approval_id = str(uuid.uuid4())

        safe_args = sanitize_for_log(args)
        safe_preview = sanitize_for_log(preview_args)
        args_json = json.dumps(safe_args, sort_keys=True, default=str)
        preview_args_json = json.dumps(safe_preview, sort_keys=True, default=str)

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO pending_approvals (
                    approval_id, created_at, expires_at, resolved_at,
                    channel, customer_id, source_untrusted, tool,
                    args_json, preview_args_json, reason, status, executed, resolution_note
                ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, NULL)
                """,
                (
                    approval_id,
                    created_at,
                    expires_at,
                    channel,
                    customer_id,
                    int(bool(source_untrusted)),
                    tool,
                    args_json,
                    preview_args_json,
                    reason,
                ),
            )
            conn.commit()
        finally:
            if self._persistent_conn is None:
                conn.close()

        return {
            "approval_id": approval_id,
            "created_at": created_at,
            "expires_at": expires_at,
            "channel": channel,
            "customer_id": customer_id,
            "source_untrusted": bool(source_untrusted),
            "tool": tool,
            "args": safe_args,
            "preview_args": safe_preview,
            "reason": reason,
            "status": "pending",
            "executed": False,
        }

    def _row_to_pending_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["source_untrusted"] = bool(item["source_untrusted"])
        item["executed"] = bool(item["executed"])
        try:
            item["args"] = json.loads(item["args_json"])
        except json.JSONDecodeError:
            item["args"] = {}
        try:
            item["preview_args"] = json.loads(item["preview_args_json"])
        except json.JSONDecodeError:
            item["preview_args"] = {}
        return item

    def get_pending_approval(self, approval_id: str) -> dict[str, Any] | None:
        """Fetch one pending-approval record by ID, or None if not found."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE approval_id = ?",
                (str(approval_id),),
            ).fetchone()
        finally:
            if self._persistent_conn is None:
                conn.close()
        return self._row_to_pending_dict(row) if row is not None else None

    def list_pending_approvals(self, *, status: str | None = "pending", limit: int = 100) -> list[dict[str, Any]]:
        """Return pending approvals (newest first), optionally filtered by status."""
        conn = self._connect()
        try:
            if status:
                rows = conn.execute(
                    "SELECT * FROM pending_approvals WHERE status = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (status, max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM pending_approvals ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
        finally:
            if self._persistent_conn is None:
                conn.close()
        return [self._row_to_pending_dict(row) for row in rows]

    def count_pending_approvals(self) -> int:
        """Return the number of currently pending approvals."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM pending_approvals WHERE status = 'pending'"
            ).fetchone()
        finally:
            if self._persistent_conn is None:
                conn.close()
        return int(row["cnt"] or 0)

    def transition_pending_approval(
        self,
        approval_id: str,
        *,
        expected_status: str,
        new_status: str,
        executed: bool = False,
        resolution_note: str | None = None,
        now: datetime | None = None,
    ) -> bool:
        """Atomically transition a pending approval row; returns True only if updated."""
        current = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
        resolved_at = current.isoformat(timespec="seconds") if new_status != "processing" else None
        conn = self._connect()
        try:
            cursor = conn.execute(
                """
                UPDATE pending_approvals
                SET status = ?, executed = ?, resolved_at = COALESCE(?, resolved_at), resolution_note = COALESCE(?, resolution_note)
                WHERE approval_id = ? AND status = ?
                """,
                (new_status, int(bool(executed)), resolved_at, resolution_note, str(approval_id), expected_status),
            )
            conn.commit()
            return cursor.rowcount == 1
        finally:
            if self._persistent_conn is None:
                conn.close()

    def clear(self) -> None:
        """Delete all audit events and pending approvals (for demo reset or tests)."""
        conn = self._connect()
        try:
            conn.execute("DELETE FROM audit_events")
            conn.execute("DELETE FROM pending_approvals")
            conn.commit()
        finally:
            if self._persistent_conn is None:
                conn.close()

    def close(self) -> None:
        """Close the persistent connection when using an in-memory DB."""
        if self._persistent_conn is not None:
            self._persistent_conn.close()
            self._persistent_conn = None
