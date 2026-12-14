"""Tamper-evident SHA-256 hash-chained SQLite audit log and OpenTelemetry JSONL span exporter."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class ChainVerificationResult:
    valid: bool
    checked_entries: int
    broken_at_id: int | None = None
    error: str | None = None


def _compute_entry_hash(
    prev_hash: str,
    timestamp: str,
    event_type: str,
    trace_id: str,
    decision: str,
    risk_score: float,
    subject: str,
    summary: str,
    payload_json: str,
) -> str:
    canonical = "|".join(
        [
            prev_hash,
            timestamp,
            event_type,
            trace_id,
            decision,
            f"{risk_score:.6f}",
            subject,
            summary,
            payload_json,
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLogger:
    """Thread-safe SHA-256 hash-chained SQLite audit log + OTel JSONL span writer."""

    def __init__(
        self,
        db_path: str | Path = "trustplane_audit.db",
        otel_jsonl_path: str | Path | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.otel_jsonl_path = Path(otel_jsonl_path) if otel_jsonl_path else None
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        if self.db_path.parent and str(self.db_path.parent) not in ("", "."):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    span_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    subject TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def log_event(
        self,
        *,
        event_type: str,
        trace_id: str,
        span_id: str,
        decision: str,
        risk_score: float,
        subject: str,
        summary: str,
        payload: dict[str, Any],
        latency_ms: float = 0.0,
    ) -> dict[str, Any]:
        timestamp = datetime.now(UTC).isoformat()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)

        with self._lock:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(row["entry_hash"]) if row else GENESIS_HASH
                entry_hash = _compute_entry_hash(
                    prev_hash=prev_hash,
                    timestamp=timestamp,
                    event_type=event_type,
                    trace_id=trace_id,
                    decision=decision,
                    risk_score=risk_score,
                    subject=subject,
                    summary=summary,
                    payload_json=payload_json,
                )
                cursor = conn.execute(
                    """
                    INSERT INTO audit_events (
                        timestamp, event_type, trace_id, span_id, decision,
                        risk_score, subject, summary, payload_json, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        event_type,
                        trace_id,
                        span_id,
                        decision,
                        float(risk_score),
                        subject,
                        summary,
                        payload_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                event_id = cursor.lastrowid
                conn.commit()

            if self.otel_jsonl_path is not None:
                self._write_otel_span(
                    trace_id=trace_id,
                    span_id=span_id,
                    event_type=event_type,
                    decision=decision,
                    risk_score=risk_score,
                    subject=subject,
                    summary=summary,
                    latency_ms=latency_ms,
                    entry_hash=entry_hash,
                )

        return {
            "id": event_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "trace_id": trace_id,
            "span_id": span_id,
            "decision": decision,
            "risk_score": risk_score,
            "subject": subject,
            "summary": summary,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def _write_otel_span(
        self,
        *,
        trace_id: str,
        span_id: str,
        event_type: str,
        decision: str,
        risk_score: float,
        subject: str,
        summary: str,
        latency_ms: float,
        entry_hash: str,
    ) -> None:
        end_ns = time.time_ns()
        start_ns = max(0, end_ns - int(latency_ms * 1_000_000))
        span = {
            "traceId": trace_id,
            "spanId": span_id,
            "name": f"trustplane.{event_type}",
            "kind": "SPAN_KIND_SERVER",
            "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(end_ns),
            "attributes": [
                {"key": "trustplane.decision", "value": {"stringValue": decision}},
                {"key": "trustplane.risk_score", "value": {"doubleValue": float(risk_score)}},
                {"key": "trustplane.subject", "value": {"stringValue": subject}},
                {"key": "trustplane.summary", "value": {"stringValue": summary}},
                {"key": "trustplane.audit.entry_hash", "value": {"stringValue": entry_hash}},
            ],
            "status": {
                "code": "STATUS_CODE_ERROR" if decision == "block" else "STATUS_CODE_OK",
                "message": summary,
            },
        }
        assert self.otel_jsonl_path is not None
        if self.otel_jsonl_path.parent and str(self.otel_jsonl_path.parent) not in ("", "."):
            self.otel_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        with self.otel_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(span, separators=(",", ":")) + "\n")

    def verify_chain(self) -> ChainVerificationResult:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY id ASC"
            ).fetchall()

        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return ChainVerificationResult(
                    valid=False,
                    checked_entries=row["id"],
                    broken_at_id=int(row["id"]),
                    error=(
                        f"Hash link mismatch at id={row['id']}: "
                        f"expected prev_hash={expected_prev[:12]}..., got {row['prev_hash'][:12]}..."
                    ),
                )
            recomputed = _compute_entry_hash(
                prev_hash=str(row["prev_hash"]),
                timestamp=str(row["timestamp"]),
                event_type=str(row["event_type"]),
                trace_id=str(row["trace_id"]),
                decision=str(row["decision"]),
                risk_score=float(row["risk_score"]),
                subject=str(row["subject"]),
                summary=str(row["summary"]),
                payload_json=str(row["payload_json"]),
            )
            if recomputed != row["entry_hash"]:
                return ChainVerificationResult(
                    valid=False,
                    checked_entries=len(rows),
                    broken_at_id=int(row["id"]),
                    error=f"Payload digest tampered at id={row['id']}",
                )
            expected_prev = str(row["entry_hash"])

        return ChainVerificationResult(valid=True, checked_entries=len(rows))

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "timestamp": row["timestamp"],
            "event_type": row["event_type"],
            "trace_id": row["trace_id"],
            "span_id": row["span_id"],
            "decision": row["decision"],
            "risk_score": float(row["risk_score"]),
            "subject": row["subject"],
            "summary": row["summary"],
            "payload": json.loads(row["payload_json"]),
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
        }

    def list_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def all_events(self) -> list[dict[str, Any]]:
        """Every event from genesis, oldest first (for chain export and anchor checks)."""
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()
        return [self._row_to_event(row) for row in rows]
