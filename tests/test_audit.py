"""Unit tests for SHA-256 hash-chained SQLite audit log and OpenTelemetry JSONL exporter."""

import json
import sqlite3
from pathlib import Path

from trustplane_firewall.audit import AuditLogger


def test_hash_chain_valid_and_detects_tampering(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    otel_path = tmp_path / "spans.jsonl"
    logger = AuditLogger(db_path=db_path, otel_jsonl_path=otel_path)

    for idx in range(4):
        logger.log_event(
            event_type="chat_completion",
            trace_id=f"trace-{idx}",
            span_id=f"span-{idx}",
            decision="allow" if idx % 2 == 0 else "block",
            risk_score=0.1 * idx,
            subject="tester",
            summary=f"event {idx}",
            payload={"index": idx},
            latency_ms=1.25,
        )

    ok = logger.verify_chain()
    assert ok.valid is True
    assert ok.checked_entries == 4

    # Verify OpenTelemetry JSONL output
    lines = otel_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 4
    first_span = json.loads(lines[0])
    assert first_span["traceId"] == "trace-0"
    assert first_span["name"] == "trustplane.chat_completion"

    # Tamper directly with row 2 in SQLite -> chain verification MUST fail at id=2
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE audit_events SET decision = 'allow' WHERE id = 2")
    conn.commit()
    conn.close()

    broken = logger.verify_chain()
    assert broken.valid is False
    assert broken.broken_at_id == 2
    assert broken.error is not None


def test_hash_chain_detects_row_deletion(tmp_path: Path) -> None:
    db_path = tmp_path / "audit_del.db"
    logger = AuditLogger(db_path=db_path)

    for idx in range(3):
        logger.log_event(
            event_type="mcp_authorize",
            trace_id=f"t-{idx}",
            span_id=f"s-{idx}",
            decision="allow",
            risk_score=0.0,
            subject="agent",
            summary=f"call {idx}",
            payload={"i": idx},
        )

    assert logger.verify_chain().valid is True

    conn = sqlite3.connect(str(db_path))
    conn.execute("DELETE FROM audit_events WHERE id = 2")
    conn.commit()
    conn.close()

    broken = logger.verify_chain()
    assert broken.valid is False
    assert broken.broken_at_id == 3
