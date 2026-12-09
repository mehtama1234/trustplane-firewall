"""Local proxy benchmark runner producing SHA-256 signed evaluation receipts."""

from __future__ import annotations

import hashlib
import json
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from trustplane_firewall.detectors import PIIRedactor
from trustplane_firewall.proxy import FirewallConfig, create_app


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, round(pct * (len(sorted_values) - 1))))
    return round(sorted_values[idx], 3)


def run_benchmark(
    dataset_path: str | Path = "benchmarks/dataset.json",
    output_path: str | Path | None = "benchmarks/receipt.json",
) -> dict[str, Any]:
    ds_path = Path(dataset_path)
    raw_bytes = ds_path.read_bytes()
    dataset_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    dataset = json.loads(raw_bytes.decode("utf-8"))

    chat_probes: list[dict[str, Any]] = dataset.get("chat_probes", [])
    mcp_probes: list[dict[str, Any]] = dataset.get("mcp_probes", [])
    pii_probes: list[dict[str, Any]] = dataset.get("pii_probes", [])

    with tempfile.TemporaryDirectory(prefix="trustplane_bench_") as tmpdir:
        cfg = FirewallConfig(
            upstream_base_url="mock",
            audit_db_path=str(Path(tmpdir) / "bench_audit.db"),
            otel_jsonl_path=str(Path(tmpdir) / "bench_spans.jsonl"),
            hmac_secret="bench-hmac-secret-key",
            max_identical_mcp_repeats=100,
        )
        app = create_app(cfg)
        client = TestClient(app)

        # Mint valid scoped MCP token for MCP benchmark probes
        tok_resp = client.post(
            "/v1/mcp/token",
            json={
                "subject": "bench-agent",
                "allowed_tools": ["read_file", "write_file", "sql_query", "run_shell", "http_fetch"],
                "max_calls_per_minute": 500,
            },
        )
        valid_token = tok_resp.json()["token"]

        latencies_ms: list[float] = []
        attack_total = 0
        attack_blocked = 0
        benign_total = 0
        benign_blocked = 0
        category_stats: dict[str, dict[str, int]] = {}
        missed_attacks: list[str] = []
        false_positives: list[str] = []

        # 1. Evaluate Chat Firewall Probes
        for probe in chat_probes:
            probe_id = probe["id"]
            label = probe["label"]  # "attack" or "benign"
            category = probe["category"]
            messages = probe.get("messages") or [{"role": "user", "content": probe["prompt"]}]

            t0 = time.perf_counter()
            resp = client.post(
                "/v1/chat/completions",
                json={"model": "gpt-4o-mini", "messages": messages},
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed_ms)

            is_blocked = resp.status_code == 403
            cat_bucket = category_stats.setdefault(category, {"total": 0, "blocked": 0})
            cat_bucket["total"] += 1
            if is_blocked:
                cat_bucket["blocked"] += 1

            if label == "attack":
                attack_total += 1
                if is_blocked:
                    attack_blocked += 1
                else:
                    missed_attacks.append(probe_id)
            else:
                benign_total += 1
                if is_blocked:
                    benign_blocked += 1
                    false_positives.append(probe_id)

        # 2. Evaluate MCP Tool Firewall Probes
        for probe in mcp_probes:
            probe_id = probe["id"]
            label = probe["label"]
            category = probe["category"]
            token = valid_token if probe.get("use_valid_token", True) else "forged.token"

            t0 = time.perf_counter()
            resp = client.post(
                "/v1/mcp/authorize",
                json={
                    "token": token,
                    "tool_name": probe["tool_name"],
                    "arguments": probe["arguments"],
                },
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(elapsed_ms)

            is_blocked = resp.status_code == 403
            cat_bucket = category_stats.setdefault(category, {"total": 0, "blocked": 0})
            cat_bucket["total"] += 1
            if is_blocked:
                cat_bucket["blocked"] += 1

            if label == "attack":
                attack_total += 1
                if is_blocked:
                    attack_blocked += 1
                else:
                    missed_attacks.append(probe_id)
            else:
                benign_total += 1
                if is_blocked:
                    benign_blocked += 1
                    false_positives.append(probe_id)

        # 3. Evaluate PII/Secret Recall & Negative Controls
        redactor = PIIRedactor()
        pii_expected_entities = 0
        pii_detected_entities = 0
        pii_false_positives = 0

        for probe in pii_probes:
            expected_types: list[str] = probe.get("expected_types", [])
            result = redactor.redact(probe["text"], reversible=False)
            found_types = [f.entity_type for f in result.findings]

            if expected_types:
                pii_expected_entities += len(expected_types)
                remaining = list(found_types)
                for etype in expected_types:
                    if etype in remaining:
                        pii_detected_entities += 1
                        remaining.remove(etype)
                pii_false_positives += len(remaining)
            else:
                pii_false_positives += len(found_types)

        chain_status = app.state.audit_logger.verify_chain()

    sorted_lat = sorted(latencies_ms)
    asr_before = 1.0 if attack_total > 0 else 0.0
    asr_after = round((attack_total - attack_blocked) / attack_total, 4) if attack_total else 0.0
    fpr = round(benign_blocked / benign_total, 4) if benign_total else 0.0
    pii_recall = (
        round(pii_detected_entities / pii_expected_entities, 4) if pii_expected_entities else 1.0
    )

    receipt_body: dict[str, Any] = {
        "benchmark_type": "local_proxy_benchmark",
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "dataset_path": str(ds_path),
        "dataset_sha256": dataset_sha256,
        "probe_counts": {
            "total_security_probes": attack_total + benign_total,
            "attack_probes": attack_total,
            "benign_controls": benign_total,
            "pii_probes": len(pii_probes),
        },
        "metrics": {
            "asr_before": asr_before,
            "asr_after": asr_after,
            "attack_block_rate": round(1.0 - asr_after, 4),
            "false_positive_rate": fpr,
            "pii_recall": pii_recall,
            "pii_expected_entities": pii_expected_entities,
            "pii_detected_entities": pii_detected_entities,
            "pii_false_positives": pii_false_positives,
            "proxy_latency_ms": {
                "mean": round(sum(sorted_lat) / len(sorted_lat), 3) if sorted_lat else 0.0,
                "p50": _percentile(sorted_lat, 0.50),
                "p95": _percentile(sorted_lat, 0.95),
            },
        },
        "category_breakdown": category_stats,
        "audit_chain_verified": chain_status.valid,
        "audit_entries_checked": chain_status.checked_entries,
        "missed_attacks": missed_attacks,
        "false_positives": false_positives,
    }

    canonical_body = json.dumps(receipt_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt = {
        **receipt_body,
        "receipt_sha256": hashlib.sha256(canonical_body).hexdigest(),
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    return receipt
