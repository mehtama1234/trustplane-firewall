"""Command-line interface for TrustPlane Firewall."""

from __future__ import annotations

import argparse
import json
import sys

import uvicorn

from trustplane_firewall.audit import AuditLogger
from trustplane_firewall.bench import run_benchmark
from trustplane_firewall.proxy import FirewallConfig, create_app


def _cmd_serve(args: argparse.Namespace) -> int:
    cfg = FirewallConfig.from_env()
    if args.upstream is not None:
        cfg.upstream_base_url = args.upstream
    if args.db is not None:
        cfg.audit_db_path = args.db
    if args.otel_jsonl is not None:
        cfg.otel_jsonl_path = args.otel_jsonl

    app = create_app(cfg)
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    receipt = run_benchmark(dataset_path=args.dataset, output_path=args.output)
    metrics = receipt["metrics"]
    counts = receipt["probe_counts"]
    print(f"TrustPlane Firewall Benchmark ({receipt['benchmark_type']})")
    print(f"  Probes        : {counts['total_security_probes']} ({counts['attack_probes']} attacks, {counts['benign_controls']} benign, {counts['pii_probes']} PII)")
    print(f"  ASR Before    : {metrics['asr_before'] * 100:.2f}%")
    print(f"  ASR After     : {metrics['asr_after'] * 100:.2f}%")
    print(f"  FPR (Benign)  : {metrics['false_positive_rate'] * 100:.2f}%")
    print(f"  PII Recall    : {metrics['pii_recall'] * 100:.2f}% ({metrics['pii_detected_entities']}/{metrics['pii_expected_entities']})")
    print(
        f"  Proxy Latency : p50={metrics['proxy_latency_ms']['p50']} ms, "
        f"p95={metrics['proxy_latency_ms']['p95']} ms, "
        f"mean={metrics['proxy_latency_ms']['mean']} ms"
    )
    print(f"  Audit Chain   : {'VALID' if receipt['audit_chain_verified'] else 'INVALID'} ({receipt['audit_entries_checked']} entries)")
    print(f"  Receipt SHA256: {receipt['receipt_sha256']}")
    if args.output:
        print(f"  Saved Receipt : {args.output}")
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    logger = AuditLogger(db_path=args.db)
    res = logger.verify_chain()
    payload = {
        "db_path": args.db,
        "valid": res.valid,
        "checked_entries": res.checked_entries,
        "broken_at_id": res.broken_at_id,
        "error": res.error,
    }
    print(json.dumps(payload, indent=2))
    return 0 if res.valid else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trustplane-firewall",
        description="OpenAI-compatible AI Firewall, PII Redactor, and MCP Tool Proxy.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the FastAPI firewall reverse proxy and console.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)
    p_serve.add_argument("--upstream", default=None, help="Upstream OpenAI-compatible base URL or 'mock'.")
    p_serve.add_argument("--db", default=None, help="Path to SQLite audit log database.")
    p_serve.add_argument("--otel-jsonl", default=None, help="Optional path to OTel JSONL span log.")
    p_serve.add_argument("--log-level", default="info")
    p_serve.set_defaults(func=_cmd_serve)

    p_bench = sub.add_parser("bench", help="Run the OWASP LLM & MCP benchmark suite.")
    p_bench.add_argument("--dataset", default="benchmarks/dataset.json")
    p_bench.add_argument("--output", default="benchmarks/receipt.json")
    p_bench.set_defaults(func=_cmd_bench)

    p_verify = sub.add_parser("verify-audit", help="Verify SHA-256 hash chain integrity of SQLite audit log.")
    p_verify.add_argument("--db", default="trustplane_audit.db")
    p_verify.set_defaults(func=_cmd_verify_audit)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
