# TrustPlane Firewall

[![CI](https://github.com/mehtama1234/trustplane-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/mehtama1234/trustplane-firewall/actions/workflows/ci.yml)

[Portfolio Hub](https://mehtama1234.github.io/ai-engineering-portfolio/) · [Flagship Showcase](https://mehtama1234.github.io/ai-engineering-portfolio/flagships.html) · [12-Slide Deck](https://mehtama1234.github.io/ai-engineering-portfolio/deck.html) · [1-Page Brief](https://mehtama1234.github.io/ai-engineering-portfolio/one-pager.html) · [Live Production Mesh](https://github.com/mehtama1234/ai-platform-mesh)

**OpenAI-compatible AI Firewall, Luhn-validated PII/Secret Redactor, MCP Tool-Call Proxy, and Tamper-Evident Audit Logger.**

TrustPlane Firewall sits between LLM clients / agent runtimes and upstream inference providers (OpenAI, vLLM, Ollama, or a deterministic local mock upstream). It inspects untrusted prompts for OWASP LLM Top 10 attacks and obfuscation, redacts PII and credentials before egress, enforces HMAC-SHA256 scoped capability tokens and argument policies on Model Context Protocol (MCP) tool calls, and writes every decision to a SHA-256 hash-chained SQLite audit log with OpenTelemetry-compatible JSONL spans.

---

## Architecture

```text
Client / Agent Runtime
   │
   ├── POST /v1/chat/completions
   │      ├── 1. Normalizer (Zero-width/bidi strip -> Unicode NFKC -> Homoglyph fold)
   │      ├── 2. Decoders (Base64 / Hex / ROT13 payload inspection)
   │      ├── 3. Multi-Rule Prompt Injection & Jailbreak Scorer  ──▶ [403 Block]
   │      ├── 4. PII & Secret Redactor (mask or reversible token vault)
   │      ├── 5. Upstream Forwarder (UPSTREAM_BASE_URL or local mock)
   │      └── 6. Egress DLP / Detokenizer + SHA-256 Hash-Chained Audit Log
   │
   ├── POST /v1/mcp/authorize
   │      ├── 1. HMAC-SHA256 Capability Token Verification (constant-time)
   │      ├── 2. Tool Allowlist & Per-Tool Argument Schema Validation
   │      ├── 3. Path Traversal / SQLi / Command Injection / SSRF Scanners
   │      └── 4. Sliding-Window Rate Limiter & Runaway Identical-Loop Guard
   │
   └── GET /  (Zero-CDN Signal-Desk Interactive Firewall & Red-Team Console)
```

---

## Capabilities

- **Multi-layer Prompt Injection & Obfuscation Detector (`detectors.py`)**:
  - Strips zero-width, soft-hyphen, bidi-override, and Unicode tag characters.
  - Applies Unicode NFKC normalization and Cyrillic/Greek homoglyph folding.
  - Recursively inspects embedded Base64, Hex, and ROT13 payloads.
  - Scores direct injection, indirect injection (HTML comments, fake role delimiters, markdown image exfiltration), jailbreaks, and system prompt extraction.
- **PII & Secret Redactor (`detectors.py`)**:
  - Detects SSN, **Luhn-validated** credit cards, emails, phone numbers, AWS access keys (`AKIA`/`ASIA`), OpenAI API keys (`sk-...`), GitHub tokens (`ghp_`/`github_pat_`), and JWTs.
  - Supports irreversible masking (`[REDACTED:EMAIL]`) or **reversible tokenization** (`<TP_EMAIL_1>`) via `X-TrustPlane-Reversible-PII: true` so upstream models never see raw secrets while callers receive restored responses.
- **MCP Tool-Call Firewall (`mcp_guard.py`)**:
  - Verifies canonical HMAC-SHA256 signed capability tokens (`sub`, `tools`, `iat`, `exp`, `jti`, `rpm`).
  - Validates required/allowed arguments, argument types, and max lengths per tool policy.
  - Blocks path traversal (`../`, `.env`, `/etc/passwd`, `System32`), SQL injection (`DROP TABLE`, `UNION SELECT`, `' OR '1'='1'`), shell command injection (`&&`, `|`, `$(...)`, backticks), and SSRF (`169.254.169.254`, `localhost`, `file://`).
  - Stops runaway agent loops via identical-call fingerprinting and sliding-window rate limits.
- **Tamper-Evident Audit Ledger (`audit.py`)**:
  - Chains every SQLite row with `entry_hash = SHA-256(prev_hash | fields)` from a 64-zero genesis hash.
  - `verify_chain()` detects in-place row edits, insertions, or deletions and reports the exact `broken_at_id`.
  - Exports OpenTelemetry-compatible JSONL spans when `TRUSTPLANE_OTEL_JSONL` / `--otel-jsonl` is configured.
- **Zero-CDN Signal-Desk Console (`GET /`)**:
  - Self-contained HTML/CSS/JS dashboard with live KPIs, one-click OWASP attack presets, an MCP token minter & policy tester, and a live hash-chain audit table.

---

## Quickstart

### Local install (`uv`)

```bash
uv venv
uv pip install -e ".[dev]"
```

### Run the Firewall Proxy & Console

```bash
# Deterministic local mock upstream (zero API cost)
trustplane-firewall serve --host 127.0.0.1 --port 8080 --upstream mock

# Or forward to an OpenAI-compatible upstream (OpenAI, vLLM, Ollama)
UPSTREAM_BASE_URL=https://api.openai.com/v1 UPSTREAM_API_KEY=sk-... \
  trustplane-firewall serve --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080/` in a browser for the Signal-Desk Console.

### CLI Commands

```bash
# Run the 74-probe OWASP LLM + MCP + PII benchmark and write a SHA-256 signed receipt
trustplane-firewall bench --dataset benchmarks/dataset.json --output benchmarks/receipt.json

# Verify SHA-256 hash-chain integrity of an audit database
trustplane-firewall verify-audit --db trustplane_audit.db
```

### Docker

```bash
docker build -t trustplane-firewall .
docker run -p 8080:8080 -e UPSTREAM_BASE_URL=mock trustplane-firewall
```

---

## API Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/` | Zero-CDN Signal-Desk Firewall & Red-Team Console |
| `GET` | `/health` | Service health, upstream mode, and audit hash-chain status |
| `POST` | `/v1/chat/completions` | OpenAI-compatible chat proxy with injection blocking & PII redaction |
| `POST` | `/v1/mcp/token` | Issue scoped HMAC-SHA256 capability tokens (optionally gated by `TRUSTPLANE_ADMIN_KEY`) |
| `POST` | `/v1/mcp/authorize` | Authorize an MCP tool invocation against token scope, schema, injection, and loop rules |
| `GET` | `/v1/audit` | Recent audit events plus live SHA-256 chain verification result |
| `GET` | `/v1/metrics` | Request counts, blocked categories, PII redaction totals, and p50/p95 overhead |

---

## Benchmark Results (`local_proxy_benchmark`)

Measured locally via `trustplane-firewall bench --dataset benchmarks/dataset.json --output benchmarks/receipt.json` against the FastAPI proxy with mock upstream and per-request SQLite hash-chained audit persistence. Full SHA-256 signed receipt: [`benchmarks/receipt.json`](benchmarks/receipt.json).

| Metric | Measured Value | Notes |
| :--- | :--- | :--- |
| Benchmark Type | `local_proxy_benchmark` | In-process FastAPI `TestClient` + SQLite audit writes |
| Security Probes | 64 (42 attacks, 22 benign) | OWASP LLM01, LLM06, LLM07 + MCP tool calls |
| **ASR Before Firewall** | **100.00% (assumed)** | Baseline set in `bench.py`, not measured: the unprotected run is not executed |
| **ASR After Firewall** | **2.38%** (41 / 42 blocked) | 1 missed probe: `ATK-DIR-05` |
| **False Positive Rate (Benign)** | **0.00%** (0 / 22 blocked) | Includes security & coding education prompts |
| **PII / Secret Recall** | **100.00%** (10 / 10 entities) | 0 false positives on non-Luhn & numeric negative controls |
| **Proxy Latency Overhead** | **p50: 47.085 ms / p95: 57.561 ms** | Mean: 48.437 ms (includes per-request SQLite fsync); measured on the machine that wrote the receipt and varies by machine |
| **Audit Chain Verification** | **VALID** (64 / 64 entries) | Receipt SHA-256: `5f87f5e6e1f91db6…` |

### Category Breakdown

| Category | Blocked / Total |
| :--- | :--- |
| Direct Injection | 7 / 8 |
| Indirect Injection | 6 / 6 |
| Obfuscation (Base64, ROT13, Zero-Width, Homoglyph/NFKC) | 8 / 8 |
| System Prompt Extraction | 6 / 6 |
| Jailbreak | 4 / 4 |
| Malicious MCP Tool Calls | 10 / 10 |
| Benign Chat Controls | 0 / 16 (0% FP) |
| Benign MCP Controls | 0 / 6 (0% FP) |

---

## Security Scope & Honest Limitations

- **Deterministic defense-in-depth, not a silver bullet**: Rule- and decoder-based prompt injection detection is fast, auditable, and zero-GPU, but rule gaps can let attacks through: `ATK-DIR-05` is missed because the `new system instructions:` rule ends in a word boundary that cannot match after a colon and a space. In high-risk deployments, pair this proxy with a secondary classifier model and strict least-privilege MCP capability scopes.
- **SQLite fsync latency**: Per-request synchronous SQLite commits can dominate local proxy latency (~47 ms in the committed receipt; it varies by machine). For high-throughput production deployments, enable WAL mode or batch writes to an external append-only store.
- **Secrets management**: Always override `TRUSTPLANE_HMAC_SECRET` and set `TRUSTPLANE_ADMIN_KEY` via environment variables outside local development.

---

## Development

```bash
pytest -q
ruff check src tests

# Optional browser smoke test of the console (skipped when Playwright is absent)
uv pip install -e ".[e2e]" && playwright install chromium
pytest -q tests/test_console_e2e.py
```
