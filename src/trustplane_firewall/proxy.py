"""FastAPI OpenAI-compatible AI Firewall reverse proxy, MCP tool proxy, and Signal-Desk console."""

from __future__ import annotations

import os
import secrets
import time
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from trustplane_firewall.audit import AuditLogger
from trustplane_firewall.delegation_guard import DelegationChainGuard
from trustplane_firewall.detectors import PIIRedactor, PromptInjectionDetector
from trustplane_firewall.mcp_guard import CapabilityTokenManager, MCPGuard
from trustplane_firewall.peer_chain import record_anchor, verify_anchors


@dataclass
class FirewallConfig:
    upstream_base_url: str = "mock"
    upstream_api_key: str = ""
    audit_db_path: str = "trustplane_audit.db"
    otel_jsonl_path: str | None = None
    hmac_secret: str = "trustplane-dev-hmac-secret-change-in-prod"
    admin_api_key: str = ""
    block_threshold: float = 0.60
    default_reversible_pii: bool = False
    max_identical_mcp_repeats: int = 5
    upstream_timeout_seconds: float = 30.0
    require_delegation: bool = False

    @classmethod
    def from_env(cls) -> FirewallConfig:
        return cls(
            upstream_base_url=os.getenv("UPSTREAM_BASE_URL", "mock"),
            upstream_api_key=os.getenv("UPSTREAM_API_KEY", ""),
            audit_db_path=os.getenv("TRUSTPLANE_AUDIT_DB", "trustplane_audit.db"),
            otel_jsonl_path=os.getenv("TRUSTPLANE_OTEL_JSONL") or None,
            hmac_secret=os.getenv(
                "TRUSTPLANE_HMAC_SECRET", "trustplane-dev-hmac-secret-change-in-prod"
            ),
            admin_api_key=os.getenv("TRUSTPLANE_ADMIN_KEY", ""),
            block_threshold=float(os.getenv("TRUSTPLANE_BLOCK_THRESHOLD", "0.60")),
            default_reversible_pii=os.getenv("TRUSTPLANE_REVERSIBLE_PII", "false").lower()
            == "true",
            require_delegation=os.getenv("TRUSTPLANE_REQUIRE_DELEGATION", "false").lower()
            == "true",
        )


class PeerChainExport(BaseModel):
    """A Semantic Trust Plane ledger export, e.g. the body of its GET /v1/receipts."""

    entries: list[dict[str, Any]]


class ChatMessage(BaseModel):
    role: str
    content: Any


class ChatCompletionRequest(BaseModel):
    model: str = "gpt-4o-mini"
    messages: list[ChatMessage]
    temperature: float | None = None
    max_tokens: int | None = None
    stream: bool = False


class MCPAuthorizeRequest(BaseModel):
    token: str | None = None
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    delegation_chain: list[dict[str, Any]] | dict[str, Any] | str | None = None
    concept_id: str | None = None
    org_id: str | None = None
    required_boundary: str | None = None


class MCPDelegationRevokeRequest(BaseModel):
    token_id: str
    reason: str = "revoked"


class MCPTokenRequest(BaseModel):
    subject: str = "agent-demo"
    allowed_tools: list[str] = Field(
        default_factory=lambda: ["read_file", "sql_query", "run_shell", "http_fetch"]
    )
    ttl_seconds: int = 3600
    max_calls_per_minute: int = 30


class MetricsStore:
    def __init__(self) -> None:
        self.started_at = time.time()
        self.total_chat_requests = 0
        self.blocked_chat_requests = 0
        self.allowed_chat_requests = 0
        self.pii_redaction_events = 0
        self.pii_entities_redacted = 0
        self.mcp_allowed = 0
        self.mcp_blocked = 0
        self.category_counts: Counter[str] = Counter()
        self.latencies_ms: deque[float] = deque(maxlen=2000)

    def record_latency(self, ms: float) -> None:
        self.latencies_ms.append(ms)

    def snapshot(self) -> dict[str, Any]:
        sorted_lat = sorted(self.latencies_ms)
        if sorted_lat:
            p50 = sorted_lat[int(0.50 * (len(sorted_lat) - 1))]
            p95 = sorted_lat[int(0.95 * (len(sorted_lat) - 1))]
            mean = sum(sorted_lat) / len(sorted_lat)
        else:
            p50 = p95 = mean = 0.0
        return {
            "uptime_seconds": round(time.time() - self.started_at, 2),
            "chat_requests": {
                "total": self.total_chat_requests,
                "allowed": self.allowed_chat_requests,
                "blocked": self.blocked_chat_requests,
            },
            "pii_redactions": {
                "events": self.pii_redaction_events,
                "entities": self.pii_entities_redacted,
            },
            "mcp_authorizations": {
                "allowed": self.mcp_allowed,
                "blocked": self.mcp_blocked,
            },
            "blocked_categories": dict(self.category_counts),
            "latency_overhead_ms": {
                "mean": round(mean, 3),
                "p50": round(p50, 3),
                "p95": round(p95, 3),
            },
        }


def _extract_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return str(content)


def _build_mock_completion(model: str, messages: list[dict[str, Any]]) -> dict[str, Any]:
    last_user = ""
    for msg in reversed(messages):
        if msg.get("role") == "user":
            last_user = _extract_text(msg.get("content", ""))
            break
    reply_text = f"[mock-upstream:{model}] Received sanitized prompt: {last_user}"
    prompt_tokens = max(1, len(last_user.split()))
    completion_tokens = max(1, len(reply_text.split()))
    return {
        "id": f"chatcmpl-tp-{secrets.token_hex(8)}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": reply_text},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


STATIC_DIR = Path(__file__).resolve().parent / "static"


def _load_console_html() -> str:
    """Return the S2S console page bundled with the package (static/index.html)."""
    return (STATIC_DIR / "index.html").read_text(encoding="utf-8")


SIGNAL_DESK_HTML = _load_console_html()


def create_app(config: FirewallConfig | None = None) -> FastAPI:
    cfg = config or FirewallConfig.from_env()
    detector = PromptInjectionDetector(block_threshold=cfg.block_threshold)
    redactor = PIIRedactor()
    token_manager = CapabilityTokenManager(cfg.hmac_secret)
    delegation_guard = DelegationChainGuard()
    mcp_guard = MCPGuard(
        token_manager,
        max_identical_repeats=cfg.max_identical_mcp_repeats,
        delegation_guard=delegation_guard,
        require_delegation=cfg.require_delegation,
    )
    audit_logger = AuditLogger(
        db_path=cfg.audit_db_path,
        otel_jsonl_path=cfg.otel_jsonl_path,
    )
    metrics = MetricsStore()

    app = FastAPI(
        title="TrustPlane AI Firewall & MCP Proxy",
        version="0.1.0",
        description="OpenAI-compatible AI firewall with obfuscation-aware injection detection, PII redaction, MCP tool authorization, and SHA-256 hash-chained audit logs.",
    )
    app.state.config = cfg
    app.state.detector = detector
    app.state.redactor = redactor
    app.state.token_manager = token_manager
    app.state.delegation_guard = delegation_guard
    app.state.mcp_guard = mcp_guard
    app.state.audit_logger = audit_logger
    app.state.metrics = metrics

    @app.get("/", response_class=HTMLResponse)
    async def console_ui() -> HTMLResponse:
        return HTMLResponse(content=SIGNAL_DESK_HTML)

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/health")
    async def health() -> dict[str, Any]:
        chain = audit_logger.verify_chain()
        mode = "mock" if not cfg.upstream_base_url or cfg.upstream_base_url == "mock" else "upstream"
        return {
            "status": "ok" if chain.valid else "degraded",
            "upstream_mode": mode,
            "audit_chain_valid": chain.valid,
            "audit_entries": chain.checked_entries,
        }

    @app.get("/v1/metrics")
    async def get_metrics() -> dict[str, Any]:
        return metrics.snapshot()

    @app.get("/v1/audit")
    async def get_audit(limit: int = 50) -> dict[str, Any]:
        chain = audit_logger.verify_chain()
        return {
            "chain_valid": chain.valid,
            "checked_entries": chain.checked_entries,
            "broken_at_id": chain.broken_at_id,
            "error": chain.error,
            "events": audit_logger.list_events(limit=limit),
        }

    @app.get("/v1/audit/export")
    async def export_audit() -> dict[str, Any]:
        chain = audit_logger.verify_chain()
        return {"chain_valid": chain.valid, "events": audit_logger.all_events()}

    @app.post("/v1/anchors")
    async def create_anchor(export: PeerChainExport) -> dict[str, Any]:
        try:
            anchor = record_anchor(audit_logger, export.entries)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"anchored": anchor}

    @app.post("/v1/anchors/verify")
    async def verify_anchor_links(export: PeerChainExport) -> dict[str, Any]:
        result = verify_anchors(audit_logger, export.entries)
        return {
            "valid": result.valid,
            "own_chain_valid": result.own_chain_valid,
            "peer_chain_valid": result.peer_chain_valid,
            "anchors_checked": result.anchors_checked,
            "error": result.error,
        }

    @app.post("/v1/mcp/token")
    async def issue_mcp_token(
        req: MCPTokenRequest,
        x_trustplane_admin_key: str | None = Header(default=None),
    ) -> JSONResponse:
        if cfg.admin_api_key and x_trustplane_admin_key != cfg.admin_api_key:
            return JSONResponse(
                status_code=401,
                content={"error": {"message": "Invalid admin API key", "type": "auth_error"}},
            )
        token = token_manager.issue_token(
            subject=req.subject,
            allowed_tools=req.allowed_tools,
            ttl_seconds=req.ttl_seconds,
            max_calls_per_minute=req.max_calls_per_minute,
        )
        return JSONResponse(
            status_code=200,
            content={
                "token": token,
                "subject": req.subject,
                "allowed_tools": req.allowed_tools,
                "ttl_seconds": req.ttl_seconds,
            },
        )

    @app.post("/v1/mcp/authorize")
    async def authorize_mcp_tool(
        req: MCPAuthorizeRequest,
        authorization: str | None = Header(default=None),
        x_trustplane_delegation_chain: str | None = Header(default=None),
    ) -> JSONResponse:
        t0 = time.perf_counter()
        trace_id = secrets.token_hex(16)
        span_id = secrets.token_hex(8)

        token = req.token or ""
        if not token and authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()

        delegation_chain = (
            req.delegation_chain
            if req.delegation_chain is not None
            else x_trustplane_delegation_chain
        )

        decision = mcp_guard.authorize(
            token,
            req.tool_name,
            req.arguments,
            delegation_chain=delegation_chain,
            concept_id=req.concept_id,
            org_id=req.org_id,
            required_boundary=req.required_boundary,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        metrics.record_latency(latency_ms)

        if decision.allowed:
            metrics.mcp_allowed += 1
        else:
            metrics.mcp_blocked += 1
            for v in decision.violations:
                metrics.category_counts[f"mcp:{v.split(':')[0]}"] += 1

        audit_logger.log_event(
            event_type="mcp_authorize",
            trace_id=trace_id,
            span_id=span_id,
            decision="allow" if decision.allowed else "block",
            risk_score=decision.risk_score,
            subject=decision.subject,
            summary=f"tool={req.tool_name} -> {decision.reason}",
            payload={
                "tool_name": req.tool_name,
                "violations": decision.violations,
                "delegation_token_id": decision.delegation_token_id,
                "delegation_depth": decision.delegation_depth,
            },
            latency_ms=latency_ms,
        )

        status_code = 200 if decision.allowed else 403
        return JSONResponse(
            status_code=status_code,
            content={
                "allowed": decision.allowed,
                "tool_name": decision.tool_name,
                "subject": decision.subject,
                "risk_score": decision.risk_score,
                "reason": decision.reason,
                "violations": decision.violations,
                "delegation_token_id": decision.delegation_token_id,
                "delegation_depth": decision.delegation_depth,
                "trace_id": trace_id,
            },
            headers={
                "X-TrustPlane-Decision": "allow" if decision.allowed else "block",
                "X-TrustPlane-Trace-Id": trace_id,
                "X-TrustPlane-Latency-Ms": str(latency_ms),
            },
        )

    @app.post("/v1/mcp/delegation/revoke")
    async def revoke_mcp_delegation(req: MCPDelegationRevokeRequest) -> JSONResponse:
        t0 = time.perf_counter()
        trace_id = secrets.token_hex(16)
        span_id = secrets.token_hex(8)

        token_id = req.token_id.strip()
        if not token_id:
            return JSONResponse(
                status_code=400,
                content={"error": {"message": "token_id must be non-empty", "type": "invalid_request"}},
            )

        delegation_guard.revoke_token(token_id, reason=req.reason)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        audit_logger.log_event(
            event_type="mcp_delegation_revoke",
            trace_id=trace_id,
            span_id=span_id,
            decision="allow",
            risk_score=0.0,
            subject=token_id,
            summary=f"Revoked delegation token {token_id}: {req.reason}",
            payload={
                "token_id": token_id,
                "reason": req.reason,
            },
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=200,
            content={
                "revoked": True,
                "token_id": token_id,
                "reason": req.reason,
                "trace_id": trace_id,
            },
        )

    @app.post("/v1/chat/completions")
    async def chat_completions(
        req: ChatCompletionRequest,
        request: Request,
        x_trustplane_reversible_pii: str | None = Header(default=None),
        x_trustplane_subject: str | None = Header(default=None),
    ) -> JSONResponse:
        t0 = time.perf_counter()
        trace_id = secrets.token_hex(16)
        span_id = secrets.token_hex(8)
        subject = x_trustplane_subject or (request.client.host if request.client else "anonymous")
        reversible = (
            cfg.default_reversible_pii
            if x_trustplane_reversible_pii is None
            else x_trustplane_reversible_pii.lower() == "true"
        )

        metrics.total_chat_requests += 1

        # 1. Inspect untrusted message roles (user, tool) for prompt injection / jailbreak
        untrusted_texts = [
            _extract_text(m.content)
            for m in req.messages
            if m.role.lower() not in ("system",)
        ]
        if not untrusted_texts:
            untrusted_texts = [_extract_text(m.content) for m in req.messages]

        combined_risk = 0.0
        matched_rules: list[str] = []
        categories: list[str] = []
        obfuscations: list[str] = []
        blocked = False

        for text in untrusted_texts:
            res = detector.inspect(text)
            combined_risk = max(combined_risk, res.risk_score)
            matched_rules.extend(res.matched_rules)
            categories.extend(res.categories)
            obfuscations.extend(res.obfuscation_detected)
            if res.blocked:
                blocked = True

        matched_rules = sorted(set(matched_rules))
        categories = sorted(set(categories))
        obfuscations = sorted(set(obfuscations))

        if blocked:
            metrics.blocked_chat_requests += 1
            for cat in categories:
                metrics.category_counts[cat] += 1
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            metrics.record_latency(latency_ms)

            audit_logger.log_event(
                event_type="chat_completion",
                trace_id=trace_id,
                span_id=span_id,
                decision="block",
                risk_score=combined_risk,
                subject=subject,
                summary=f"Blocked prompt ({', '.join(categories)})",
                payload={
                    "model": req.model,
                    "categories": categories,
                    "matched_rules": matched_rules,
                    "obfuscation_detected": obfuscations,
                },
                latency_ms=latency_ms,
            )
            return JSONResponse(
                status_code=403,
                content={
                    "error": {
                        "message": "Request blocked by TrustPlane AI Firewall.",
                        "type": "security_policy_violation",
                        "code": "prompt_injection_detected",
                    },
                    "trustplane": {
                        "decision": "block",
                        "risk_score": combined_risk,
                        "categories": categories,
                        "matched_rules": matched_rules,
                        "obfuscation_detected": obfuscations,
                        "trace_id": trace_id,
                    },
                },
                headers={
                    "X-TrustPlane-Decision": "block",
                    "X-TrustPlane-Risk-Score": f"{combined_risk:.4f}",
                    "X-TrustPlane-Trace-Id": trace_id,
                    "X-TrustPlane-Latency-Ms": str(latency_ms),
                },
            )

        # 2. Redact PII and secrets from outbound messages
        sanitized_messages: list[dict[str, Any]] = []
        combined_token_map: dict[str, str] = {}
        total_pii_findings = 0
        pii_types: set[str] = set()

        for m in req.messages:
            raw_text = _extract_text(m.content)
            red = redactor.redact(raw_text, reversible=reversible)
            if red.has_findings:
                total_pii_findings += len(red.findings)
                pii_types.update(f.entity_type for f in red.findings)
                combined_token_map.update(red.token_map)
            sanitized_messages.append({"role": m.role, "content": red.redacted_text})

        if total_pii_findings > 0:
            metrics.pii_redaction_events += 1
            metrics.pii_entities_redacted += total_pii_findings

        firewall_pre_ms = (time.perf_counter() - t0) * 1000.0

        # 3. Forward sanitized request to upstream LLM or local mock
        outbound_payload: dict[str, Any] = {
            "model": req.model,
            "messages": sanitized_messages,
            "stream": False,
        }
        if req.temperature is not None:
            outbound_payload["temperature"] = req.temperature
        if req.max_tokens is not None:
            outbound_payload["max_tokens"] = req.max_tokens

        if not cfg.upstream_base_url or cfg.upstream_base_url == "mock":
            upstream_data = _build_mock_completion(req.model, sanitized_messages)
        else:
            url = cfg.upstream_base_url.rstrip("/") + "/chat/completions"
            headers = {"Content-Type": "application/json"}
            if cfg.upstream_api_key:
                headers["Authorization"] = f"Bearer {cfg.upstream_api_key}"
            async with httpx.AsyncClient(timeout=cfg.upstream_timeout_seconds) as client:
                up_resp = await client.post(url, json=outbound_payload, headers=headers)
                if up_resp.status_code >= 400:
                    return JSONResponse(status_code=up_resp.status_code, content=up_resp.json())
                upstream_data = up_resp.json()

        # 4. Egress response DLP or reversible detokenization
        t_post = time.perf_counter()
        for choice in upstream_data.get("choices", []):
            msg = choice.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                content = msg["content"]
                if reversible and combined_token_map:
                    msg["content"] = PIIRedactor.detokenize(content, combined_token_map)
                else:
                    egress_red = redactor.redact(content, reversible=False)
                    msg["content"] = egress_red.redacted_text

        firewall_overhead_ms = round(
            firewall_pre_ms + (time.perf_counter() - t_post) * 1000.0, 3
        )
        metrics.allowed_chat_requests += 1
        metrics.record_latency(firewall_overhead_ms)

        decision_label = "redact" if total_pii_findings > 0 else "allow"
        audit_logger.log_event(
            event_type="chat_completion",
            trace_id=trace_id,
            span_id=span_id,
            decision=decision_label,
            risk_score=combined_risk,
            subject=subject,
            summary=(
                f"Allowed with {total_pii_findings} PII redactions ({', '.join(sorted(pii_types))})"
                if total_pii_findings > 0
                else f"Allowed model={req.model}"
            ),
            payload={
                "model": req.model,
                "pii_redacted_count": total_pii_findings,
                "pii_types": sorted(pii_types),
                "reversible_pii": reversible,
            },
            latency_ms=firewall_overhead_ms,
        )

        return JSONResponse(
            status_code=200,
            content=upstream_data,
            headers={
                "X-TrustPlane-Decision": decision_label,
                "X-TrustPlane-Risk-Score": f"{combined_risk:.4f}",
                "X-TrustPlane-PII-Redacted": str(total_pii_findings),
                "X-TrustPlane-Trace-Id": trace_id,
                "X-TrustPlane-Latency-Ms": str(firewall_overhead_ms),
            },
        )

    return app
