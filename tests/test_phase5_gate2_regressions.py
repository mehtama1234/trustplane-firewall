from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from trustplane_firewall.delegation_guard import (
    DELEGATION_TOKEN_SCHEMA,
    DelegationChainGuard,
    Ed25519KeyPair,
    canonical_json_bytes,
    sha256_hex,
    verify_ed25519,
)
from trustplane_firewall.mcp_guard import CapabilityTokenManager, MCPGuard
from trustplane_firewall.proxy import FirewallConfig, create_app


def _mint_signed_token(
    *,
    keypair: Ed25519KeyPair,
    token_id: str = "DEL-gate2-001",
    role: str = "finance_analyst",
    org_id: str = "org-us",
    allowed_concepts: list[str] | None = None,
    execution_boundary: str = "read_only",
    max_calls: int = 5,
    max_depth: int = 2,
) -> dict[str, Any]:
    now = datetime.now(UTC).replace(microsecond=0)
    pub_b64 = base64.b64encode(keypair.public_key).decode("ascii")
    body: dict[str, Any] = {
        "schema": DELEGATION_TOKEN_SCHEMA,
        "token_id": token_id,
        "parent_token_id": None,
        "root_token_id": token_id,
        "issuer_id": "orch-1",
        "subject_id": "agent-ro",
        "role": role,
        "org_id": org_id,
        "allowed_concepts": allowed_concepts or ["concept.net_revenue"],
        "execution_boundary": execution_boundary,
        "max_calls": max_calls,
        "depth": 0,
        "max_depth": max_depth,
        "issued_at_utc": now.isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
        "traceparent": "",
        "delegator_key_id": keypair.key_id,
        "delegator_public_key_b64": pub_b64,
        "parent_token_hash": None,
    }
    sig_b64 = base64.b64encode(keypair.sign(canonical_json_bytes(body))).decode("ascii")
    tok_hash = sha256_hex(canonical_json_bytes({**body, "signature_b64": sig_b64}))
    return {**body, "signature_b64": sig_b64, "token_hash": tok_hash}


def test_verify_ed25519_and_delegation_guard_reject_identity_point_forgery() -> None:
    id_pub = b"\x01" + (b"\x00" * 31)
    id_sig = id_pub + (b"\x00" * 32)
    assert verify_ed25519(id_pub, b"arbitrary-message", id_sig) is False

    kp = Ed25519KeyPair.generate(key_id="seed")
    tok = _mint_signed_token(keypair=kp)
    body = {k: v for k, v in tok.items() if k not in ("signature_b64", "token_hash")}
    body["delegator_public_key_b64"] = base64.b64encode(id_pub).decode("ascii")
    id_sig_b64 = base64.b64encode(id_sig).decode("ascii")
    forged_tok = {
        **body,
        "signature_b64": id_sig_b64,
        "token_hash": sha256_hex(canonical_json_bytes({**body, "signature_b64": id_sig_b64})),
    }

    guard = DelegationChainGuard()
    res = guard.verify_and_consume([forged_tok], consume_call=False)
    assert res.valid is False
    assert res.violation_code == "INVALID_SIGNATURE"


def test_mcp_guard_blocks_read_only_token_on_mutating_tools_when_boundary_omitted(
    tmp_path: Path,
) -> None:
    kp = Ed25519KeyPair.generate(key_id="ro-orch")
    ro_tok = _mint_signed_token(keypair=kp, execution_boundary="read_only")

    mcp_guard = MCPGuard(CapabilityTokenManager("test-hmac-secret"))

    draft_args = {
        "concept_id": "concept.net_revenue",
        "action_type": "adjust_price",
        "target_system": "erp",
        "target_resource_id": "res-1",
        "read_receipt_hash": "a" * 64,
        "user_id": "alice",
        "role": "finance_analyst",
        "org_id": "org-us",
    }
    dec_draft = mcp_guard.authorize(
        "",
        "draft_governed_action",
        draft_args,
        delegation_chain=[ro_tok],
        concept_id="concept.net_revenue",
        org_id="org-us",
    )
    assert dec_draft.allowed is False
    assert any("BOUNDARY_ESCALATION_BLOCKED" in v for v in dec_draft.violations)

    dec_exec = mcp_guard.authorize(
        "",
        "execute_governed_action",
        {"contract_id": "CTR-001"},
        delegation_chain=[ro_tok],
    )
    assert dec_exec.allowed is False
    assert any("BOUNDARY_ESCALATION_BLOCKED" in v for v in dec_exec.violations)

    # Also verify HTTP /v1/mcp/authorize fails closed with 403 when required_boundary is omitted.
    app = create_app(FirewallConfig(audit_db_path=str(tmp_path / "fw_audit.db")))
    client = TestClient(app)

    r_draft = client.post(
        "/v1/mcp/authorize",
        json={
            "tool_name": "draft_governed_action",
            "concept_id": "concept.net_revenue",
            "org_id": "org-us",
            "arguments": draft_args,
            "delegation_chain": [ro_tok],
        },
    )
    assert r_draft.status_code == 403
    assert r_draft.json()["allowed"] is False
    assert any("BOUNDARY_ESCALATION_BLOCKED" in v for v in r_draft.json()["violations"])

    r_exec = client.post(
        "/v1/mcp/authorize",
        json={
            "tool_name": "execute_governed_action",
            "arguments": {"contract_id": "CTR-001"},
            "delegation_chain": [ro_tok],
        },
    )
    assert r_exec.status_code == 403
    assert r_exec.json()["allowed"] is False
    assert any("BOUNDARY_ESCALATION_BLOCKED" in v for v in r_exec.json()["violations"])
