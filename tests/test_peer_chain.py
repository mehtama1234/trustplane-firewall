"""Cross-anchoring with the Semantic Trust Plane ledger: tamper and gap detection."""

import copy
import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from trustplane_firewall.audit import AuditLogger
from trustplane_firewall.peer_chain import (
    peer_entry_hash,
    record_anchor,
    verify_anchors,
    verify_peer_chain,
)
from trustplane_firewall.proxy import FirewallConfig, create_app

# A real ledger export produced by semantic-trust-plane (GET /v1/receipts).
PLANE = json.loads((Path(__file__).parent / "fixtures" / "plane_receipts.json").read_text())["entries"]


def _logger(tmp_path: Path) -> AuditLogger:
    return AuditLogger(db_path=str(tmp_path / "audit.db"))


def test_plane_export_verifies_with_its_own_hash_rule() -> None:
    result = verify_peer_chain(PLANE)
    assert result.valid and result.checked_entries == len(PLANE)


def test_anchor_then_verify_links_both_chains(tmp_path: Path) -> None:
    logger = _logger(tmp_path)
    anchor = record_anchor(logger, PLANE)
    assert anchor["peer_head_index"] == len(PLANE) - 1
    assert anchor["peer_head_hash"] == PLANE[-1]["entry_hash"]
    result = verify_anchors(logger, PLANE)
    assert result.valid and result.anchors_checked == 1


def test_tampered_peer_receipt_is_detected(tmp_path: Path) -> None:
    logger = _logger(tmp_path)
    record_anchor(logger, PLANE)
    tampered = copy.deepcopy(PLANE)
    tampered[0]["payload"]["status"] = "VERIFIED" if tampered[0]["payload"].get("status") != "VERIFIED" else "DENIED"
    assert "Tampered" in (verify_peer_chain(tampered).error or "")
    result = verify_anchors(logger, tampered)
    assert not result.valid and not result.peer_chain_valid


def test_peer_gap_is_detected(tmp_path: Path) -> None:
    missing_middle = [e for e in PLANE if e["index"] != 1]
    assert "Gap" in (verify_peer_chain(missing_middle).error or "")

    logger = _logger(tmp_path)
    record_anchor(logger, PLANE)
    truncated = PLANE[:-1]  # the anchored head is gone, the rest still verifies
    result = verify_anchors(logger, truncated)
    assert not result.valid and result.peer_chain_valid
    assert "Gap: anchored receipt" in (result.error or "")


def test_rewritten_peer_head_no_longer_matches_anchor(tmp_path: Path) -> None:
    logger = _logger(tmp_path)
    record_anchor(logger, PLANE)
    rewritten = copy.deepcopy(PLANE)
    rewritten[-1]["timestamp_utc"] = "2000-01-01T00:00:00+00:00"
    rewritten[-1]["entry_hash"] = peer_entry_hash(rewritten[-1])  # chain itself still verifies
    assert verify_peer_chain(rewritten).valid
    result = verify_anchors(logger, rewritten)
    assert not result.valid and "no longer matches its anchor" in (result.error or "")


def test_tampered_own_anchor_is_detected(tmp_path: Path) -> None:
    logger = _logger(tmp_path)
    record_anchor(logger, PLANE)
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("UPDATE audit_events SET summary = 'edited' WHERE event_type = 'chain_anchor'")
    result = verify_anchors(logger, PLANE)
    assert not result.valid and not result.own_chain_valid


def test_anchor_endpoints(tmp_path: Path) -> None:
    cfg = FirewallConfig(upstream_base_url="mock", audit_db_path=str(tmp_path / "api.db"), hmac_secret="t")
    client = TestClient(create_app(cfg))
    broken = [e for e in PLANE if e["index"] != 0]
    assert client.post("/v1/anchors", json={"entries": broken}).status_code == 400
    assert client.post("/v1/anchors", json={"entries": PLANE}).status_code == 200
    verdict = client.post("/v1/anchors/verify", json={"entries": PLANE}).json()
    assert verdict["valid"] is True and verdict["anchors_checked"] == 1
    export = client.get("/v1/audit/export").json()
    assert export["chain_valid"] is True and export["events"][0]["id"] == 1
