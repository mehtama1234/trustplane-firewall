"""Cross-anchoring with the Semantic Trust Plane receipt ledger.

Each product keeps its own hash chain. A ``chain_anchor`` entry in this audit log
records the head of the plane's ledger, and the plane records ours the same way.
Anchor payload (identical in both products):

    {"peer": str, "peer_head_index": int, "peer_head_hash": str, "peer_entry_count": int}

``verify_anchors`` re-verifies the plane's chain with the plane's own hashing rule
(semantic_trust_plane/ledger.py) and checks every anchor against it, so tampering
(a hash that no longer matches) and gaps (an anchored or intermediate entry that is
missing) are both detected without a package dependency between the products.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Any

from trustplane_firewall.audit import AuditLogger

PEER_NAME = "semantic-trust-plane"
PEER_GENESIS = "GENESIS"
ANCHOR_EVENT = "chain_anchor"


@dataclass
class PeerChainResult:
    valid: bool
    checked_entries: int
    broken_at_index: int | None = None
    error: str | None = None


@dataclass
class AnchorVerification:
    valid: bool
    own_chain_valid: bool
    peer_chain_valid: bool
    anchors_checked: int
    error: str | None = None


def peer_entry_hash(entry: dict[str, Any]) -> str:
    """Recompute a plane receipt hash exactly as its ledger does."""
    body = {
        "index": entry["index"],
        "timestamp_utc": entry["timestamp_utc"],
        "prev_hash": entry["prev_hash"],
        "payload": entry["payload"],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_peer_chain(entries: list[dict[str, Any]]) -> PeerChainResult:
    """Verify a full plane ledger export: contiguous indexes from 0, links and hashes."""
    expected_prev = PEER_GENESIS
    for position, entry in enumerate(sorted(entries, key=lambda e: int(e["index"]))):
        index = int(entry["index"])
        if index != position:
            return PeerChainResult(False, position, position, f"Gap: receipt #{position} is missing")
        if entry.get("prev_hash") != expected_prev:
            return PeerChainResult(False, position, index, f"Broken link at receipt #{index}")
        if peer_entry_hash(entry) != entry.get("entry_hash"):
            return PeerChainResult(False, position, index, f"Tampered receipt #{index}")
        expected_prev = str(entry["entry_hash"])
    return PeerChainResult(True, len(entries))


def record_anchor(logger: AuditLogger, peer_entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Append an anchor to the plane's current head. Refuses a broken or empty peer chain."""
    check = verify_peer_chain(peer_entries)
    if not check.valid:
        raise ValueError(f"Peer chain does not verify: {check.error}")
    if not peer_entries:
        raise ValueError("Peer chain is empty; nothing to anchor.")
    head = max(peer_entries, key=lambda e: int(e["index"]))
    anchor = {
        "peer": PEER_NAME,
        "peer_head_index": int(head["index"]),
        "peer_head_hash": str(head["entry_hash"]),
        "peer_entry_count": len(peer_entries),
    }
    logger.log_event(
        event_type=ANCHOR_EVENT,
        trace_id=secrets.token_hex(16),
        span_id=secrets.token_hex(8),
        decision="anchor",
        risk_score=0.0,
        subject=PEER_NAME,
        summary=f"Anchored {PEER_NAME} receipt #{anchor['peer_head_index']}",
        payload=anchor,
    )
    return anchor


def verify_anchors(logger: AuditLogger, peer_entries: list[dict[str, Any]]) -> AnchorVerification:
    """Verify our chain, the plane's chain, and every anchor that links them."""
    own = logger.verify_chain()
    if not own.valid:
        return AnchorVerification(False, False, False, 0, f"Own chain: {own.error}")
    peer = verify_peer_chain(peer_entries)
    if not peer.valid:
        return AnchorVerification(False, True, False, 0, f"Peer chain: {peer.error}")
    by_index = {int(e["index"]): e for e in peer_entries}
    anchors = [e for e in logger.all_events() if e["event_type"] == ANCHOR_EVENT]
    for n, event in enumerate(anchors, 1):
        a = event["payload"]
        idx = int(a["peer_head_index"])
        if idx not in by_index:
            return AnchorVerification(
                False, True, True, n, f"Gap: anchored receipt #{idx} is missing from the peer export"
            )
        if by_index[idx]["entry_hash"] != a["peer_head_hash"]:
            return AnchorVerification(
                False, True, True, n, f"Tampered: receipt #{idx} no longer matches its anchor"
            )
    return AnchorVerification(True, True, True, len(anchors))
