"""Self-contained Hop 1 Ed25519 monotone delegation chain verifier for TrustPlane Firewall.

Wire-compatible with ``semantic-trust-plane`` ``DelegationToken`` v1
(``semantic-trust-plane.delegation-token.v1``) with zero external crypto or
``semantic_trust_plane`` import dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

DELEGATION_TOKEN_SCHEMA = "semantic-trust-plane.delegation-token.v1"

ExecutionBoundary = Literal["read_only", "read_and_propose_escalation", "hitl_signed_action"]

EXECUTION_BOUNDARY_RANK: dict[str, int] = {
    "read_only": 0,
    "read_and_propose_escalation": 1,
    "hitl_signed_action": 2,
}


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to deterministic UTF-8 canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64_decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _parse_iso_utc(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, -1, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, -1, _P)) % _P


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    if v == 0:
        return None
    x2 = (u * pow(v, -1, _P)) % _P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
        if (x * x - x2) % _P != 0:
            return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BX = _recover_x(_BY, 0)
assert _BX is not None
_B_POINT: tuple[int, int, int, int] = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY: tuple[int, int, int, int] = (0, 1, 1, 0)


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (
        (e * f) % _P,
        (g * h) % _P,
        (f * g) % _P,
        (e * h) % _P,
    )


def _scalar_mult(
    point: tuple[int, int, int, int],
    scalar: int,
) -> tuple[int, int, int, int]:
    acc = _IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return acc


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, -1, _P)
    xp = (x * zinv) % _P
    yp = (y * zinv) % _P
    out = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        out[31] |= 0x80
    return bytes(out)


def _decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    sign = (raw[31] >> 7) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    a_bytes = bytearray(digest[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 63
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    return a, digest[32:]


def _is_identity(point: tuple[int, int, int, int]) -> bool:
    x, y, z, _ = point
    return x % _P == 0 and (y - z) % _P == 0


def verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature with strict canonical scalar and small-order checks."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _decode_point(public_key)
    if a_point is None or _is_identity(a_point) or _is_identity(_scalar_mult(a_point, 8)):
        return False
    r_bytes = signature[:32]
    r_point = _decode_point(r_bytes)
    if r_point is None or _is_identity(r_point) or _is_identity(_scalar_mult(r_point, 8)):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k_digest = hashlib.sha512(r_bytes + public_key + message).digest()
    k = int.from_bytes(k_digest, "little") % _L
    lhs = _scalar_mult(_B_POINT, s)
    rhs = _point_add(r_point, _scalar_mult(a_point, k))
    return _encode_point(lhs) == _encode_point(rhs)


class Ed25519KeyPair:
    """Pure-Python RFC 8032 Ed25519 key pair."""

    def __init__(self, seed: bytes, public_key: bytes, key_id: str) -> None:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        if len(public_key) != 32:
            raise ValueError("Ed25519 public_key must be 32 bytes")
        self.seed = seed
        self.public_key = public_key
        self.key_id = key_id

    @classmethod
    def generate(cls, seed: bytes | None = None, *, key_id: str | None = None) -> Ed25519KeyPair:
        raw_seed = secrets.token_bytes(32) if seed is None else seed
        if len(raw_seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        a, _ = _expand_seed(raw_seed)
        pub = _encode_point(_scalar_mult(_B_POINT, a))
        kid = key_id or f"ed25519:{sha256_hex(pub)[:16]}"
        return cls(seed=raw_seed, public_key=pub, key_id=kid)

    def sign(self, message: bytes) -> bytes:
        a, prefix = _expand_seed(self.seed)
        r_digest = hashlib.sha512(prefix + message).digest()
        r = int.from_bytes(r_digest, "little") % _L
        r_bytes = _encode_point(_scalar_mult(_B_POINT, r))
        k_digest = hashlib.sha512(r_bytes + self.public_key + message).digest()
        k = int.from_bytes(k_digest, "little") % _L
        s = (r + k * a) % _L
        return r_bytes + s.to_bytes(32, "little")

    @staticmethod
    def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
        return verify_ed25519(public_key, message, signature)


# ---------------------------------------------------------------------------
# Wire-Compatible Delegation Token Parsing & Chain Guard
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DelegationTokenView:
    """Wire-compatible representation of ``semantic-trust-plane.delegation-token.v1``."""

    schema: str
    token_id: str
    parent_token_id: str | None
    root_token_id: str
    issuer_id: str
    subject_id: str
    role: str
    org_id: str
    allowed_concepts: tuple[str, ...]
    execution_boundary: str
    max_calls: int
    depth: int
    max_depth: int
    issued_at_utc: str
    expires_at: str
    traceparent: str
    delegator_key_id: str
    delegator_public_key_b64: str
    parent_token_hash: str | None
    signature_b64: str
    token_hash: str

    def signing_body(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "token_id": self.token_id,
            "parent_token_id": self.parent_token_id,
            "root_token_id": self.root_token_id,
            "issuer_id": self.issuer_id,
            "subject_id": self.subject_id,
            "role": self.role,
            "org_id": self.org_id,
            "allowed_concepts": list(self.allowed_concepts),
            "execution_boundary": self.execution_boundary,
            "max_calls": self.max_calls,
            "depth": self.depth,
            "max_depth": self.max_depth,
            "issued_at_utc": self.issued_at_utc,
            "expires_at": self.expires_at,
            "traceparent": self.traceparent,
            "delegator_key_id": self.delegator_key_id,
            "delegator_public_key_b64": self.delegator_public_key_b64,
            "parent_token_hash": self.parent_token_hash,
        }

    def to_dict(self) -> dict[str, Any]:
        body = self.signing_body()
        body["signature_b64"] = self.signature_b64
        body["token_hash"] = self.token_hash
        return body

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DelegationTokenView:
        if not isinstance(data, dict):
            raise TypeError("Delegation token must be a JSON object")
        required = (
            "schema",
            "token_id",
            "root_token_id",
            "issuer_id",
            "subject_id",
            "role",
            "org_id",
            "allowed_concepts",
            "execution_boundary",
            "max_calls",
            "depth",
            "max_depth",
            "issued_at_utc",
            "expires_at",
            "delegator_key_id",
            "delegator_public_key_b64",
            "signature_b64",
            "token_hash",
        )
        for key in required:
            if key not in data:
                raise ValueError(f"Missing required delegation token field: {key}")

        raw_concepts = data["allowed_concepts"]
        if not isinstance(raw_concepts, (list, tuple)) or any(
            not isinstance(c, str) or not c for c in raw_concepts
        ):
            raise ValueError("allowed_concepts must be a sequence of non-empty strings")

        parent_token_id = data.get("parent_token_id")
        if parent_token_id is not None:
            parent_token_id = str(parent_token_id)

        parent_token_hash = data.get("parent_token_hash")
        if parent_token_hash is not None:
            parent_token_hash = str(parent_token_hash)

        if isinstance(data["max_calls"], bool) or not isinstance(data["max_calls"], int):
            raise TypeError("max_calls must be an integer")
        if isinstance(data["depth"], bool) or not isinstance(data["depth"], int):
            raise TypeError("depth must be an integer")
        if isinstance(data["max_depth"], bool) or not isinstance(data["max_depth"], int):
            raise TypeError("max_depth must be an integer")

        return cls(
            schema=str(data["schema"]),
            token_id=str(data["token_id"]),
            parent_token_id=parent_token_id,
            root_token_id=str(data["root_token_id"]),
            issuer_id=str(data["issuer_id"]),
            subject_id=str(data["subject_id"]),
            role=str(data["role"]),
            org_id=str(data["org_id"]),
            allowed_concepts=tuple(raw_concepts),
            execution_boundary=str(data["execution_boundary"]),
            max_calls=data["max_calls"],
            depth=data["depth"],
            max_depth=data["max_depth"],
            issued_at_utc=str(data["issued_at_utc"]),
            expires_at=str(data["expires_at"]),
            traceparent=str(data.get("traceparent", "")),
            delegator_key_id=str(data["delegator_key_id"]),
            delegator_public_key_b64=str(data["delegator_public_key_b64"]),
            parent_token_hash=parent_token_hash,
            signature_b64=str(data["signature_b64"]),
            token_hash=str(data["token_hash"]),
        )


def encode_delegation_chain(chain: Sequence[DelegationTokenView | dict[str, Any]]) -> str:
    """Encode a delegation chain as an unpadded base64url canonical JSON array."""
    serialized = [
        item.to_dict() if isinstance(item, DelegationTokenView) else dict(item)
        for item in chain
    ]
    return _b64u_encode(canonical_json_bytes(serialized))


def decode_delegation_chain(
    chain_or_encoded: Sequence[DelegationTokenView | dict[str, Any]] | dict[str, Any] | str,
) -> list[DelegationTokenView]:
    """Decode a delegation chain from a base64url string, single token dict, or list of dicts."""
    raw_items: Any
    if isinstance(chain_or_encoded, str):
        token_str = chain_or_encoded.strip()
        if not token_str:
            raise ValueError("Empty delegation chain string")
        try:
            decoded_bytes = _b64u_decode(token_str)
            raw_items = json.loads(decoded_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid base64url delegation chain: {exc}") from exc
    elif isinstance(chain_or_encoded, dict):
        raw_items = [chain_or_encoded]
    elif isinstance(chain_or_encoded, (list, tuple)):
        raw_items = list(chain_or_encoded)
    else:
        raise TypeError("Unsupported delegation chain container type")

    if isinstance(raw_items, dict):
        raw_items = [raw_items]
    if not isinstance(raw_items, list) or len(raw_items) == 0:
        raise ValueError("Delegation chain must be a non-empty list")

    tokens: list[DelegationTokenView] = []
    for item in raw_items:
        if isinstance(item, DelegationTokenView):
            tokens.append(item)
        elif isinstance(item, dict):
            tokens.append(DelegationTokenView.from_dict(item))
        else:
            raise TypeError("Each delegation chain element must be a token object")
    return tokens


@dataclass(frozen=True)
class DelegationCheckResult:
    valid: bool
    violation_code: str | None
    reason: str
    token_id: str = ""
    root_token_id: str = ""
    org_id: str = ""
    execution_boundary: str = "read_only"
    allowed_concepts: tuple[str, ...] = ()
    depth: int = 0
    remaining_calls: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "violation_code": self.violation_code,
            "reason": self.reason,
            "token_id": self.token_id,
            "root_token_id": self.root_token_id,
            "org_id": self.org_id,
            "execution_boundary": self.execution_boundary,
            "allowed_concepts": list(self.allowed_concepts),
            "depth": self.depth,
            "remaining_calls": self.remaining_calls,
        }


def _fail_result(
    violation_code: str,
    reason: str,
    token: DelegationTokenView | None = None,
    remaining_calls: int = 0,
) -> DelegationCheckResult:
    if token is None:
        return DelegationCheckResult(
            valid=False,
            violation_code=violation_code,
            reason=reason,
            remaining_calls=remaining_calls,
        )
    return DelegationCheckResult(
        valid=False,
        violation_code=violation_code,
        reason=reason,
        token_id=token.token_id,
        root_token_id=token.root_token_id,
        org_id=token.org_id,
        execution_boundary=token.execution_boundary,
        allowed_concepts=token.allowed_concepts,
        depth=token.depth,
        remaining_calls=remaining_calls,
    )


class DelegationChainGuard:
    """Thread-safe Hop 1 Ed25519 delegation chain verifier and call-budget enforcer."""

    def __init__(
        self,
        *,
        trusted_root_public_keys: set[str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._revoked_token_ids: dict[str, str] = {}
        self._call_counts: dict[str, int] = {}
        self._trusted_root_public_keys: set[str] | None = (
            set(trusted_root_public_keys) if trusted_root_public_keys is not None else None
        )

    @property
    def revoked_token_ids(self) -> set[str]:
        with self._lock:
            return set(self._revoked_token_ids.keys())

    @property
    def call_counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._call_counts)

    def revoke_token(self, token_id: str, reason: str = "revoked") -> None:
        if not token_id:
            raise ValueError("token_id must be non-empty")
        with self._lock:
            self._revoked_token_ids[token_id] = reason

    def is_revoked(self, token_id: str) -> tuple[bool, str | None]:
        with self._lock:
            reason = self._revoked_token_ids.get(token_id)
            return (reason is not None, reason)

    def get_usage(self, token_id: str) -> int:
        with self._lock:
            return self._call_counts.get(token_id, 0)

    def verify_and_consume(
        self,
        chain_or_encoded: Sequence[DelegationTokenView | dict[str, Any]] | dict[str, Any] | str,
        *,
        concept_id: str | None = None,
        org_id: str | None = None,
        required_boundary: str | None = None,
        consume_call: bool = True,
        trusted_root_public_keys: set[str] | None = None,
        now_utc: datetime | None = None,
    ) -> DelegationCheckResult:
        try:
            chain = decode_delegation_chain(chain_or_encoded)
        except (TypeError, ValueError) as exc:
            return _fail_result("BROKEN_CHAIN", str(exc))

        now = now_utc.astimezone(UTC) if now_utc is not None else datetime.now(UTC)
        if now_utc is not None and now_utc.tzinfo is None:
            now = now_utc.replace(tzinfo=UTC)

        effective_trusted_keys = (
            trusted_root_public_keys
            if trusted_root_public_keys is not None
            else self._trusted_root_public_keys
        )

        root = chain[0]
        leaf = chain[-1]

        with self._lock:
            # 1. Verify cryptographic signatures, schemas, and token hashes across the entire chain.
            for tok in chain:
                if tok.schema != DELEGATION_TOKEN_SCHEMA:
                    return _fail_result(
                        "BROKEN_CHAIN",
                        f"Unsupported delegation token schema '{tok.schema}'",
                        tok,
                    )
                if not tok.token_id or not tok.root_token_id or not tok.org_id:
                    return _fail_result(
                        "BROKEN_CHAIN",
                        "Delegation token missing required identifier fields",
                        tok,
                    )

                signing_body = tok.signing_body()
                body_bytes = canonical_json_bytes(signing_body)
                expected_hash = sha256_hex(canonical_json_bytes({**signing_body, "signature_b64": tok.signature_b64}))
                if tok.token_hash != expected_hash:
                    return _fail_result(
                        "INVALID_SIGNATURE",
                        f"token_hash mismatch for token '{tok.token_id}'",
                        tok,
                    )
                try:
                    pub_bytes = _b64_decode(tok.delegator_public_key_b64)
                    sig_bytes = _b64_decode(tok.signature_b64)
                except (ValueError, UnicodeEncodeError):
                    return _fail_result(
                        "INVALID_SIGNATURE",
                        f"Malformed base64 Ed25519 key or signature on token '{tok.token_id}'",
                        tok,
                    )
                if not verify_ed25519(pub_bytes, body_bytes, sig_bytes):
                    return _fail_result(
                        "INVALID_SIGNATURE",
                        f"Ed25519 signature verification failed for token '{tok.token_id}'",
                        tok,
                    )

            # 2. Check trusted root key pinning if configured.
            if (
                effective_trusted_keys is not None
                and root.delegator_public_key_b64 not in effective_trusted_keys
            ):
                return _fail_result(
                    "UNTRUSTED_ROOT_KEY",
                    f"Root delegator public key '{root.delegator_key_id}' is not trusted",
                    root,
                )

            # 3. Validate root token structural invariants.
            if root.depth != 0 or root.parent_token_id is not None or root.parent_token_hash is not None:
                return _fail_result(
                    "BROKEN_CHAIN",
                    "Root delegation token must have depth=0 and null parent references",
                    root,
                )
            if root.root_token_id != root.token_id:
                return _fail_result(
                    "BROKEN_CHAIN",
                    "Root delegation token root_token_id must equal token_id",
                    root,
                )
            if root.max_depth < 0 or root.depth > root.max_depth:
                return _fail_result(
                    "MAX_DEPTH_EXCEEDED",
                    f"Root token depth {root.depth} exceeds max_depth {root.max_depth}",
                    root,
                )
            if root.max_calls < 1:
                return _fail_result(
                    "MAX_CALLS_EXCEEDED",
                    f"Root token max_calls must be >= 1, got {root.max_calls}",
                    root,
                )
            if root.execution_boundary not in EXECUTION_BOUNDARY_RANK:
                return _fail_result(
                    "BOUNDARY_ESCALATION_BLOCKED",
                    f"Unknown execution_boundary '{root.execution_boundary}'",
                    root,
                )
            if not root.allowed_concepts:
                return _fail_result(
                    "CONCEPT_WIDENING_BLOCKED",
                    "Root token allowed_concepts cannot be empty",
                    root,
                )

            # 4. Validate chain linkage and strict monotone attenuation across every hop.
            for idx in range(1, len(chain)):
                parent = chain[idx - 1]
                child = chain[idx]

                if child.parent_token_id != parent.token_id:
                    return _fail_result(
                        "BROKEN_CHAIN",
                        f"parent_token_id mismatch at depth {idx}",
                        child,
                    )
                if child.parent_token_hash != parent.token_hash:
                    return _fail_result(
                        "BROKEN_CHAIN",
                        f"parent_token_hash mismatch at depth {idx}",
                        child,
                    )
                if child.root_token_id != root.token_id:
                    return _fail_result(
                        "BROKEN_CHAIN",
                        f"root_token_id mismatch at depth {idx}",
                        child,
                    )
                if (
                    child.depth != parent.depth + 1
                    or child.max_depth > parent.max_depth
                    or child.depth > child.max_depth
                    or child.depth > parent.max_depth
                ):
                    return _fail_result(
                        "MAX_DEPTH_EXCEEDED",
                        (
                            f"Depth escalation blocked: child(depth={child.depth}, max_depth={child.max_depth}) "
                            f"vs parent(depth={parent.depth}, max_depth={parent.max_depth})"
                        ),
                        child,
                    )
                if child.org_id != parent.org_id:
                    return _fail_result(
                        "ORG_SWITCH_BLOCKED",
                        f"Cross-org switch blocked: '{parent.org_id}' -> '{child.org_id}'",
                        child,
                    )
                if child.role != parent.role and not (
                    parent.role == "executive" and child.role != "executive"
                ):
                    return _fail_result(
                        "ROLE_ESCALATION_BLOCKED",
                        f"Role escalation blocked: '{parent.role}' -> '{child.role}'",
                        child,
                    )
                if (
                    child.execution_boundary not in EXECUTION_BOUNDARY_RANK
                    or parent.execution_boundary not in EXECUTION_BOUNDARY_RANK
                    or EXECUTION_BOUNDARY_RANK[child.execution_boundary]
                    > EXECUTION_BOUNDARY_RANK[parent.execution_boundary]
                ):
                    return _fail_result(
                        "BOUNDARY_ESCALATION_BLOCKED",
                        (
                            f"Execution boundary escalation blocked: "
                            f"'{parent.execution_boundary}' -> '{child.execution_boundary}'"
                        ),
                        child,
                    )
                if not child.allowed_concepts:
                    return _fail_result(
                        "CONCEPT_WIDENING_BLOCKED",
                        "Child token allowed_concepts cannot be empty",
                        child,
                    )
                parent_concepts = set(parent.allowed_concepts)
                child_concepts = set(child.allowed_concepts)
                if "*" in child_concepts and "*" not in parent_concepts:
                    return _fail_result(
                        "CONCEPT_WIDENING_BLOCKED",
                        "Wildcard '*' concept escalation is forbidden",
                        child,
                    )
                if "*" not in parent_concepts and not child_concepts.issubset(parent_concepts):
                    widened = sorted(child_concepts - parent_concepts)
                    return _fail_result(
                        "CONCEPT_WIDENING_BLOCKED",
                        f"Concept scope widening blocked: {widened}",
                        child,
                    )
                if child.max_calls < 1 or child.max_calls > parent.max_calls:
                    return _fail_result(
                        "MAX_CALLS_EXCEEDED",
                        (
                            f"max_calls attenuation violated: child={child.max_calls}, "
                            f"parent_max={parent.max_calls}"
                        ),
                        child,
                    )
                try:
                    parent_exp = _parse_iso_utc(parent.expires_at)
                    child_exp = _parse_iso_utc(child.expires_at)
                except ValueError as exc:
                    return _fail_result("TOKEN_EXPIRED", f"Invalid ISO-8601 expiry: {exc}", child)
                if child_exp > parent_exp:
                    return _fail_result(
                        "EXPIRY_ESCALATION_BLOCKED",
                        f"Child expires_at ({child.expires_at}) exceeds parent ({parent.expires_at})",
                        child,
                    )

            # 5. Check revocation across all tokens (leaf vs ancestor distinction).
            last_idx = len(chain) - 1
            for idx, tok in enumerate(chain):
                if tok.token_id in self._revoked_token_ids:
                    reason_note = self._revoked_token_ids[tok.token_id]
                    if idx == last_idx:
                        return _fail_result(
                            "TOKEN_REVOKED",
                            f"Delegation token '{tok.token_id}' is revoked ({reason_note})",
                            leaf,
                        )
                    return _fail_result(
                        "PARENT_TOKEN_REVOKED",
                        f"Ancestor delegation token '{tok.token_id}' is revoked ({reason_note})",
                        leaf,
                    )

            # 6. Check expiry across every token in the chain.
            for tok in chain:
                try:
                    issued_dt = _parse_iso_utc(tok.issued_at_utc)
                    exp_dt = _parse_iso_utc(tok.expires_at)
                except ValueError as exc:
                    return _fail_result("TOKEN_EXPIRED", f"Invalid timestamp: {exc}", tok)
                if exp_dt <= issued_dt or now > exp_dt:
                    return _fail_result(
                        "TOKEN_EXPIRED",
                        f"Delegation token '{tok.token_id}' expired at {tok.expires_at}",
                        tok,
                    )

            # 7. Check target concept_id, org_id, and required_boundary against leaf token.
            if org_id is not None and org_id != leaf.org_id:
                return _fail_result(
                    "ORG_SWITCH_BLOCKED",
                    f"Requested org_id '{org_id}' does not match delegated org_id '{leaf.org_id}'",
                    leaf,
                )
            if (
                concept_id is not None
                and "*" not in leaf.allowed_concepts
                and concept_id not in leaf.allowed_concepts
            ):
                return _fail_result(
                    "CONCEPT_WIDENING_BLOCKED",
                    f"Concept '{concept_id}' is outside delegated scope {list(leaf.allowed_concepts)}",
                    leaf,
                )
            if required_boundary is not None and (
                required_boundary not in EXECUTION_BOUNDARY_RANK
                or EXECUTION_BOUNDARY_RANK[required_boundary]
                > EXECUTION_BOUNDARY_RANK[leaf.execution_boundary]
            ):
                return _fail_result(
                    "BOUNDARY_ESCALATION_BLOCKED",
                    (
                        f"Required boundary '{required_boundary}' exceeds delegated "
                        f"execution_boundary '{leaf.execution_boundary}'"
                    ),
                    leaf,
                )

            # 8. All-chain call-budget check BEFORE incrementing any counter.
            for tok in chain:
                used = self._call_counts.get(tok.token_id, 0)
                if used >= tok.max_calls:
                    return _fail_result(
                        "CALL_BUDGET_EXHAUSTED",
                        (
                            f"Call budget exhausted for token '{tok.token_id}' "
                            f"({used}/{tok.max_calls})"
                        ),
                        leaf,
                        remaining_calls=0,
                    )

            # 9. Atomically consume 1 call across every token in the chain if requested.
            if consume_call:
                for tok in chain:
                    self._call_counts[tok.token_id] = self._call_counts.get(tok.token_id, 0) + 1

            remaining_calls = min(
                tok.max_calls - self._call_counts.get(tok.token_id, 0) for tok in chain
            )

            return DelegationCheckResult(
                valid=True,
                violation_code=None,
                reason="Delegation chain verified",
                token_id=leaf.token_id,
                root_token_id=leaf.root_token_id,
                org_id=leaf.org_id,
                execution_boundary=leaf.execution_boundary,
                allowed_concepts=leaf.allowed_concepts,
                depth=leaf.depth,
                remaining_calls=max(0, remaining_calls),
            )
