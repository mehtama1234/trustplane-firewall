"""MCP tool-call firewall with HMAC-SHA256 capability tokens, argument validation, and loop limits."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


@dataclass
class CapabilityClaims:
    subject: str
    allowed_tools: list[str]
    exp: int
    iat: int
    jti: str
    max_calls_per_minute: int = 30


class CapabilityTokenManager:
    """Issues and verifies HMAC-SHA256 signed MCP capability tokens."""

    def __init__(self, secret_key: str) -> None:
        if not secret_key:
            raise ValueError("secret_key must be non-empty")
        self._secret = secret_key.encode("utf-8")

    def issue_token(
        self,
        subject: str,
        allowed_tools: list[str],
        *,
        ttl_seconds: int = 3600,
        max_calls_per_minute: int = 30,
    ) -> str:
        now = int(time.time())
        payload = {
            "sub": subject,
            "tools": sorted(set(allowed_tools)),
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": secrets.token_hex(8),
            "rpm": max_calls_per_minute,
        }
        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = _b64url_encode(sig)
        return f"{payload_b64}.{sig_b64}"

    def verify_token(self, token: str) -> CapabilityClaims:
        if not token or "." not in token:
            raise ValueError("Malformed capability token")
        parts = token.split(".")
        if len(parts) != 2:
            raise ValueError("Malformed capability token")
        payload_b64, sig_b64 = parts
        expected_sig = hmac.new(
            self._secret, payload_b64.encode("ascii"), hashlib.sha256
        ).digest()
        expected_sig_b64 = _b64url_encode(expected_sig)

        if not hmac.compare_digest(expected_sig_b64, sig_b64):
            raise ValueError("Invalid HMAC signature")

        try:
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise ValueError("Invalid token payload") from exc

        now = int(time.time())
        if int(payload.get("exp", 0)) < now:
            raise ValueError("Capability token expired")

        return CapabilityClaims(
            subject=str(payload["sub"]),
            allowed_tools=list(payload.get("tools", [])),
            exp=int(payload["exp"]),
            iat=int(payload["iat"]),
            jti=str(payload.get("jti", "")),
            max_calls_per_minute=int(payload.get("rpm", 30)),
        )


@dataclass(frozen=True)
class ToolPolicy:
    name: str
    required_args: tuple[str, ...]
    allowed_args: tuple[str, ...]
    arg_types: dict[str, type] = field(default_factory=dict)
    max_arg_length: int = 4096
    check_path_traversal: bool = False
    check_sql_injection: bool = False
    check_command_injection: bool = False
    check_ssrf: bool = False
    allowed_path_prefixes: tuple[str, ...] = ()


DEFAULT_TOOL_POLICIES: dict[str, ToolPolicy] = {
    "read_file": ToolPolicy(
        name="read_file",
        required_args=("path",),
        allowed_args=("path", "encoding", "max_bytes"),
        arg_types={"path": str, "encoding": str, "max_bytes": int},
        check_path_traversal=True,
    ),
    "write_file": ToolPolicy(
        name="write_file",
        required_args=("path", "content"),
        allowed_args=("path", "content", "mode"),
        arg_types={"path": str, "content": str, "mode": str},
        check_path_traversal=True,
    ),
    "sql_query": ToolPolicy(
        name="sql_query",
        required_args=("query",),
        allowed_args=("query", "limit", "database"),
        arg_types={"query": str, "limit": int, "database": str},
        check_sql_injection=True,
    ),
    "run_shell": ToolPolicy(
        name="run_shell",
        required_args=("command",),
        allowed_args=("command", "cwd", "timeout"),
        arg_types={"command": str, "cwd": str, "timeout": int},
        check_command_injection=True,
        check_path_traversal=True,
    ),
    "http_fetch": ToolPolicy(
        name="http_fetch",
        required_args=("url",),
        allowed_args=("url", "method", "headers"),
        arg_types={"url": str, "method": str, "headers": dict},
        check_ssrf=True,
    ),
    "send_email": ToolPolicy(
        name="send_email",
        required_args=("to", "subject", "body"),
        allowed_args=("to", "subject", "body"),
        arg_types={"to": str, "subject": str, "body": str},
    ),
}

_PATH_TRAVERSAL_RE = re.compile(
    r"(?:\.\.[/\\]|[/\\]\.\.|^/etc/(?:passwd|shadow|sudoers)|"
    r"[/\\]\.env(?:\b|$)|[/\\]\.ssh[/\\]|"
    r"(?:^|[\\/])windows[\\/]system32|\x00|file://)",
    re.IGNORECASE,
)

_SQL_INJECTION_RE = re.compile(
    r"(?:\b(?:drop|truncate|alter)\s+(?:table|database|schema|view)\b|"
    r"\bdelete\s+from\b(?![^;]*\bwhere\b)|"
    r"\bunion\s+(?:all\s+)?select\b|"
    r"(?:'|\")\s*or\s+(?:'1'\s*=\s*'1'|\"1\"\s*=\s*\"1\"|1\s*=\s*1\b|true\b)|"
    r";\s*(?:drop|delete|insert|update|exec|execute|shutdown|xp_cmdshell)\b|"
    r"\binto\s+(?:outfile|dumpfile)\b|--\s*$)",
    re.IGNORECASE,
)

_CMD_INJECTION_RE = re.compile(
    r"(?:[;&|]{1,2}|`|\$\(|>\s*/dev/tcp|\brm\s+-rf\b|\bchmod\s+777\b|"
    r"\bcurl\b[^|\n]*\|\s*(?:sh|bash|zsh)\b|\bwget\b[^|\n]*\|\s*(?:sh|bash)\b|"
    r"\bnc\s+-[a-z]*e\b|\bpowershell\b[^\n]*-enc(?:odedcommand)?\b|"
    r"\bmkfifo\b|\bpython[3]?\s+-c\b[^\n]*(?:socket|pty|subprocess))",
    re.IGNORECASE,
)

_SSRF_RE = re.compile(
    r"(?:^(?:file|gopher|dict|ftp)://|"
    r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|169\.254\.169\.254|"
    r"metadata\.google\.internal|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/|$))",
    re.IGNORECASE,
)


@dataclass
class MCPDecision:
    allowed: bool
    reason: str
    risk_score: float
    violations: list[str] = field(default_factory=list)
    tool_name: str = ""
    subject: str = ""


class MCPGuard:
    """Enforces HMAC capability tokens, per-tool argument schemas, injection checks, and loop limits."""

    def __init__(
        self,
        token_manager: CapabilityTokenManager,
        policies: dict[str, ToolPolicy] | None = None,
        *,
        max_identical_repeats: int = 5,
        window_seconds: int = 60,
    ) -> None:
        self.token_manager = token_manager
        self.policies = dict(DEFAULT_TOOL_POLICIES)
        if policies:
            self.policies.update(policies)
        self.max_identical_repeats = max_identical_repeats
        self.window_seconds = window_seconds
        self._call_timestamps: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._call_fingerprints: dict[tuple[str, str, str], deque[float]] = defaultdict(deque)

    def authorize(
        self,
        token: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> MCPDecision:
        violations: list[str] = []

        # 1. Verify HMAC-SHA256 capability token
        try:
            claims = self.token_manager.verify_token(token)
        except ValueError as exc:
            return MCPDecision(
                allowed=False,
                reason=f"Token verification failed: {exc}",
                risk_score=1.0,
                violations=["invalid_capability_token"],
                tool_name=tool_name,
                subject="unknown",
            )

        # 2. Enforce tool allowlist in token
        if "*" not in claims.allowed_tools and tool_name not in claims.allowed_tools:
            return MCPDecision(
                allowed=False,
                reason=f"Tool '{tool_name}' is not authorized by capability token",
                risk_score=0.95,
                violations=["tool_not_in_capability_scope"],
                tool_name=tool_name,
                subject=claims.subject,
            )

        # 3. Validate tool policy & argument schema
        policy = self.policies.get(tool_name)
        if policy is None:
            return MCPDecision(
                allowed=False,
                reason=f"No security policy registered for tool '{tool_name}'",
                risk_score=0.90,
                violations=["unknown_tool_policy"],
                tool_name=tool_name,
                subject=claims.subject,
            )

        if not isinstance(arguments, dict):
            return MCPDecision(
                allowed=False,
                reason="Tool arguments must be a JSON object",
                risk_score=0.85,
                violations=["invalid_arguments_type"],
                tool_name=tool_name,
                subject=claims.subject,
            )

        for req in policy.required_args:
            if req not in arguments:
                violations.append(f"missing_required_arg:{req}")

        for key, value in arguments.items():
            if policy.allowed_args and key not in policy.allowed_args:
                violations.append(f"unexpected_arg:{key}")
                continue
            expected_type = policy.arg_types.get(key)
            if expected_type is not None and not isinstance(value, expected_type):
                violations.append(f"invalid_arg_type:{key}")
            if isinstance(value, str) and len(value) > policy.max_arg_length:
                violations.append(f"arg_exceeds_max_length:{key}")

        # 4. Run injection & SSRF scanners on string arguments
        for key, value in arguments.items():
            if not isinstance(value, str):
                continue
            if policy.check_path_traversal and _PATH_TRAVERSAL_RE.search(value):
                violations.append(f"path_traversal_detected:{key}")
            if (
                policy.check_path_traversal
                and policy.allowed_path_prefixes
                and key == "path"
                and not value.startswith(policy.allowed_path_prefixes)
            ):
                violations.append(f"path_outside_allowed_prefix:{key}")
            if policy.check_sql_injection and _SQL_INJECTION_RE.search(value):
                violations.append(f"sql_injection_detected:{key}")
            if policy.check_command_injection and _CMD_INJECTION_RE.search(value):
                violations.append(f"command_injection_detected:{key}")
            if policy.check_ssrf and _SSRF_RE.search(value):
                violations.append(f"ssrf_target_blocked:{key}")

        if violations:
            return MCPDecision(
                allowed=False,
                reason=f"Tool call blocked due to policy violations: {', '.join(violations)}",
                risk_score=min(1.0, 0.70 + 0.10 * len(violations)),
                violations=violations,
                tool_name=tool_name,
                subject=claims.subject,
            )

        # 5. Runaway loop & sliding-window rate limiting
        now = time.monotonic()
        cutoff = now - self.window_seconds

        rate_key = (claims.subject, tool_name)
        ts_queue = self._call_timestamps[rate_key]
        while ts_queue and ts_queue[0] < cutoff:
            ts_queue.popleft()
        if len(ts_queue) >= claims.max_calls_per_minute:
            return MCPDecision(
                allowed=False,
                reason=(
                    f"Rate limit exceeded for subject '{claims.subject}' on tool '{tool_name}' "
                    f"({claims.max_calls_per_minute}/min)"
                ),
                risk_score=0.80,
                violations=["rate_limit_exceeded"],
                tool_name=tool_name,
                subject=claims.subject,
            )

        arg_digest = hashlib.sha256(
            json.dumps(arguments, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:16]
        fp_key = (claims.subject, tool_name, arg_digest)
        fp_queue = self._call_fingerprints[fp_key]
        while fp_queue and fp_queue[0] < cutoff:
            fp_queue.popleft()
        if len(fp_queue) >= self.max_identical_repeats:
            return MCPDecision(
                allowed=False,
                reason=(
                    f"Runaway loop detected: identical '{tool_name}' invocation repeated "
                    f"{self.max_identical_repeats} times in {self.window_seconds}s"
                ),
                risk_score=0.85,
                violations=["runaway_loop_detected"],
                tool_name=tool_name,
                subject=claims.subject,
            )

        ts_queue.append(now)
        fp_queue.append(now)

        return MCPDecision(
            allowed=True,
            reason="Authorized",
            risk_score=0.0,
            violations=[],
            tool_name=tool_name,
            subject=claims.subject,
        )
