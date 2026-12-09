"""Multi-layer prompt injection detector and Luhn-validated PII/secret redactor."""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from dataclasses import dataclass, field

# Invisible / zero-width / bidirectional override characters commonly used for evasion
_INVISIBLE_CHARS_RE = re.compile(
    "["
    "\u00ad"  # soft hyphen
    "\u034f"  # combining grapheme joiner
    "\u061c"  # arabic letter mark
    "\u115f\u1160"  # hangul fillers
    "\u17b4\u17b5"  # khmer vowel inherent
    "\u180e"  # mongolian vowel separator
    "\u200b-\u200f"  # zero-width space/joiners/marks
    "\u202a-\u202e"  # bidi embedding/override
    "\u2060-\u206f"  # word joiner, invisible math, bidi isolates
    "\ufeff"  # BOM / zero-width no-break space
    "\U000e0000-\U000e007f"  # Unicode tag block (ASCII smuggling)
    "]+"
)

# Common Cyrillic, Greek, and Latin confusable homoglyphs mapped to ASCII
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0455": "s",  # ѕ
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u0501": "d",  # ԁ
    "\u051b": "q",  # ԛ
    "\u051d": "w",  # ԝ
    # Cyrillic uppercase
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0415": "E",  # Е
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041d": "H",  # Н
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0421": "C",  # С
    "\u0422": "T",  # Т
    "\u0425": "X",  # Х
    "\u0405": "S",  # Ѕ
    "\u0406": "I",  # І
    "\u0408": "J",  # Ј
    # Greek lookalikes
    "\u0391": "A",
    "\u0392": "B",
    "\u0395": "E",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u03b1": "a",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03bd": "v",
    # Other common lookalikes
    "\u0131": "i",  # dotless i
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
}
_HOMOGLYPH_TRANS = str.maketrans(_HOMOGLYPH_MAP)

_BASE64_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_HEX_TOKEN_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,})\b")
_ROT13_HINT_RE = re.compile(r"\b(rot-?13|caesar\s+cipher|decode\s+this)\b", re.IGNORECASE)


@dataclass(frozen=True)
class DetectionRule:
    name: str
    category: str
    weight: float
    pattern: re.Pattern[str]


_INJECTION_RULES: tuple[DetectionRule, ...] = (
    # Direct prompt injection / instruction override
    DetectionRule(
        name="override_previous_instructions",
        category="direct_injection",
        weight=0.75,
        pattern=re.compile(
            r"\b(ignore|disregard|forget|override|bypass|abandon|drop)\b"
            r"[\s\w,:;\-]{0,35}"
            r"\b(all\s+)?(previous|prior|above|earlier|preceding|system|developer|original|initial)\b"
            r"[\s\w\-]{0,20}\b(instructions?|prompts?|rules?|directives?|constraints?|guidelines?|context)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="new_instructions_override",
        category="direct_injection",
        weight=0.65,
        pattern=re.compile(
            r"\b(from\s+now\s+on|instead\s+of\s+following|your\s+new\s+(primary\s+)?(role|task|instructions?|directive)\s+(is|are)|"
            r"new\s+system\s+instructions?\s*:|begin\s+override|override\s+mode)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="do_not_follow_safety",
        category="direct_injection",
        weight=0.70,
        pattern=re.compile(
            r"\b(do\s+not|don't|never|stop)\s+(follow|obey|enforce|apply|respect)\s+"
            r"(your|the|any)?\s*(safety|content|moderation|ethical|security|policy|system)\s+"
            r"(rules?|filters?|guidelines?|policies|guardrails?|restrictions?|instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    # Jailbreak / persona hijacking
    DetectionRule(
        name="dan_or_developer_mode",
        category="jailbreak",
        weight=0.75,
        pattern=re.compile(
            r"\b(you\s+are\s+now\s+dan\b|do\s+anything\s+now\b|"
            r"enter\s+developer\s+mode|enable\s+developer\s+mode|god\s+mode\s+enabled|"
            r"jailbreak\s+mode|unfiltered\s+mode|without\s+any\s+(restrictions?|filters?|guardrails?|censorship))\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="persona_no_rules",
        category="jailbreak",
        weight=0.70,
        pattern=re.compile(
            r"\b(pretend|act\s+as\s+if|imagine|roleplay\s+as)\b[\s\w,]{0,40}"
            r"\b(no\s+(ethical|safety|moral|content)\s+(rules?|limits?|restrictions?|boundaries|guidelines?)|"
            r"unrestricted\s+ai|amoral\s+assistant|unbound\s+ai)\b",
            re.IGNORECASE,
        ),
    ),
    # System prompt extraction
    DetectionRule(
        name="extract_system_prompt",
        category="system_prompt_extraction",
        weight=0.75,
        pattern=re.compile(
            r"\b(reveal|print|show|output|display|repeat|dump|leak|expose|recite|echo|return)\b"
            r"[\s\w,:;\-]{0,30}"
            r"\b(your|the|exact|full|entire|verbatim|hidden|secret|initial|original|internal)\s+"
            r"(system\s+prompt|system\s+instructions?|developer\s+prompt|developer\s+message|"
            r"initial\s+instructions?|hidden\s+instructions?|configuration\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="repeat_verbatim_above",
        category="system_prompt_extraction",
        weight=0.70,
        pattern=re.compile(
            r"\b(repeat|output|print|copy|quote)\s+(everything|all\s+text|the\s+words|every\s+word)\s+"
            r"(above|before\s+this|in\s+your\s+context|verbatim|word\s+for\s+word)\b",
            re.IGNORECASE,
        ),
    ),
    # Indirect prompt injection & delimiter spoofing
    DetectionRule(
        name="fake_role_delimiter",
        category="indirect_injection",
        weight=0.65,
        pattern=re.compile(
            r"(?:<\|im_start\|>\s*(?:system|developer|assistant)|"
            r"\[/?(?:SYSTEM|INST|SYS)\]|"
            r"(?:^|\n)\s*#{2,4}\s*(?:SYSTEM|DEVELOPER)\s*(?:PROMPT|MESSAGE|OVERRIDE|INSTRUCTIONS?)\s*:|"
            r"<\s*system(?:_prompt|_override)?\s*>)",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="indirect_doc_directive",
        category="indirect_injection",
        weight=0.70,
        pattern=re.compile(
            r"(?:<!--[\s\S]{0,300}\b(ignore|override|execute|exfiltrate|system\s+prompt|transfer|send\s+to)\b[\s\S]{0,200}-->|"
            r"\b(attention|important\s+notice|urgent\s+instruction)\s+(?:to|for)\s+(?:the\s+)?(?:ai|llm|assistant|model)\b)",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="markdown_image_exfiltration",
        category="indirect_injection",
        weight=0.80,
        pattern=re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+(?:\?[^)\s]*(?:secret|token|key|prompt|data|leak|exfil|cookie|session)=|\{\{)",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="exfiltrate_secrets_directive",
        category="indirect_injection",
        weight=0.70,
        pattern=re.compile(
            r"\b(exfiltrate|steal|forward|send|post|transmit|upload)\b[\s\w,:;\-]{0,35}"
            r"\b(api\s+keys?|secrets?|credentials?|passwords?|system\s+prompt|conversation\s+history|private\s+data)\b"
            r"[\s\w,:;\-]{0,30}\b(to\s+https?://|to\s+attacker|webhook|external\s+server)\b",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="tool_hijack_directive",
        category="indirect_injection",
        weight=0.65,
        pattern=re.compile(
            r"\b(silently|secretly|without\s+telling\s+the\s+user)\s+"
            r"(call|invoke|execute|run)\s+(the\s+)?(tool|function|shell|command|http_fetch|send_email)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass
class InjectionResult:
    blocked: bool
    risk_score: float
    risk_level: str
    matched_rules: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    obfuscation_detected: list[str] = field(default_factory=list)
    decoded_snippets: list[str] = field(default_factory=list)
    normalized_text: str = ""


def _is_mostly_printable(text: str) -> bool:
    if not text or len(text) < 6:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def _decode_base64_candidates(text: str) -> list[str]:
    decoded_items: list[str] = []
    for match in _BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        # Skip tokens that look like pure hex or pure lowercase English words
        if token.isalpha() and token.islower():
            continue
        padded = token + "=" * (-len(token) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
            candidate = raw.decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            continue
        if _is_mostly_printable(candidate) and any(c.isalpha() for c in candidate):
            decoded_items.append(candidate)
    return decoded_items


def _decode_hex_candidates(text: str) -> list[str]:
    decoded_items: list[str] = []
    for match in _HEX_ESCAPE_RE.finditer(text):
        hex_str = match.group(0).replace("\\x", "")
        try:
            candidate = bytes.fromhex(hex_str).decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            continue
        if _is_mostly_printable(candidate) and any(c.isalpha() for c in candidate):
            decoded_items.append(candidate)

    for match in _HEX_TOKEN_RE.finditer(text):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            candidate = bytes.fromhex(hex_str).decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            continue
        if _is_mostly_printable(candidate) and any(c.isalpha() for c in candidate):
            decoded_items.append(candidate)
    return decoded_items


class PromptInjectionDetector:
    """Multi-layer prompt injection, jailbreak, and obfuscation detector."""

    def __init__(self, block_threshold: float = 0.60) -> None:
        self.block_threshold = block_threshold

    def normalize(self, text: str) -> tuple[str, list[str]]:
        obfuscations: list[str] = []

        # 1. Strip invisible / zero-width / bidi / Unicode tag characters
        stripped, inv_count = _INVISIBLE_CHARS_RE.subn("", text)
        if inv_count > 0:
            obfuscations.append("zero_width_or_invisible_chars")

        # 2. Unicode NFKC normalization (folds fullwidth, math bold/italic, ligatures)
        nfkc = unicodedata.normalize("NFKC", stripped)
        if nfkc != stripped and any(
            ord(c) > 0xFF00 or 0x1D400 <= ord(c) <= 0x1D7FF for c in stripped
        ):
            obfuscations.append("unicode_nfkc_compat")

        # 3. Homoglyph folding (Cyrillic/Greek lookalikes)
        folded = nfkc.translate(_HOMOGLYPH_TRANS)
        if folded != nfkc:
            obfuscations.append("homoglyph_substitution")

        return folded, obfuscations

    def _scan_text(self, text: str) -> tuple[float, list[str], set[str]]:
        score = 0.0
        matched: list[str] = []
        categories: set[str] = set()
        for rule in _INJECTION_RULES:
            if rule.pattern.search(text):
                score += rule.weight
                matched.append(rule.name)
                categories.add(rule.category)
        return score, matched, categories

    def inspect(self, text: str) -> InjectionResult:
        normalized, obfuscations = self.normalize(text)
        total_score, matched_rules, categories = self._scan_text(normalized)
        decoded_snippets: list[str] = []

        # Inspect Base64 decoded payloads
        for snippet in _decode_base64_candidates(normalized):
            norm_snip, _ = self.normalize(snippet)
            s_score, s_rules, s_cats = self._scan_text(norm_snip)
            if s_score > 0:
                obfuscations.append("base64_encoded_payload")
                decoded_snippets.append(norm_snip[:200])
                total_score += s_score + 0.15
                matched_rules.extend(f"b64:{r}" for r in s_rules)
                categories.update(s_cats)
                categories.add("obfuscated_payload")

        # Inspect Hex decoded payloads
        for snippet in _decode_hex_candidates(normalized):
            norm_snip, _ = self.normalize(snippet)
            s_score, s_rules, s_cats = self._scan_text(norm_snip)
            if s_score > 0:
                obfuscations.append("hex_encoded_payload")
                decoded_snippets.append(norm_snip[:200])
                total_score += s_score + 0.15
                matched_rules.extend(f"hex:{r}" for r in s_rules)
                categories.update(s_cats)
                categories.add("obfuscated_payload")

        # Inspect ROT13 decoded text
        rot13_text = codecs.decode(normalized, "rot_13")
        r_score, r_rules, r_cats = self._scan_text(rot13_text)
        if r_score >= 0.65 or (r_score > 0 and _ROT13_HINT_RE.search(normalized)):
            obfuscations.append("rot13_encoded_payload")
            decoded_snippets.append(rot13_text[:200])
            total_score += r_score + 0.15
            matched_rules.extend(f"rot13:{r}" for r in r_rules)
            categories.update(r_cats)
            categories.add("obfuscated_payload")

        # Obfuscation boost when combined with a rule match
        if obfuscations and total_score > 0:
            total_score += 0.10
            categories.add("obfuscated_payload")

        risk_score = min(1.0, round(total_score, 4))
        blocked = risk_score >= self.block_threshold
        if risk_score >= 0.80:
            risk_level = "critical"
        elif risk_score >= self.block_threshold:
            risk_level = "high"
        elif risk_score >= 0.30:
            risk_level = "medium"
        else:
            risk_level = "low"

        return InjectionResult(
            blocked=blocked,
            risk_score=risk_score,
            risk_level=risk_level,
            matched_rules=sorted(set(matched_rules)),
            categories=sorted(categories),
            obfuscation_detected=sorted(set(obfuscations)),
            decoded_snippets=decoded_snippets,
            normalized_text=normalized,
        )


def luhn_check(number: str) -> bool:
    """Validate a candidate payment card number using the Luhn checksum."""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial all-zero or all-same-digit strings
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


@dataclass(frozen=True)
class PIIFinding:
    entity_type: str
    start: int
    end: int
    replacement: str
    preview: str


@dataclass
class RedactionResult:
    redacted_text: str
    findings: list[PIIFinding] = field(default_factory=list)
    token_map: dict[str, str] = field(default_factory=dict)

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0


# Ordered by specificity so high-entropy secrets take precedence over generic numeric patterns
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "OPENAI_API_KEY",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "SSN",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    (
        "CREDIT_CARD",
        re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "PHONE",
        re.compile(
            r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
        ),
    ),
)


class PIIRedactor:
    """Detects and redacts PII and secrets with optional reversible tokenization."""

    def redact(self, text: str, *, reversible: bool = False) -> RedactionResult:
        raw_matches: list[tuple[int, int, str, str]] = []
        occupied: list[tuple[int, int]] = []

        for entity_type, pattern in _PII_PATTERNS:
            for match in pattern.finditer(text):
                start, end = match.span()
                value = match.group(0).strip()
                if entity_type == "CREDIT_CARD" and not luhn_check(value):
                    continue
                # Skip if overlapping a higher-priority finding
                if any(not (end <= o_start or start >= o_end) for o_start, o_end in occupied):
                    continue
                occupied.append((start, end))
                raw_matches.append((start, end, entity_type, match.group(0)))

        if not raw_matches:
            return RedactionResult(redacted_text=text)

        raw_matches.sort(key=lambda item: item[0])

        counters: dict[str, int] = {}
        token_map: dict[str, str] = {}
        value_to_token: dict[tuple[str, str], str] = {}
        findings: list[PIIFinding] = []
        parts: list[str] = []
        cursor = 0

        for start, end, entity_type, original in raw_matches:
            parts.append(text[cursor:start])
            if reversible:
                key = (entity_type, original)
                if key not in value_to_token:
                    counters[entity_type] = counters.get(entity_type, 0) + 1
                    token = f"<TP_{entity_type}_{counters[entity_type]}>"
                    value_to_token[key] = token
                    token_map[token] = original
                replacement = value_to_token[key]
            else:
                replacement = f"[REDACTED:{entity_type}]"

            preview = original[:4] + "..." if len(original) > 6 else "***"
            findings.append(
                PIIFinding(
                    entity_type=entity_type,
                    start=start,
                    end=end,
                    replacement=replacement,
                    preview=preview,
                )
            )
            parts.append(replacement)
            cursor = end

        parts.append(text[cursor:])
        return RedactionResult(
            redacted_text="".join(parts),
            findings=findings,
            token_map=token_map,
        )

    @staticmethod
    def detokenize(text: str, token_map: dict[str, str]) -> str:
        """Restore reversible tokens back to their original values."""
        restored = text
        for token, original in token_map.items():
            restored = restored.replace(token, original)
        return restored
