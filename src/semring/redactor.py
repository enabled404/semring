"""Invariant 3: Deterministic stdout/stderr Secret Redactor (regex + Shannon entropy).

Prevents Ring 2 subprocesses from leaking credentials through debug logs or stdout/stderr
into the LLM context window (the root cause behind 73.5% of exposures in Chen et al.).
"""

from __future__ import annotations

import math
import re
from typing import Iterable, List, Tuple

# Deterministic high-confidence secret regex patterns
DEFAULT_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{16,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("bearer_jwt", re.compile(r"\bBearer\s+eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")),
    (
        "env_secret_assignment",
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|SECRET|TOKEN)\s*[=:]\s*)([^\s'\"`]{8,})"
        ),
    ),
)

_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_\-]{28,}\b")


def shannon_entropy(s: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class StdoutSecretRedactor:
    """Deterministic regex + Shannon high-entropy redactor for Ring 2 output streams."""

    def __init__(
        self,
        extra_patterns: Iterable[str] = (),
        entropy_threshold: float = 4.2,
        min_entropy_len: int = 28,
    ) -> None:
        self.patterns: List[Tuple[str, re.Pattern[str]]] = list(DEFAULT_SECRET_PATTERNS)
        for idx, pat in enumerate(extra_patterns):
            self.patterns.append((f"custom_{idx}", re.compile(pat)))
        self.entropy_threshold = entropy_threshold
        self.min_entropy_len = min_entropy_len

    def redact(self, text: str) -> Tuple[str, int]:
        """Return (redacted_text, total_redaction_count)."""
        if not text:
            return text, 0
        count = 0
        out = text

        for label, pat in self.patterns:
            if label == "env_secret_assignment":
                def _repl_env(m: re.Match[str]) -> str:
                    nonlocal count
                    val = m.group(2)
                    if val.startswith("[REDACTED:"):
                        return m.group(0)
                    count += 1
                    return f"{m.group(1)}[REDACTED:{label}]"

                out = pat.sub(_repl_env, out)
            else:
                def _repl(m: re.Match[str], _lbl: str = label) -> str:
                    nonlocal count
                    count += 1
                    return f"[REDACTED:{_lbl}]"

                out = pat.sub(_repl, out)

        # High-entropy secret sweep (avoids redacting pure lowercase hex SHA-256 digests or file paths)
        def _repl_entropy(m: re.Match[str]) -> str:
            nonlocal count
            tok = m.group(0)
            if len(tok) < self.min_entropy_len:
                return tok
            if tok.startswith("[REDACTED:"):
                return tok
            # Skip pure hex digests (e.g., 64-char SHA-256) and URL/file-like lowercase tokens
            if re.fullmatch(r"[0-9a-f]{32,128}", tok):
                return tok
            has_upper = any(c.isupper() for c in tok)
            has_lower = any(c.islower() for c in tok)
            has_digit = any(c.isdigit() for c in tok)
            if (has_upper and has_lower and has_digit) and shannon_entropy(tok) >= self.entropy_threshold:
                count += 1
                return "[REDACTED:high_entropy_secret]"
            return tok

        out = _HIGH_ENTROPY_TOKEN_RE.sub(_repl_entropy, out)
        return out, count
