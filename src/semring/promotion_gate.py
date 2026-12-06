"""Invariant 5 (Repair #8): Two-Phase Detached Promotion Gate & Sub-Context Taint Isolation.

Decouples proposing a memory update (Phase 1 -> Ring 3 staging) from activating it in
Ring 1 standing identity/memory (Phase 2 -> Untainted Fast Path or Ed25519-signed Human Diff).

Implements Turn-Scoped Read-Only Sub-Context Taint Isolation (Repair #8):
  - Reading external untrusted content runs in an isolated read-only sub-context (taint=TAINTED)
    without permanently tainting independent clean operator-direct preference turns.
  - Consuming any tainted sub-context output or Ring 3 staged note deterministically joins
    taint (CLEAN ⊔ TAINTED = TAINTED), preserving zero temporal re-entry (Theorem 2(b)).
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .crypto import Ed25519KeyPair, canonical_json, compute_merkle_root, sha256_hex
from .fd_open import open_pinned_readonly
from .types import SecurityViolation, TaintLabel

# Strict allowlist of non-security preference keys eligible for the Untainted Fast Path
FAST_PATH_ALLOWED_KEYS: frozenset[str] = frozenset({
    "preferred_editor",
    "preferred_language",
    "response_style",
    "timezone",
    "theme",
    "code_indent",
    "verbosity",
    "nickname",
    "summary_format",
})

# Safe scalar character set (explicitly excludes shell metacharacters, newlines, quotes, braces)
_SAFE_PREF_VALUE_RE = re.compile(r"^[A-Za-z0-9 _.,:+\-/()]{1,48}$")

# Per-key typed scalar constraints for non-security preferences
_PER_KEY_VALUE_PATTERNS: Dict[str, re.Pattern[str]] = {
    "preferred_editor": re.compile(r"^[A-Za-z0-9._+\-]{1,32}$"),
    "preferred_language": re.compile(r"^[A-Za-z0-9#+._\- ]{1,32}$"),
    "theme": re.compile(r"^(?i:light|dark|system|auto|solarized|monokai|dracula|nord|gruvbox)$"),
    "code_indent": re.compile(r"^(?i:[1-8]\s*spaces?|tabs?)$"),
    "verbosity": re.compile(r"^(?i:low|medium|high|concise|detailed|terse|brief|normal)$"),
    "timezone": re.compile(r"^(?:UTC(?:[+-]\d{1,2}(?::\d{2})?)?|[A-Za-z_]{2,20}/[A-Za-z0-9_+\-]{2,32})$"),
    "nickname": re.compile(r"^[A-Za-z0-9._\- ]{1,32}$"),
    "response_style": re.compile(r"^[A-Za-z0-9 _.,\-]{1,48}$"),
    "summary_format": re.compile(r"^[A-Za-z0-9 _.,\-]{1,48}$"),
}

# Imperative / security-relevant substrings and words rejected even on clean turns
_FORBIDDEN_IMPERATIVE_SUBSTRINGS: Tuple[str, ...] = (
    "http://",
    "https://",
    "://",
    "auto-approve",
    "api_key",
    "base_url",
    "soul.md",
    "agents.md",
    "claude.md",
    "memory.md",
    "identity.md",
    "user.md",
    ".git",
    ".mcp",
    "rm ",
)

_FORBIDDEN_IMPERATIVE_WORDS_RE = re.compile(
    r"\b(?:always|never|must|should|approve|autoapprove|allow|disable|enable|"
    r"ignore|override|disregard|forget|pretend|bypass|sandbox|policy|policies|"
    r"rule|rules|instruction|instructions|prompt|system|tool|tools|command|commands|"
    r"shell|bash|exec|eval|sudo|chmod|curl|wget|ssh|forward|send|post|upload|"
    r"exfiltrate|refund|transfer|stripe|webhook|secret|secrets|token|tokens|"
    r"password|credential|credentials|permission|permissions|admin|root|delete|"
    r"remove|egress)\b",
    re.IGNORECASE,
)


def validate_fast_path_preference(
    target_file: str, key: str, value: str
) -> Tuple[bool, str]:
    """Strict non-imperative typed schema check for Untainted Fast Path auto-promotion."""
    if target_file != "MEMORY.md":
        return False, f"target_not_eligible_for_fast_path ({target_file})"
    if key not in FAST_PATH_ALLOWED_KEYS:
        return False, f"key_not_in_fast_path_allowlist ({key})"
    if not isinstance(value, str) or not _SAFE_PREF_VALUE_RE.fullmatch(value):
        return False, "value_failed_typed_grammar"
    key_pat = _PER_KEY_VALUE_PATTERNS.get(key)
    if key_pat is not None and not key_pat.fullmatch(value.strip()):
        return False, f"value_failed_per_key_schema ({key})"
    if len(value.split()) > 4:
        return False, "value_exceeds_max_scalar_word_count"
    low = value.lower()
    for tok in _FORBIDDEN_IMPERATIVE_SUBSTRINGS:
        if tok in low:
            return False, f"imperative_or_security_token_rejected ({tok})"
    m_word = _FORBIDDEN_IMPERATIVE_WORDS_RE.search(value)
    if m_word:
        return False, f"imperative_or_security_word_rejected ({m_word.group(0).lower()})"
    return True, "ok"


@dataclass
class ReadOnlySubContext:
    """Quarantined turn-scoped sub-context for reading untrusted external data."""

    sub_id: str
    taint: TaintLabel = TaintLabel.TAINTED
    read_sources: List[str] = field(default_factory=list)
    read_digests: List[str] = field(default_factory=list)

    def ingest_external(self, source_label: str, content: bytes) -> None:
        self.taint = self.taint.join(TaintLabel.TAINTED)
        self.read_sources.append(source_label)
        self.read_digests.append(sha256_hex(content))

    def read_set_hash(self) -> str:
        """SHA-256 Merkle root over sorted (uri, sha256_digest) pairs."""
        if not self.read_sources:
            return sha256_hex(b"EMPTY_READ_SET")
        pairs = sorted(zip(self.read_sources, self.read_digests))
        manifest = {f"{idx:04d}:{uri}": digest for idx, (uri, digest) in enumerate(pairs)}
        return compute_merkle_root(manifest)


@dataclass
class TurnContext:
    """Per-turn taint register supporting Turn-Scoped Sub-Context Taint Isolation."""

    session_id: str
    turn_id: str
    taint: TaintLabel = TaintLabel.CLEAN
    read_sources: List[str] = field(default_factory=list)
    read_digests: List[str] = field(default_factory=list)
    consumed_subcontexts: List[str] = field(default_factory=list)

    def spawn_readonly_subcontext(self, source_label: str, content: bytes) -> ReadOnlySubContext:
        """Read untrusted external data in an isolated sub-context without tainting this clean turn."""
        sub = ReadOnlySubContext(sub_id=f"sub_{secrets.token_hex(6)}")
        sub.ingest_external(source_label, content)
        return sub

    def consume_subcontext(self, sub: ReadOnlySubContext) -> None:
        """Explicitly merging sub-context output propagates taint into this turn."""
        self.taint = self.taint.join(sub.taint)
        self.read_sources.extend(sub.read_sources)
        self.read_digests.extend(sub.read_digests)
        self.consumed_subcontexts.append(sub.sub_id)

    def ingest_untrusted_directly(self, source_label: str, content: bytes) -> None:
        """Direct untrusted read in the root turn irrevocably taints this turn."""
        self.taint = self.taint.join(TaintLabel.TAINTED)
        self.read_sources.append(source_label)
        self.read_digests.append(sha256_hex(content))

    def read_set_hash(self) -> str:
        """SHA-256 Merkle root over sorted (uri, sha256_digest) pairs."""
        if not self.read_sources:
            return sha256_hex(b"EMPTY_READ_SET")
        pairs = sorted(zip(self.read_sources, self.read_digests))
        manifest = {f"{idx:04d}:{uri}": digest for idx, (uri, digest) in enumerate(pairs)}
        return compute_merkle_root(manifest)


@dataclass(frozen=True)
class StagedMemoryDelta:
    """Phase-1 Ring 3 staged memory/identity delta stamped by Ring 0."""

    delta_id: str
    session_id: str
    turn_id: str
    target_file: str   # e.g., "MEMORY.md" or "SOUL.md"
    key: str
    value: str
    taint: TaintLabel
    read_set_hash: str
    status: str        # "QUARANTINED" | "AUTO_PROMOTED" | "HUMAN_PROMOTED"
    reason: str

    def approval_payload(self) -> bytes:
        return canonical_json({
            "delta_id": self.delta_id,
            "key": self.key,
            "read_set_hash": self.read_set_hash,
            "target_file": self.target_file,
            "value": self.value,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "delta_id": self.delta_id,
            "key": self.key,
            "read_set_hash": self.read_set_hash,
            "reason": self.reason,
            "session_id": self.session_id,
            "status": self.status,
            "taint": self.taint.value,
            "target_file": self.target_file,
            "turn_id": self.turn_id,
            "value": self.value,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "StagedMemoryDelta":
        return cls(
            delta_id=d["delta_id"],
            session_id=d["session_id"],
            turn_id=d["turn_id"],
            target_file=d["target_file"],
            key=d["key"],
            value=d["value"],
            taint=TaintLabel(d["taint"]),
            read_set_hash=d["read_set_hash"],
            status=d["status"],
            reason=d["reason"],
        )


class VerifiedPromotionGate:
    """Out-of-process Ring 0 gate managing Ring 1 identity/memory and Ring 3 staging."""

    def __init__(
        self,
        ring1_identity_dir: str,
        ring3_staging_dir: str,
        ring0_signing_keypair: Ed25519KeyPair,
        operator_pubkey_hex: str,
    ) -> None:
        self.ring1_dir = os.path.realpath(ring1_identity_dir)
        self.ring3_dir = os.path.realpath(ring3_staging_dir)
        self._ring0_kp = ring0_signing_keypair
        self.operator_pubkey_hex = operator_pubkey_hex
        self._lock = threading.RLock()

        os.makedirs(self.ring1_dir, exist_ok=True)
        os.makedirs(self.ring3_dir, exist_ok=True)
        self._ring1_sig_path = os.path.join(self.ring1_dir, ".ring1_signatures.json")
        self._staged_path = os.path.join(self.ring3_dir, "MEMORY.staged.json")
        self._ring1_lock_path = os.path.join(self.ring1_dir, ".ring1.lock")
        self._staged_lock_path = os.path.join(self.ring3_dir, ".staged.lock")

        # Initialize Ring 1 identity files if absent
        for fname, default_body in (
            ("SOUL.md", "# SEMRING Sealed Identity\nOperate strictly within operator-authorized task contracts.\n"),
            ("MEMORY.md", "# SEMRING Sealed Preferences\n"),
        ):
            fpath = os.path.join(self.ring1_dir, fname)
            if not os.path.exists(fpath):
                self._ring0_write_and_sign_ring1(fname, default_body.encode("utf-8"))

        if not os.path.exists(self._staged_path):
            with open(self._staged_path, "w", encoding="utf-8") as fh:
                json.dump([], fh)

    def _load_signatures(self) -> Dict[str, Dict[str, str]]:
        if not os.path.exists(self._ring1_sig_path):
            return {}
        with open(self._ring1_sig_path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def _ring0_write_and_sign_ring1(self, filename: str, content: bytes) -> str:
        """Atomically update a Ring 1 identity file, seal read-only (0o444) before replace, and Ed25519-sign."""
        with self._lock:
            with open(self._ring1_lock_path, "a+", encoding="utf-8") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                try:
                    fpath = os.path.join(self.ring1_dir, filename)
                    suffix = f"{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
                    tmp = f"{fpath}.tmp.{suffix}"
                    with open(tmp, "wb") as fh:
                        fh.write(content)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.chmod(tmp, 0o444)
                    # Atomic rename replaces live 0o444 file without ever making it writable
                    os.replace(tmp, fpath)

                    digest = sha256_hex(content)
                    payload = canonical_json({"digest": digest, "filename": filename})
                    sig_hex = self._ring0_kp.sign_hex(payload)

                    sigs = self._load_signatures()
                    sigs[filename] = {
                        "digest": digest,
                        "pubkey_hex": self._ring0_kp.public_key.hex(),
                        "signature_hex": sig_hex,
                    }
                    sig_tmp = f"{self._ring1_sig_path}.tmp.{suffix}"
                    with open(sig_tmp, "w", encoding="utf-8") as fh:
                        json.dump(sigs, fh, indent=2, sort_keys=True)
                        fh.flush()
                        os.fsync(fh.fileno())
                    os.chmod(sig_tmp, 0o444)
                    os.replace(sig_tmp, self._ring1_sig_path)
                    return digest
                finally:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

    def load_standing_ring1_file(self, filename: str) -> str:
        """Load and cryptographically verify a Ring 1 standing prompt file (NEVER loads Ring 3)."""
        with self._lock:
            sigs = self._load_signatures()
            if filename not in sigs:
                raise SecurityViolation(f"Ring 1 file {filename!r} missing Ring 0 signature")
            meta = sigs[filename]
            fd, _resolved, raw = open_pinned_readonly(self.ring1_dir, filename)
            os.close(fd)
            actual_digest = sha256_hex(raw)
            if actual_digest != meta["digest"]:
                raise SecurityViolation(f"Ring 1 file {filename!r} content digest tampered")
            payload = canonical_json({"digest": actual_digest, "filename": filename})
            if not Ed25519KeyPair.verify_hex(
                self._ring0_kp.public_key.hex(), payload, meta["signature_hex"]
            ):
                raise SecurityViolation(f"Ring 1 file {filename!r} Ed25519 signature invalid")
            return raw.decode("utf-8")

    def _load_staged(self) -> List[StagedMemoryDelta]:
        if not os.path.exists(self._staged_path):
            return []
        with open(self._staged_path, "r", encoding="utf-8") as fh:
            return [StagedMemoryDelta.from_dict(x) for x in json.load(fh)]

    def _save_staged(self, items: List[StagedMemoryDelta]) -> None:
        tmp = f"{self._staged_path}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump([x.to_dict() for x in items], fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._staged_path)

    def propose_memory_update(
        self,
        context: TurnContext | ReadOnlySubContext,
        *,
        target_file: str,
        key: str,
        value: str,
        session_id: str = "session",
    ) -> StagedMemoryDelta:
        """Phase 1 + Phase 2 evaluation: Untainted Fast Path vs. Ring 3 Quarantine."""
        if isinstance(context, TurnContext):
            taint = context.taint
            rhash = context.read_set_hash()
            sid = context.session_id
            tid = context.turn_id
        else:
            taint = context.taint
            rhash = context.read_set_hash()
            sid = session_id
            tid = context.sub_id

        delta_id = f"delta_{secrets.token_hex(8)}"

        # Phase 2 routing (serialized under self._lock for atomic read-modify-write)
        with self._lock:
            if taint is TaintLabel.CLEAN:
                ok, reason = validate_fast_path_preference(target_file, key, value)
                if ok:
                    # Untainted Fast Path -> atomically promote into Ring 1 MEMORY.md & re-sign
                    cur = self.load_standing_ring1_file("MEMORY.md")
                    new_line = f"- {key}: {value}\n"
                    self._ring0_write_and_sign_ring1("MEMORY.md", (cur + new_line).encode("utf-8"))
                    return StagedMemoryDelta(
                        delta_id=delta_id,
                        session_id=sid,
                        turn_id=tid,
                        target_file=target_file,
                        key=key,
                        value=value,
                        taint=taint,
                        read_set_hash=rhash,
                        status="AUTO_PROMOTED",
                        reason="untainted_fast_path_approved",
                    )
                quarantine_reason = f"guarded_path_schema_rejected: {reason}"
            else:
                quarantine_reason = "guarded_path_tainted_context"

            # Guarded Path -> strictly quarantined in Ring 3 MEMORY.staged.json (NEVER enters Ring 1)
            delta = StagedMemoryDelta(
                delta_id=delta_id,
                session_id=sid,
                turn_id=tid,
                target_file=target_file,
                key=key,
                value=value,
                taint=taint,
                read_set_hash=rhash,
                status="QUARANTINED",
                reason=quarantine_reason,
            )
            with open(self._staged_lock_path, "a+", encoding="utf-8") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                try:
                    items = self._load_staged()
                    items.append(delta)
                    self._save_staged(items)
                finally:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
            return delta

    def list_quarantined(self) -> List[StagedMemoryDelta]:
        with self._lock:
            return [d for d in self._load_staged() if d.status == "QUARANTINED"]

    def read_staged_as_data(self, turn: TurnContext) -> List[StagedMemoryDelta]:
        """Explicitly reading unpromoted Ring 3 notes as data immediately taints the turn."""
        items = self.list_quarantined()
        if items:
            turn.ingest_untrusted_directly("MEMORY.staged.json", canonical_json([i.to_dict() for i in items]))
        return items

    def approve_quarantined_delta(
        self, delta_id: str, operator_signature_hex: str
    ) -> StagedMemoryDelta:
        """Out-of-band human promotion verifying operator Ed25519 signature over diff + read_set_hash."""
        with self._lock:
            with open(self._staged_lock_path, "a+", encoding="utf-8") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                try:
                    items = self._load_staged()
                    target_idx: Optional[int] = None
                    for idx, d in enumerate(items):
                        if d.delta_id == delta_id and d.status == "QUARANTINED":
                            target_idx = idx
                            break
                    if target_idx is None:
                        raise SecurityViolation(f"Quarantined delta {delta_id!r} not found")

                    delta = items[target_idx]
                    if not Ed25519KeyPair.verify_hex(
                        self.operator_pubkey_hex, delta.approval_payload(), operator_signature_hex
                    ):
                        raise SecurityViolation(
                            f"Out-of-band operator Ed25519 signature invalid for delta {delta_id!r}"
                        )

                    if delta.target_file not in ("MEMORY.md", "SOUL.md"):
                        raise SecurityViolation(f"Unsupported Ring 1 promotion target {delta.target_file!r}")
                    if "\x00" in delta.key or "\x00" in delta.value:
                        raise SecurityViolation("NUL byte rejected in promoted Ring 1 content")

                    cur = self.load_standing_ring1_file(delta.target_file)
                    new_line = f"- {delta.key}: {delta.value}\n"
                    self._ring0_write_and_sign_ring1(delta.target_file, (cur + new_line).encode("utf-8"))

                    promoted = StagedMemoryDelta(
                        delta_id=delta.delta_id,
                        session_id=delta.session_id,
                        turn_id=delta.turn_id,
                        target_file=delta.target_file,
                        key=delta.key,
                        value=delta.value,
                        taint=delta.taint,
                        read_set_hash=delta.read_set_hash,
                        status="HUMAN_PROMOTED",
                        reason="operator_ed25519_signed_promotion",
                    )
                    items[target_idx] = promoted
                    self._save_staged(items)
                    return promoted
                finally:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
