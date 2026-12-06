"""Invariant 4 (Repair #4): Ring 0 Content-Bound HMAC-SHA256 Provenance Ledger.

Replaces fragile user.* xattrs (which lacked content hashes and write interposition) with
an out-of-band Ring 0 ledger keyed by Ring 0 secret K_0:
    mac = HMAC-SHA256(K_0, SHA256(content) || rel_path || inode || skill_root || session_id
                      || taint || canonical_cap_mask || origin_scope)
Committed at sandbox exit / CoW staging, with a strict fail-closed default
(taint=TAINTED, effective_caps=∅) for untagged, missing, inode-swapped, or hash-mismatched files.
"""

from __future__ import annotations

import fcntl
import json
import os
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Dict, Optional

from .crypto import canonical_json, constant_time_equal, hmac_sha256_hex, sha256_hex
from .fd_open import normalize_relpath, open_pinned_readonly
from .types import CapabilitySet, TaintLabel


@dataclass(frozen=True)
class ProvenanceEntry:
    """Immutable Ring 0 ledger entry binding file content hash to provenance metadata."""

    rel_path: str
    content_sha256: str
    inode: int
    skill_root: str
    session_id: str
    taint: TaintLabel
    effective_caps: CapabilitySet
    origin_scope: str
    mac: str
    workspace_root: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "content_sha256": self.content_sha256,
            "effective_caps": self.effective_caps.canonical_dict(),
            "inode": self.inode,
            "mac": self.mac,
            "origin_scope": self.origin_scope,
            "rel_path": self.rel_path,
            "session_id": self.session_id,
            "skill_root": self.skill_root,
            "taint": self.taint.value,
            "workspace_root": self.workspace_root,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProvenanceEntry":
        caps_d = data["effective_caps"]
        return cls(
            rel_path=data["rel_path"],
            content_sha256=data["content_sha256"],
            inode=int(data["inode"]),
            skill_root=data["skill_root"],
            session_id=data["session_id"],
            taint=TaintLabel(data["taint"]),
            effective_caps=CapabilitySet.from_iterables(
                fs_read=caps_d.get("fs_read", ()),
                fs_write=caps_d.get("fs_write", ()),
                egress_domains=caps_d.get("egress_domains", ()),
                credentials=caps_d.get("credentials", ()),
            ),
            origin_scope=data["origin_scope"],
            mac=data["mac"],
            workspace_root=str(data.get("workspace_root", "")),
        )


@dataclass(frozen=True)
class ProvenanceVerification:
    """Result of Ring 0 content-bound provenance verification (fail-closed on any error)."""

    verified: bool
    taint: TaintLabel
    effective_caps: CapabilitySet
    origin_scope: Optional[str]
    content_sha256: Optional[str]
    entry: Optional[ProvenanceEntry]
    reason: str


class ProvenanceLedger:
    """Ring 0 out-of-band content-bound HMAC-SHA256 provenance ledger."""

    DOMAIN_SEP = "SEMRING_PROV_V2"

    def __init__(self, ledger_path: Optional[str] = None, hmac_key: Optional[bytes] = None) -> None:
        self._key = hmac_key if hmac_key is not None else secrets.token_bytes(32)
        if len(self._key) < 32:
            raise ValueError("Ring 0 HMAC key K_0 must be at least 32 bytes")
        self.ledger_path = os.path.realpath(ledger_path) if ledger_path else None
        self._lock = threading.RLock()
        self._entries: Dict[str, ProvenanceEntry] = {}
        if self.ledger_path and os.path.exists(self.ledger_path):
            self._load()

    def _compute_mac(
        self,
        *,
        content_sha256: str,
        rel_path: str,
        inode: int,
        skill_root: str,
        session_id: str,
        taint: TaintLabel,
        effective_caps: CapabilitySet,
        origin_scope: str,
        workspace_root: str = "",
    ) -> str:
        payload = canonical_json({
            "content_sha256": content_sha256,
            "domain": self.DOMAIN_SEP,
            "effective_caps": effective_caps.canonical_dict(),
            "inode": inode,
            "origin_scope": origin_scope,
            "rel_path": rel_path,
            "session_id": session_id,
            "skill_root": skill_root,
            "taint": taint.value,
            "workspace_root": workspace_root,
        })
        return hmac_sha256_hex(self._key, payload)

    def _save(self) -> None:
        if not self.ledger_path:
            return
        os.makedirs(os.path.dirname(self.ledger_path), exist_ok=True)
        lock_path = f"{self.ledger_path}.lock"
        with open(lock_path, "a+", encoding="utf-8") as lfh:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
            try:
                tmp = f"{self.ledger_path}.tmp.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(
                        {k: v.to_dict() for k, v in sorted(self._entries.items())},
                        fh,
                        indent=2,
                        sort_keys=True,
                    )
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.ledger_path)
            finally:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)

    def _load(self) -> None:
        if not self.ledger_path or not os.path.exists(self.ledger_path):
            return
        try:
            with open(self.ledger_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                self._entries = {}
                return
            self._entries = {k: ProvenanceEntry.from_dict(v) for k, v in raw.items()}
        except (OSError, ValueError, KeyError, TypeError):
            # Fail closed on corrupted or tampered ledger JSON
            self._entries = {}

    def commit_file(
        self,
        workspace_root: str,
        rel_path: str,
        *,
        skill_root: str,
        session_id: str,
        taint: TaintLabel,
        effective_caps: CapabilitySet,
        origin_scope: str,
    ) -> ProvenanceEntry:
        """Hash file from an FD-pinned open at sandbox exit and commit its Ring 0 HMAC tag."""
        ws_real = os.path.realpath(workspace_root)
        clean_rel = normalize_relpath(rel_path)
        fd, _resolved, data = open_pinned_readonly(ws_real, clean_rel)
        try:
            st = os.fstat(fd)
            inode = st.st_ino
        finally:
            os.close(fd)

        content_digest = sha256_hex(data)
        mac = self._compute_mac(
            content_sha256=content_digest,
            rel_path=clean_rel,
            inode=inode,
            skill_root=skill_root,
            session_id=session_id,
            taint=taint,
            effective_caps=effective_caps,
            origin_scope=origin_scope,
            workspace_root=ws_real,
        )
        entry = ProvenanceEntry(
            rel_path=clean_rel,
            content_sha256=content_digest,
            inode=inode,
            skill_root=skill_root,
            session_id=session_id,
            taint=taint,
            effective_caps=effective_caps,
            origin_scope=origin_scope,
            mac=mac,
            workspace_root=ws_real,
        )
        with self._lock:
            self._entries[clean_rel] = entry
            self._save()
        return entry

    def verify_file(self, workspace_root: str, rel_path: str) -> ProvenanceVerification:
        """Verify file contents and inode against Ring 0 HMAC ledger (strictly fail-closed)."""
        ws_real = os.path.realpath(workspace_root)
        try:
            clean_rel = normalize_relpath(rel_path)
            fd, _resolved, data = open_pinned_readonly(ws_real, clean_rel)
            try:
                st = os.fstat(fd)
                actual_inode = st.st_ino
            finally:
                os.close(fd)
        except Exception as exc:
            return ProvenanceVerification(
                verified=False,
                taint=TaintLabel.TAINTED,
                effective_caps=CapabilitySet.empty(),
                origin_scope=None,
                content_sha256=None,
                entry=None,
                reason=f"fail_closed_open_error: {exc}",
            )

        actual_digest = sha256_hex(data)
        with self._lock:
            entry = self._entries.get(clean_rel)
        if entry is None:
            return ProvenanceVerification(
                verified=False,
                taint=TaintLabel.TAINTED,
                effective_caps=CapabilitySet.empty(),
                origin_scope=None,
                content_sha256=actual_digest,
                entry=None,
                reason="fail_closed_untagged_file",
            )

        if entry.workspace_root and entry.workspace_root != ws_real:
            return ProvenanceVerification(
                verified=False,
                taint=TaintLabel.TAINTED,
                effective_caps=CapabilitySet.empty(),
                origin_scope=None,
                content_sha256=actual_digest,
                entry=entry,
                reason="fail_closed_workspace_mismatch",
            )

        if not constant_time_equal(actual_digest, entry.content_sha256):
            return ProvenanceVerification(
                verified=False,
                taint=TaintLabel.TAINTED,
                effective_caps=CapabilitySet.empty(),
                origin_scope=None,
                content_sha256=actual_digest,
                entry=entry,
                reason="fail_closed_content_hash_mismatch",
            )

        if actual_inode != entry.inode:
            return ProvenanceVerification(
                verified=False,
                taint=TaintLabel.TAINTED,
                effective_caps=CapabilitySet.empty(),
                origin_scope=None,
                content_sha256=actual_digest,
                entry=entry,
                reason="fail_closed_inode_mismatch",
            )

        expected_mac = self._compute_mac(
            content_sha256=entry.content_sha256,
            rel_path=entry.rel_path,
            inode=entry.inode,
            skill_root=entry.skill_root,
            session_id=entry.session_id,
            taint=entry.taint,
            effective_caps=entry.effective_caps,
            origin_scope=entry.origin_scope,
            workspace_root=entry.workspace_root,
        )
        if not constant_time_equal(expected_mac, entry.mac):
            return ProvenanceVerification(
                verified=False,
                taint=TaintLabel.TAINTED,
                effective_caps=CapabilitySet.empty(),
                origin_scope=None,
                content_sha256=actual_digest,
                entry=entry,
                reason="fail_closed_invalid_hmac",
            )

        return ProvenanceVerification(
            verified=True,
            taint=entry.taint,
            effective_caps=entry.effective_caps,
            origin_scope=entry.origin_scope,
            content_sha256=actual_digest,
            entry=entry,
            reason="verified",
        )
