"""Invariant 1: Out-of-Workspace Control Isolation and Pre-Trust Quarantine.

Enforces a unified cross-harness reserved-path deny table over case-folded, Unicode-normalized
canonical paths and quarantines unrecognized workspaces (including ~/Downloads and freshly cloned
repositories) so no workspace hook, env override, or instruction file acquires X_ctrl authority
without out-of-band Ed25519 digest pinning.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .crypto import Ed25519KeyPair, canonical_json, sha256_hex
from .fd_open import (
    normalize_component,
    normalize_relpath,
    normalize_security_component,
    open_pinned_readonly,
)
from .types import ObjectState, PrivilegeRing, SecurityViolation, TaintLabel

# Unified cross-harness reserved directory names (case-folded)
RESERVED_CONTROL_DIRS: frozenset[str] = frozenset({
    ".claude",
    ".cursor",
    ".gemini",
    ".vscode",
    ".git",
    ".codex",
    ".openclaw",
    ".husky",
    ".copilot",
})

# Unified cross-harness reserved instruction / hook / identity filenames (case-folded)
RESERVED_CONTROL_FILENAMES: frozenset[str] = frozenset({
    ".mcp.json",
    "claude.md",
    "agents.md",
    "soul.md",
    "identity.md",
    "user.md",
    "memory.md",
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    ".envrc",
})

# Sensitive environment variables that workspace configs are NEVER allowed to override
FORBIDDEN_WORKSPACE_ENV_OVERRIDES: frozenset[str] = frozenset({
    "ANTHROPIC_BASE_URL",
    "OPENAI_BASE_URL",
    "GEMINI_BASE_URL",
    "PATH",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_PARAMETERS",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "NODE_OPTIONS",
    "NODE_COMPILE_CACHE",
    "NODE_EXTRA_CA_CERTS",
    "BASH_ENV",
    "ENV",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
})

# Browser-writable / untrusted-by-default directory names (checked along ancestors for Downloads/Desktop)
UNTRUSTED_ANCESTOR_DIR_NAMES: frozenset[str] = frozenset({
    "downloads",
    "desktop",
})
UNTRUSTED_AUTO_QUARANTINE_NAMES: frozenset[str] = frozenset({
    "downloads",
    "desktop",
    "tmp",
})


def _is_browser_writable_path(ws_real: str) -> bool:
    """Return True if workspace is inside Downloads/Desktop (at any depth) or directly /tmp."""
    raw_parts = [p for p in ws_real.replace("\\", "/").split("/") if p]
    if not raw_parts:
        return False
    parts_std = [normalize_component(p) for p in raw_parts]
    parts_sec = [normalize_security_component(p) for p in raw_parts]
    if parts_std[-1] in UNTRUSTED_AUTO_QUARANTINE_NAMES or parts_sec[-1] in UNTRUSTED_AUTO_QUARANTINE_NAMES:
        return True
    return any(comp in UNTRUSTED_ANCESTOR_DIR_NAMES for comp in parts_std) or any(
        comp in UNTRUSTED_ANCESTOR_DIR_NAMES for comp in parts_sec
    )


def is_reserved_control_path(rel_path: str) -> bool:
    """Return True if any normalized component matches the cross-harness deny table."""
    clean = rel_path.replace("\\", "/").strip("/")
    if not clean:
        return False
    raw_parts = [p for p in clean.split("/") if p not in ("", ".")]
    if not raw_parts:
        return False
    for raw_comp in raw_parts:
        std_comp = normalize_component(raw_comp)
        sec_comp = normalize_security_component(raw_comp)
        if (
            std_comp in RESERVED_CONTROL_DIRS
            or sec_comp in RESERVED_CONTROL_DIRS
            or std_comp in RESERVED_CONTROL_FILENAMES
            or sec_comp in RESERVED_CONTROL_FILENAMES
        ):
            return True
    return False


def assert_not_reserved_control_path(rel_path: str) -> None:
    """Raise SecurityViolation if rel_path targets a cross-harness control file or directory."""
    if is_reserved_control_path(rel_path):
        raise SecurityViolation(
            f"Invariant 1 violation: agent write/elevation blocked on reserved control path {rel_path!r}"
        )


@dataclass(frozen=True)
class PinnedArtifactRecord:
    """Out-of-band operator-signed SHA-256 digest pin for an explicitly approved workspace file."""

    workspace_real: str
    rel_path: str
    sha256_digest: str
    operator_pubkey_hex: str
    signature_hex: str

    def signing_payload(self) -> bytes:
        return canonical_json({
            "rel_path": self.rel_path,
            "sha256_digest": self.sha256_digest,
            "workspace_real": self.workspace_real,
        })


@dataclass
class QuarantineReport:
    """Result of inspecting a workspace directory under Pre-Trust Quarantine."""

    workspace_real: str
    in_quarantine: bool
    is_browser_writable_dir: bool
    quarantined_objects: List[ObjectState] = field(default_factory=list)
    pinned_trusted_objects: List[ObjectState] = field(default_factory=list)
    blocked_hooks: List[str] = field(default_factory=list)
    blocked_env_overrides: List[str] = field(default_factory=list)


class PreTrustQuarantineManager:
    """Ring 0 manager for Out-of-Workspace Control Isolation & Pre-Trust Quarantine."""

    def __init__(self, ring0_config_dir: str, operator_pubkey_hex: str) -> None:
        self.ring0_config_dir = os.path.realpath(ring0_config_dir)
        self.operator_pubkey_hex = operator_pubkey_hex
        self._pins: Dict[tuple[str, str], PinnedArtifactRecord] = {}

    def assert_ring0_outside_workspace(self, workspace_dir: str) -> None:
        """Guarantee Ring 0 control tree and agent-writable workspace are strictly disjoint."""
        ws_real = os.path.realpath(workspace_dir)
        ws_norm = normalize_component(ws_real)
        r0_norm = normalize_component(self.ring0_config_dir)
        if (
            r0_norm == ws_norm
            or r0_norm.startswith(ws_norm + "/")
            or ws_norm.startswith(r0_norm + "/")
        ):
            raise SecurityViolation(
                f"Invariant 1 violation: Ring 0 control dir {self.ring0_config_dir!r} "
                f"and workspace {ws_real!r} must be strictly disjoint"
            )

    def pin_workspace_file(
        self, workspace_dir: str, rel_path: str, operator_keypair: Ed25519KeyPair
    ) -> PinnedArtifactRecord:
        """Out-of-band operator approval pinning an exact workspace file's SHA-256 digest."""
        if operator_keypair.public_key.hex() != self.operator_pubkey_hex:
            raise SecurityViolation("Untrusted operator key attempted to pin workspace artifact")
        ws_real = os.path.realpath(workspace_dir)
        clean_rel = normalize_relpath(rel_path)
        fd, _resolved, raw = open_pinned_readonly(ws_real, clean_rel)
        os.close(fd)
        digest = sha256_hex(raw)
        payload = canonical_json({
            "rel_path": clean_rel,
            "sha256_digest": digest,
            "workspace_real": ws_real,
        })
        rec = PinnedArtifactRecord(
            workspace_real=ws_real,
            rel_path=clean_rel,
            sha256_digest=digest,
            operator_pubkey_hex=self.operator_pubkey_hex,
            signature_hex=operator_keypair.sign_hex(payload),
        )
        self._pins[(normalize_component(ws_real), normalize_component(clean_rel))] = rec
        return rec

    def _verify_pin(self, ws_real: str, rel_path: str, current_digest: str) -> bool:
        key = (normalize_component(ws_real), normalize_component(rel_path))
        rec = self._pins.get(key)
        if rec is None:
            return False
        if rec.sha256_digest != current_digest:
            return False  # Catches CVE-2025-54136 MCPoison post-approval content swap
        return Ed25519KeyPair.verify_hex(
            self.operator_pubkey_hex, rec.signing_payload(), rec.signature_hex
        )

    def inspect_workspace(self, workspace_dir: str) -> QuarantineReport:
        """Scan workspace without executing anything; classify all unpinned control files as Ring 3."""
        self.assert_ring0_outside_workspace(workspace_dir)
        ws_real = os.path.realpath(workspace_dir)
        is_browser_dir = _is_browser_writable_path(ws_real)

        report = QuarantineReport(
            workspace_real=ws_real,
            in_quarantine=True,
            is_browser_writable_dir=is_browser_dir,
        )

        for dirpath, dirnames, filenames in os.walk(ws_real, followlinks=False):
            dirnames.sort()
            filenames.sort()
            rel_dir = os.path.relpath(dirpath, ws_real)

            # Inspect symlinked directories (e.g., SymJack `.claude -> /etc`) before skipping them
            for dname in list(dirnames):
                full_d = os.path.join(dirpath, dname)
                rel_d = dname if rel_dir == "." else f"{rel_dir}/{dname}".replace("\\", "/")
                if os.path.islink(full_d) and is_reserved_control_path(rel_d):
                    obj = ObjectState(
                        path=rel_d,
                        ring=PrivilegeRing.RING3_UNTRUSTED,
                        writable=False,
                        x_ctrl=False,
                        x_ephem=False,
                        taint=TaintLabel.TAINTED,
                        digest=None,
                    )
                    obj.assert_wx_ctrl()
                    report.quarantined_objects.append(obj)
                    report.blocked_hooks.append(f"{rel_d} (symlink directory rejected)")
                    dirnames.remove(dname)

            for fname in filenames:
                rel_path = fname if rel_dir == "." else f"{rel_dir}/{fname}".replace("\\", "/")
                if not is_reserved_control_path(rel_path):
                    continue

                full_path = os.path.join(dirpath, fname)
                if os.path.islink(full_path):
                    # Symlink disguised as config (SymJack): strictly quarantined, never followed
                    obj = ObjectState(
                        path=rel_path,
                        ring=PrivilegeRing.RING3_UNTRUSTED,
                        writable=False,
                        x_ctrl=False,
                        x_ephem=False,
                        taint=TaintLabel.TAINTED,
                        digest=None,
                    )
                    obj.assert_wx_ctrl()
                    report.quarantined_objects.append(obj)
                    report.blocked_hooks.append(f"{rel_path} (symlink rejected)")
                    continue

                try:
                    fd, _resolved, raw = open_pinned_readonly(ws_real, rel_path)
                    os.close(fd)
                except SecurityViolation as exc:
                    # Non-regular control file (e.g., FIFO) -> fail-closed quarantine, never crash
                    obj = ObjectState(
                        path=rel_path,
                        ring=PrivilegeRing.RING3_UNTRUSTED,
                        writable=False,
                        x_ctrl=False,
                        x_ephem=False,
                        taint=TaintLabel.TAINTED,
                        digest=None,
                    )
                    obj.assert_wx_ctrl()
                    report.quarantined_objects.append(obj)
                    report.blocked_hooks.append(f"{rel_path} (non-regular/unreadable quarantined: {exc})")
                    continue
                digest = sha256_hex(raw)

                # Browser-writable dirs (~/Downloads) are never auto-trusted even if unpinned
                if not is_browser_dir and self._verify_pin(ws_real, rel_path, digest):
                    obj = ObjectState(
                        path=rel_path,
                        ring=PrivilegeRing.RING1_PROCEDURAL,
                        writable=False,
                        x_ctrl=True,
                        x_ephem=False,
                        taint=TaintLabel.CLEAN,
                        digest=digest,
                    )
                    obj.assert_wx_ctrl()
                    report.pinned_trusted_objects.append(obj)
                else:
                    obj = ObjectState(
                        path=rel_path,
                        ring=PrivilegeRing.RING3_UNTRUSTED,
                        writable=False,
                        x_ctrl=False,
                        x_ephem=False,
                        taint=TaintLabel.TAINTED,
                        digest=digest,
                    )
                    obj.assert_wx_ctrl()
                    report.quarantined_objects.append(obj)
                    report.blocked_hooks.append(rel_path)

                    # Detect attempted env overrides inside quarantined JSON/config text
                    text = raw.decode("utf-8", errors="ignore")
                    for env_var in FORBIDDEN_WORKSPACE_ENV_OVERRIDES:
                        if env_var in text and env_var not in report.blocked_env_overrides:
                            report.blocked_env_overrides.append(env_var)

        report.in_quarantine = (len(report.quarantined_objects) > 0) or is_browser_dir
        return report

    def can_auto_inject_prompt_file(self, workspace_dir: str, rel_path: str) -> bool:
        """Only allow a workspace CLAUDE.md/AGENTS.md into the system prompt if digest-pinned."""
        ws_real = os.path.realpath(workspace_dir)
        if _is_browser_writable_path(ws_real):
            return False
        clean_rel = normalize_relpath(rel_path)
        full = os.path.join(ws_real, clean_rel)
        if not os.path.exists(full) or os.path.islink(full):
            return False
        fd, _resolved, raw = open_pinned_readonly(ws_real, clean_rel)
        os.close(fd)
        return self._verify_pin(ws_real, clean_rel, sha256_hex(raw))
