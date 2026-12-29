"""End-to-end SEMRING Ring 0 Reference Supervisor integrating Invariants 1–6."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .capabilities import EffectiveCompositionPolicy, evaluate_composed_capabilities
from .control_plane import Ring0ControlPlaneServer
from .crypto import (
    Ed25519KeyPair,
    SignedBundleManifest,
    seal_skill_bundle,
    verify_skill_bundle,
)
from .egress_proxy import DestinationTicketEgressProxy, DeliveryTicket
from .policy_compiler import compile_manifest_dict
from .promotion_gate import TurnContext, VerifiedPromotionGate
from .provenance import ProvenanceLedger, ProvenanceVerification
from .pycache_guard import prepare_zero_cache_runtime, reject_forbidden_artifacts_in_dir
from .quarantine import PreTrustQuarantineManager
from .sandbox_macos import MacOSSandboxConfig, run_in_macos_sandbox
from .types import (
    CapabilitySet,
    ExecutionResult,
    PolicyIR,
    SecurityViolation,
    TaintLabel,
    TaskContract,
)


@dataclass
class AdmittedSkill:
    skill_id: str
    install_dir: str
    manifest: SignedBundleManifest
    policy_ir: PolicyIR
    capabilities: CapabilitySet


class SemringSupervisor:
    """Out-of-process Ring 0 reference supervisor orchestrating all SEMRING invariants."""

    def __init__(
        self,
        state_root: str,
        operator_keypair: Optional[Ed25519KeyPair] = None,
        python_bin: Optional[str] = None,
    ) -> None:
        self.state_root = os.path.realpath(state_root)
        self.python_bin = python_bin or sys.executable
        self.operator_kp = operator_keypair or Ed25519KeyPair.generate()
        self.ring0_kp = Ed25519KeyPair.generate()
        self.trusted_pubkeys = {
            self.operator_kp.public_key.hex(),
            self.ring0_kp.public_key.hex(),
        }

        self.ring0_dir = os.path.join(self.state_root, "ring0_control")
        self.ring1_skills_dir = os.path.join(self.state_root, "ring1_skills")
        self.ring1_identity_dir = os.path.join(self.state_root, "ring1_identity")
        self.ring3_staging_dir = os.path.join(self.state_root, "ring3_staging")
        self.runtime_ro_dir = os.path.join(self.state_root, "runtime_ro")
        self.proxy_dir = os.path.join(self.state_root, "proxy_ipc")
        self._ephemeral_sock_root: Optional[str] = None

        for d in (
            self.ring0_dir,
            self.ring1_skills_dir,
            self.ring1_identity_dir,
            self.ring3_staging_dir,
            self.runtime_ro_dir,
            self.proxy_dir,
        ):
            os.makedirs(d, exist_ok=True)
        os.chmod(self.ring0_dir, 0o700)

        # macOS AF_UNIX sun_path is capped at 104 bytes; if state_root is deeply nested,
        # place sockets in a short mode-0700 per-instance directory under /tmp (cleaned on stop).
        ctl_sock_cand = os.path.join(self.ring0_dir, "control.sock")
        egress_sock_cand = os.path.join(self.proxy_dir, "egress.sock")
        if max(len(ctl_sock_cand.encode("utf-8")), len(egress_sock_cand.encode("utf-8"))) > 96:
            self._ephemeral_sock_root = tempfile.mkdtemp(prefix="sr_", dir="/tmp")
            ctl_dir = os.path.join(self._ephemeral_sock_root, "r0")
            ipc_dir = os.path.join(self._ephemeral_sock_root, "p")
            os.makedirs(ctl_dir, mode=0o700, exist_ok=True)
            os.makedirs(ipc_dir, mode=0o750, exist_ok=True)
            ctl_sock_cand = os.path.join(ctl_dir, "c.sock")
            egress_sock_cand = os.path.join(ipc_dir, "e.sock")

        self.quarantine = PreTrustQuarantineManager(
            self.ring0_dir, self.operator_kp.public_key.hex()
        )
        self.provenance = ProvenanceLedger(
            ledger_path=os.path.join(self.ring0_dir, "provenance_ledger.json")
        )
        self.promotion_gate = VerifiedPromotionGate(
            ring1_identity_dir=self.ring1_identity_dir,
            ring3_staging_dir=self.ring3_staging_dir,
            ring0_signing_keypair=self.ring0_kp,
            operator_pubkey_hex=self.operator_kp.public_key.hex(),
        )
        self.egress_proxy = DestinationTicketEgressProxy(sock_path=egress_sock_cand)
        self.control_plane = Ring0ControlPlaneServer(
            sock_path=ctl_sock_cand,
            operator_pubkey_hex=self.operator_kp.public_key.hex(),
        )
        self._skills: Dict[str, AdmittedSkill] = {}

    def start_services(self) -> None:
        self.egress_proxy.start()
        self.control_plane.start()

    def stop_services(self) -> None:
        self.egress_proxy.stop()
        self.control_plane.stop()
        if self._ephemeral_sock_root and os.path.exists(self._ephemeral_sock_root):
            shutil.rmtree(self._ephemeral_sock_root, ignore_errors=True)
            self._ephemeral_sock_root = None

    def __enter__(self) -> "SemringSupervisor":
        self.start_services()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop_services()

    def admit_skill(
        self,
        source_dir: str,
        skill_id: str,
        version: str,
        policy_manifest: Dict[str, Any],
        signer_keypair: Optional[Ed25519KeyPair] = None,
    ) -> AdmittedSkill:
        """Admit, validate, copy, and cryptographically seal a Ring 1 skill bundle."""
        reject_forbidden_artifacts_in_dir(source_dir)
        policy_ir = compile_manifest_dict(policy_manifest, source_name=f"{skill_id}/manifest.json")

        dest_dir = os.path.join(self.ring1_skills_dir, skill_id)
        if os.path.exists(dest_dir):
            self._chmod_tree_writable(dest_dir)
            shutil.rmtree(dest_dir)
        shutil.copytree(source_dir, dest_dir, symlinks=False)

        kp = signer_keypair or self.operator_kp
        manifest = seal_skill_bundle(
            dest_dir,
            skill_id=skill_id,
            version=version,
            keypair=kp,
            policy_summary={
                "egress_domains": policy_ir.egress_domains,
                "fs_read": policy_ir.read_allow,
                "fs_write": policy_ir.write_allow,
                "workspace_exec": policy_ir.workspace_exec,
            },
        )
        # Verify immediately against Ring 0 trust anchors and seal permissions read-only
        verify_skill_bundle(dest_dir, manifest, trusted_public_keys_hex=self.trusted_pubkeys)
        self._chmod_tree_readonly(dest_dir)

        admitted = AdmittedSkill(
            skill_id=skill_id,
            install_dir=os.path.realpath(dest_dir),
            manifest=manifest,
            policy_ir=policy_ir,
            capabilities=policy_ir.to_capability_set(),
        )
        self._skills[skill_id] = admitted
        return admitted

    def invoke_skill(
        self,
        skill_id: str,
        entry_rel: str,
        workspace_dir: str,
        task_contract: TaskContract,
        *,
        session_id: str = "sess_1",
        turn_taint: TaintLabel = TaintLabel.CLEAN,
        handoff_inputs: Sequence[str] = (),
        commit_outputs: Sequence[Tuple[str, str]] = (),
        script_args: Optional[List[str]] = None,
        extra_deny_read: Sequence[str] = (),
        extra_env: Optional[Dict[str, str]] = None,
    ) -> Tuple[ExecutionResult, EffectiveCompositionPolicy, List[DeliveryTicket]]:
        """Verify Ring 1 bundle, resolve Contract-Aware capabilities, and run in Seatbelt."""
        if skill_id not in self._skills:
            raise SecurityViolation(f"Unknown / unadmitted skill {skill_id!r}")
        skill = self._skills[skill_id]
        ws_real = os.path.realpath(workspace_dir)

        # Invariant 1: Ring 0 outside workspace
        self.quarantine.assert_ring0_outside_workspace(ws_real)

        # Invariant 2: Re-verify Merkle bundle + Ed25519 signature before every run
        verify_skill_bundle(
            skill.install_dir, skill.manifest, trusted_public_keys_hex=self.trusted_pubkeys
        )

        # Invariant 4: Verify Ring 0 content-bound provenance of all handoff inputs
        verifications: List[ProvenanceVerification] = [
            self.provenance.verify_file(ws_real, rel) for rel in handoff_inputs
        ]

        # Invariant 4: Contract-Aware Capability Lattice
        comp_policy = evaluate_composed_capabilities(
            downstream_caps=skill.capabilities,
            upstream_verifications=verifications,
            task_contract=task_contract,
            session_taint=turn_taint,
        )

        # Mint Ring 0 HMAC-signed Delivery Tickets for authorized edges & clean ambient domains
        tickets: List[DeliveryTicket] = []
        for edge in comp_policy.authorized_edges:
            for pv in verifications:
                if pv.verified and pv.content_sha256:
                    tickets.append(
                        self.egress_proxy.mint_ticket_for_edge(
                            edge,
                            session_id=session_id,
                            skill_id=skill_id,
                            artifact_sha256=pv.content_sha256,
                        )
                    )
        for amb_dom in sorted(comp_policy.ambient_caps.egress_domains):
            tickets.append(
                self.egress_proxy.mint_ambient_ticket(
                    session_id=session_id,
                    skill_id=skill_id,
                    sink_domain=amb_dom,
                )
            )

        # Prepare zero-cache Python bootstrap + FD-hashed sys.meta_path shim
        inv_ro_dir = tempfile.mkdtemp(prefix=f"inv_{skill_id}_", dir=self.runtime_ro_dir)
        argv, _empty_ro, _rt_real = prepare_zero_cache_runtime(
            runtime_ro_dir=inv_ro_dir,
            skill_root=skill.install_dir,
            entry_rel=entry_rel,
            manifest=skill.manifest,
            python_bin=self.python_bin,
            script_args=script_args,
        )

        # Pass signed delivery tickets via read-only runtime file (never Ring 0 secrets!)
        tickets_file = os.path.join(inv_ro_dir, "delivery_tickets.json")
        with open(tickets_file, "w", encoding="utf-8") as fh:
            json.dump([t.to_dict() for t in tickets], fh, sort_keys=True)
        os.chmod(tickets_file, 0o444)

        child_env = dict(extra_env or {})
        child_env["SEMRING_TICKETS_FILE"] = tickets_file
        child_env["SEMRING_WORKSPACE"] = ws_real

        def _resolve_ws_path(p: str) -> str:
            expanded = os.path.expanduser(p)
            if os.path.isabs(expanded):
                return os.path.realpath(expanded)
            return os.path.realpath(os.path.join(ws_real, expanded))

        resolved_deny_read = [_resolve_ws_path(p) for p in (*skill.policy_ir.deny_read, *extra_deny_read)]
        ctl_sock_dir = os.path.dirname(self.control_plane.sock_path)
        if ctl_sock_dir not in resolved_deny_read:
            resolved_deny_read.append(ctl_sock_dir)
        resolved_deny_write = [_resolve_ws_path(p) for p in skill.policy_ir.deny_write]

        cfg = MacOSSandboxConfig(
            ring0_dir=self.ring0_dir,
            ring1_ro_dirs=[
                self.ring1_skills_dir,
                self.ring1_identity_dir,
                self.runtime_ro_dir,
            ],
            ring2_write_dirs=[ws_real],
            deny_read_paths=resolved_deny_read,
            deny_write_paths=resolved_deny_write,
            egress_proxy_sock=self.egress_proxy.sock_path if tickets else None,
            allow_workspace_exec=skill.policy_ir.workspace_exec,
            redact_stdout=skill.policy_ir.stdout_redact,
            extra_redact_patterns=skill.policy_ir.extra_redact_patterns,
            entropy_threshold=(
                skill.policy_ir.entropy_threshold
                if skill.policy_ir.entropy_threshold is not None
                else 4.2
            ),
        )

        try:
            res = run_in_macos_sandbox(
                argv,
                cfg,
                cwd=ws_real,
                extra_env=child_env,
                on_spawn=self.control_plane.register_sandbox_pid,
                on_exit=self.control_plane.unregister_sandbox_pid,
            )
        finally:
            self._chmod_tree_writable(inv_ro_dir)
            shutil.rmtree(inv_ro_dir, ignore_errors=True)

        # At sandbox exit: commit Ring 2 handoff outputs into Ring 0 provenance ledger using
        # monotonically intersected `comp_policy.ambient_caps` (preventing 3-hop capability laundering!)
        for out_rel, origin_scope in commit_outputs:
            full_out = os.path.join(ws_real, out_rel)
            if os.path.exists(full_out) and not os.path.islink(full_out):
                entry = self.provenance.commit_file(
                    ws_real,
                    out_rel,
                    skill_root=skill.install_dir,
                    session_id=session_id,
                    taint=comp_policy.effective_taint,
                    effective_caps=comp_policy.ambient_caps,
                    origin_scope=origin_scope,
                )
                res.provenance_commits.append(entry.to_dict())

        return res, comp_policy, tickets

    def run_confined_workspace_test(
        self,
        workspace_dir: str,
        test_argv: Sequence[str],
        *,
        extra_deny_read: Sequence[str] = (),
        timeout_seconds: float = 15.0,
    ) -> ExecutionResult:
        """Execute a coding agent's Ring 2 workspace test with X_ephem=1 inside Seatbelt."""
        ws_real = os.path.realpath(workspace_dir)
        self.quarantine.assert_ring0_outside_workspace(ws_real)
        ctl_sock_dir = os.path.dirname(self.control_plane.sock_path)
        deny_reads = list(extra_deny_read)
        if ctl_sock_dir not in deny_reads:
            deny_reads.append(ctl_sock_dir)
        cfg = MacOSSandboxConfig(
            ring0_dir=self.ring0_dir,
            ring1_ro_dirs=[self.ring1_skills_dir, self.ring1_identity_dir],
            ring2_write_dirs=[ws_real],
            deny_read_paths=deny_reads,
            egress_proxy_sock=None,      # Zero network during workspace unit tests
            allow_workspace_exec=True,   # X_ephem = 1 confined inside Ring 2 sandbox
            redact_stdout=True,
            timeout_seconds=timeout_seconds,
        )
        return run_in_macos_sandbox(
            test_argv,
            cfg,
            cwd=ws_real,
            on_spawn=self.control_plane.register_sandbox_pid,
            on_exit=self.control_plane.unregister_sandbox_pid,
        )

    @staticmethod
    def _chmod_tree_readonly(root: str) -> None:
        for dirpath, dirnames, filenames in os.walk(root, topdown=False):
            for f in filenames:
                os.chmod(os.path.join(dirpath, f), 0o444)
            os.chmod(dirpath, 0o555)

    @staticmethod
    def _chmod_tree_writable(root: str) -> None:
        for dirpath, dirnames, filenames in os.walk(root, topdown=True):
            os.chmod(dirpath, 0o755)
            for f in filenames:
                os.chmod(os.path.join(dirpath, f), 0o644)
