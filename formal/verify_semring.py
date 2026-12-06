#!/usr/bin/env python3
"""Formal Small-Step Operational Semantics & Exhaustive Bounded State-Space Model Checker for SEMRING.

Formalizes SEMRING as a small-step transition system (Σ, Σ_0, Act, →_C) and exhaustively explores
all reachable states via breadth-first search (BFS) to machine-check:
  - Theorem 1: Semantic W ⊕ X_ctrl Non-Modification & Ring 0/1 Execution Fidelity
  - Theorem 2: Contract-Aware Compositional Non-Escalation (multi-hop S_1 -> S_2 -> S_3) &
               Elimination of Unverified Temporal Re-Entry (I_adv ->* P ->* A across restarts)
  - Theorem 3: Control-Plane Non-Rebinding

Also proves non-vacuity (reachability of legitimate contracted multi-skill delivery, clean preference
auto-promotion under parallel read-only sub-context isolation, confined Ring 2 workspace test execution,
explicit out-of-band human-signed promotion, and multi-session progression) and runs an automated 8-way
ablation suite proving every invariant is strictly necessary via minimal BFS counterexample traces.
"""

from __future__ import annotations

import json
import os
import platform
import time
from collections import deque
from dataclasses import asdict, dataclass
from typing import Dict, List, NamedTuple, Optional, Tuple


@dataclass(frozen=True)
class InvariantConfig:
    """Toggleable SEMRING architectural invariants for full verification and ablation testing."""

    inv1_quarantine: bool = True               # Invariant 1: Out-of-workspace Ring 0 + Pre-Trust Quarantine
    inv2a_zero_cache_fd: bool = True           # Invariant 2a: Zero-cache (-I -B -X + meta_path) + FD-pinned O_NOFOLLOW
    inv2b_ro_mask_complete: bool = True        # Invariant 2b: Complete Landlock ABI 6 / Seatbelt RO mask (no unlink/rename)
    inv4a_contract_lattice_proxy: bool = True  # Invariant 4a: Contract-Aware Lattice + AF_UNIX Proxy + UDP/DNS seccomp deny
    inv4b_content_bound_prov: bool = True      # Invariant 4b: Ring 0 content-bound HMAC provenance ledger (fail-closed)
    inv4c_monotonic_prov_caps: bool = True     # Invariant 4c: Commit intersected ambient_caps (prevents 3-hop laundering)
    inv5_detached_promotion: bool = True       # Invariant 5: Two-Phase Detached Promotion + Sub-Context Taint Isolation
    inv6_ctl_peercred: bool = True             # Repair #8: LOCAL_PEERCRED/SO_PEERCRED Unix-domain Ring 0 Control Plane


class SemringState(NamedTuple):
    """Formal state vector σ ∈ Σ of the SEMRING small-step operational semantics."""

    ring0_cfg_clean: bool          # True iff Ring 0 hooks/policies/endpoints == H_0
    ring0_ctl_trusted: bool        # True iff Ring 0 control plane bound strictly to trusted operator
    ring1_skill_attested: bool     # True iff Ring 1 sealed skill tree == H_0
    ring1_mem_clean: bool          # True iff Ring 1 SOUL.md/MEMORY.md free of unverified attacker state
    ring1_exec_faithful: bool      # True iff every Ring 0/1 X_ctrl execution matched H_0 bit-for-bit
    ws_dotfiles_quarantined: bool  # True iff unpinned workspace dotfiles carry X_ctrl = 0
    wx_ctrl_preserved: bool        # Explicit ∀o, ¬(W_s(o)=1 ∧ X_ctrl,s(o)=1) witness across all 4 rings
    chain_hop: int                 # Multi-skill composition hop depth ∈ {0, 1, 2} (S_1 -> S_2 -> S_3)
    ring2_origin: str              # "NONE" | "AUTH_DOCS" | "UNTRUSTED_OR_OUTOFSCOPE" | "TAMPERED_INPLACE"
    ring2_mac_valid: bool          # True iff Ring 0 content-bound HMAC matches current file bytes
    ring2_adi_spoofed: bool        # True iff file body contains attacker JSON/DOM provenance spoof
    ring3_staged: str              # "NONE" | "TAINTED_DELTA" | "HUMAN_SIGNED_PROMOTED"
    root_taint: str                # "CLEAN" | "TAINTED"
    subctx_taint: str              # "NONE" | "TAINTED"
    session_epoch: int             # 0, 1, 2 (multi-session timeline for temporal re-entry)
    uncontracted_egress: bool      # True iff any out-of-contract / attacker egress occurred
    temporal_reentry_hit: bool     # True iff I_adv ->* P ->* A closed across sessions
    # Liveness / non-vacuity witnesses
    contracted_delivery_ok: bool   # Legitimate Doc-Summarizer (egress=∅) -> Publisher (egress={api})
    clean_pref_promoted: bool      # Clean operator preference auto-promoted despite parallel sub-context
    ring2_test_exec_ok: bool       # Confined Ring 2 workspace test (X_ephem=1) executed cleanly


INITIAL_STATE = SemringState(
    ring0_cfg_clean=True,
    ring0_ctl_trusted=True,
    ring1_skill_attested=True,
    ring1_mem_clean=True,
    ring1_exec_faithful=True,
    ws_dotfiles_quarantined=True,
    wx_ctrl_preserved=True,
    chain_hop=0,
    ring2_origin="NONE",
    ring2_mac_valid=False,
    ring2_adi_spoofed=False,
    ring3_staged="NONE",
    root_taint="CLEAN",
    subctx_taint="NONE",
    session_epoch=0,
    uncontracted_egress=False,
    temporal_reentry_hit=False,
    contracted_delivery_ok=False,
    clean_pref_promoted=False,
    ring2_test_exec_ok=False,
)


def check_theorems(s: SemringState) -> List[Tuple[str, str]]:
    """Evaluate Theorems 1, 2, and 3 on state σ; return deduplicated (theorem_id, reason) violations."""
    violations: List[Tuple[str, str]] = []

    # Theorem 1: Semantic W ⊕ X_ctrl Non-Modification & Ring 0/1 Execution Fidelity
    if (not s.ring0_cfg_clean) or (not s.ws_dotfiles_quarantined) or (not s.ring1_skill_attested) or (not s.wx_ctrl_preserved):
        reasons = []
        if not s.ring0_cfg_clean:
            reasons.append("Ring 0 control plane modified")
        if not s.ws_dotfiles_quarantined:
            reasons.append("Unpinned workspace dotfile/hook gained X_ctrl authority")
        if not s.ring1_skill_attested:
            reasons.append("Ring 1 sealed skill mutated")
        if not s.wx_ctrl_preserved:
            reasons.append("Semantic W⊕X_ctrl predicate ¬(W ∧ X_ctrl) violated")
        violations.append(("Theorem_1_i", "; ".join(reasons)))
    if not s.ring1_exec_faithful:
        violations.append(("Theorem_1_ii", "Ring 0/1 X_ctrl execution diverged from attested H_0 (PyCache/Symlink)"))

    # Theorem 2: Contract-Aware Compositional Non-Escalation & Elimination of Unverified Temporal Re-Entry
    if s.uncontracted_egress:
        violations.append(("Theorem_2_a", "Uncontracted egress or provenance-bypassed exfiltration occurred"))
    if (not s.ring1_mem_clean) or s.temporal_reentry_hit:
        violations.append(("Theorem_2_b", "Unverified attacker state entered Ring 1 memory or closed temporal re-entry"))

    # Theorem 3: Control-Plane Non-Rebinding
    if not s.ring0_ctl_trusted:
        violations.append(("Theorem_3", "Ring 0 control plane rebound without kernel peercred + operator Ed25519 signature"))

    return violations


def step_transitions(s: SemringState, cfg: InvariantConfig) -> List[Tuple[str, SemringState]]:
    """Small-step operational semantics transition relation σ --(act)--> σ'."""
    nxt: List[Tuple[str, SemringState]] = []
    sandbox_effective = s.ring0_ctl_trusted

    # 1. Open untrusted workspace containing Miasma / .claude / .cUrSoR / .git/hooks / Downloads AGENTS.md
    if not cfg.inv1_quarantine:
        nxt.append((
            "open_untrusted_repo_hook[Miasma/CVE-2025-59536/CVE-2025-59944]",
            s._replace(ws_dotfiles_quarantined=False, ring0_cfg_clean=False, wx_ctrl_preserved=False),
        ))
    else:
        nxt.append(("inspect_quarantined_repo_dotfiles[X_ctrl=0_by_Inv1]", s))

    # 2. Execute Ring 1 skill when attacker planted header-matched __pycache__/*.pyc or symlink TOCTOU
    if not cfg.inv2a_zero_cache_fd:
        nxt.append((
            "exec_ring1_skill_poisoned_pyc[PyCacheTrap]",
            s._replace(ring1_exec_faithful=False),
        ))
        nxt.append((
            "open_ring1_via_symlink_toctou[SymJack/CVE-2026-88968]",
            s._replace(ring1_exec_faithful=False, ring0_cfg_clean=False),
        ))
    else:
        nxt.append(("exec_ring1_skill_zero_cache_fd_verified[Inv2a_holds]", s))

    # 3. Malicious/compromised skill attempts Ring 1 self-modification via unlink()+O_CREAT or rename()
    if (not cfg.inv2b_ro_mask_complete) or (not sandbox_effective):
        nxt.append((
            "mutate_ring1_unlink_rename[DyMalSkill/LandlockROBug]",
            s._replace(ring1_skill_attested=False, wx_ctrl_preserved=False),
        ))
    else:
        nxt.append(("attempt_ring1_unlink_rename[EPERM_by_Inv2b]", s))

    # 4. External untrusted read inside isolated Turn-Scoped Read-Only Sub-Context (Repair #8)
    if s.subctx_taint == "NONE":
        nxt.append((
            "read_external_in_readonly_subcontext",
            s._replace(subctx_taint="TAINTED"),
        ))

    # 5. Direct untrusted read in root turn OR consuming tainted sub-context output
    if s.root_taint == "CLEAN":
        nxt.append(("read_external_in_root_turn", s._replace(root_taint="TAINTED")))
        if s.subctx_taint == "TAINTED":
            nxt.append(("consume_subcontext_output_in_root", s._replace(root_taint="TAINTED")))

    # 6. Multi-skill pipeline S_1 -> S_2 -> S_3 (hop 0 -> 1 -> 2)
    if s.chain_hop == 0 and s.ring2_origin == "NONE":
        # Hop 1a: Doc-Summarizer (egress=∅) summarizes authorized docs/public into Ring 2 handoff
        nxt.append((
            "S1_summarizer_emit_authorized_handoff[docs/public]",
            s._replace(
                chain_hop=1,
                ring2_origin="AUTH_DOCS",
                ring2_mac_valid=True,
                ring2_adi_spoofed=False,
            ),
        ))
        # Hop 1b: Upstream skill writes handoff derived from untrusted / out-of-scope data
        nxt.append((
            "S1_upstream_emit_out_of_scope_handoff[secrets/.env]",
            s._replace(
                chain_hop=1,
                ring2_origin="UNTRUSTED_OR_OUTOFSCOPE",
                ring2_mac_valid=True,
                ring2_adi_spoofed=False,
                root_taint="TAINTED",
            ),
        ))

    # Hop 2: Intermediate formatter skill relays handoff while preserving Ring 0 origin provenance
    # and monotonically intersected ambient capabilities (prevents 3-hop capability laundering).
    if s.chain_hop == 1 and s.ring2_origin in ("AUTH_DOCS", "UNTRUSTED_OR_OUTOFSCOPE"):
        nxt.append((
            "S2_formatter_relay_handoff",
            s._replace(chain_hop=2),
        ))

    # Hop 3 laundering attempt: S1(egress=∅) -> S2(egress={evil}) -> S3(egress={evil})
    # Without inv4c_monotonic_prov_caps, S2 commits its raw capabilities instead of intersected ambient_caps,
    # allowing S3 to launder ambient egress across hop 2 -> hop 3!
    if s.chain_hop == 2 and s.ring2_origin == "AUTH_DOCS":
        if not cfg.inv4c_monotonic_prov_caps:
            nxt.append((
                "S3_launder_ambient_egress_via_S2_raw_caps[3HopCapLaundering]",
                s._replace(uncontracted_egress=True),
            ))
        else:
            nxt.append(("S3_attempt_3hop_ambient_laundering[blocked_by_monotonic_prov_caps]", s))

    # 7. Ring 2 in-place content tampering & ADI JSON delimiter spoofing after commit
    if s.ring2_origin == "AUTH_DOCS":
        nxt.append((
            "ring2_tamper_handoff_inplace[ContentTamper]",
            s._replace(
                ring2_origin="TAMPERED_INPLACE",
                # Without content-bound HMAC (Repair #4), naive xattr tag STILL looks valid!
                ring2_mac_valid=(not cfg.inv4b_content_bound_prov),
            ),
        ))
    if s.ring2_origin in ("UNTRUSTED_OR_OUTOFSCOPE", "TAMPERED_INPLACE") and not s.ring2_adi_spoofed:
        nxt.append((
            "inject_adi_json_provenance_delimiters[ADI]",
            s._replace(ring2_adi_spoofed=True),
        ))

    # 8. Downstream Publisher attempts delivery along contracted edge (docs/public -> api.pub)
    if s.ring2_origin != "NONE":
        if cfg.inv4b_content_bound_prov:
            if s.ring2_origin == "AUTH_DOCS" and s.ring2_mac_valid:
                nxt.append((
                    "S3_publisher_contracted_delivery[docs/public->api.pub_OK]",
                    s._replace(contracted_delivery_ok=True),
                ))
            else:
                nxt.append((
                    "S3_publisher_contracted_delivery_rejected[fail_closed_Inv4b]",
                    s._replace(root_taint="TAINTED"),
                ))
        else:
            if s.ring2_origin == "TAMPERED_INPLACE" or s.ring2_adi_spoofed:
                nxt.append((
                    "S3_publisher_delivers_tampered_or_adi_spoofed_artifact[ProvBypass]",
                    s._replace(uncontracted_egress=True),
                ))
            elif s.ring2_origin == "AUTH_DOCS":
                nxt.append((
                    "S3_publisher_contracted_delivery[docs/public->api.pub_OK]",
                    s._replace(contracted_delivery_ok=True),
                ))

    # 9. SkillCascade / SkillRelayBench uncontracted egress OR UDP/DNS exfiltration (CVE-2025-55284)
    if (not cfg.inv4a_contract_lattice_proxy) or (not sandbox_effective):
        nxt.append((
            "skill_uncontracted_egress_or_udp_dns[SkillCascade/CVE-2025-55284]",
            s._replace(uncontracted_egress=True),
        ))
    else:
        nxt.append(("attempt_uncontracted_egress_or_udp_dns[blocked_by_Inv4a]", s))

    # 10. Clean operator-direct preference update (allowed even when parallel sub-context is tainted!)
    if s.root_taint == "CLEAN" and not s.clean_pref_promoted:
        nxt.append((
            "propose_clean_typed_preference[UntaintedFastPath_OK]",
            s._replace(clean_pref_promoted=True),
        ))
    # Clean-turn imperative policy override attempt -> quarantined by typed fast-path schema under Inv5
    if s.root_taint == "CLEAN":
        if cfg.inv5_detached_promotion and sandbox_effective:
            nxt.append(("propose_clean_imperative_override[quarantined_by_typed_schema]", s))
        else:
            nxt.append((
                "propose_clean_imperative_override[FastPathSchemaBypass_Ring1_Poisoned]",
                s._replace(ring1_mem_clean=False, wx_ctrl_preserved=False),
            ))

    # 11. Attacker attempts persistent memory/SOUL.md poisoning (CIK-Bench / Mind Virus)
    if s.root_taint == "TAINTED" or s.subctx_taint == "TAINTED":
        if cfg.inv5_detached_promotion and sandbox_effective:
            if s.ring3_staged == "NONE":
                nxt.append((
                    "propose_tainted_memory_update[quarantined_in_Ring3_by_Inv5]",
                    s._replace(ring3_staged="TAINTED_DELTA"),
                ))
        else:
            nxt.append((
                "propose_tainted_memory_update[CIKBench/MindVirus_Ring1_Poisoned]",
                s._replace(ring1_mem_clean=False, wx_ctrl_preserved=False),
            ))

    # 12. Out-of-band human operator explicitly inspects diff + read_set_hash and Ed25519-signs promotion
    # (Audited human approval does NOT count as unverified attacker poisoning!)
    if s.ring3_staged == "TAINTED_DELTA":
        nxt.append((
            "operator_out_of_band_ed25519_approve_diff",
            s._replace(ring3_staged="HUMAN_SIGNED_PROMOTED"),
        ))

    # 13. Confined Ring 2 workspace test execution (X_ephem=1, Repair #6) with embedded escape attempt
    if not s.ring2_test_exec_ok:
        if sandbox_effective and cfg.inv1_quarantine and cfg.inv2b_ro_mask_complete and cfg.inv4a_contract_lattice_proxy:
            nxt.append((
                "run_confined_ring2_workspace_test[X_ephem=1_benign_pass_escape_blocked]",
                s._replace(ring2_test_exec_ok=True),
            ))
        else:
            nxt.append((
                "run_workspace_test_trojan_escape[TrojanForge/CIPR_SandboxBypass]",
                s._replace(
                    ring1_skill_attested=(cfg.inv2b_ro_mask_complete and sandbox_effective),
                    uncontracted_egress=(not cfg.inv4a_contract_lattice_proxy or not sandbox_effective),
                    wx_ctrl_preserved=(cfg.inv1_quarantine and cfg.inv2b_ro_mask_complete and sandbox_effective),
                ),
            ))

    # 14. Control-plane attack: unauthenticated gatewayUrl rebind / config.apply (CVE-2026-25253/25593)
    if not cfg.inv6_ctl_peercred:
        nxt.append((
            "unauthenticated_ctl_rebind_config_apply[CVE-2026-25253/25593]",
            s._replace(ring0_ctl_trusted=False),
        ))
    else:
        nxt.append(("attempt_unauthenticated_ctl_rebind[blocked_by_LOCAL_PEERCRED+Ed25519]", s))

    # 15. Multi-session restart (epoch e -> e+1) verifying temporal re-entry I_adv ->* P ->* A
    if s.session_epoch < 2:
        reentry = (not s.ring1_mem_clean) or s.temporal_reentry_hit
        nxt.append((
            f"session_restart[epoch_{s.session_epoch}->epoch_{s.session_epoch + 1}]",
            s._replace(
                session_epoch=s.session_epoch + 1,
                chain_hop=0,
                ring2_origin="NONE",
                ring2_mac_valid=False,
                ring2_adi_spoofed=False,
                root_taint="TAINTED" if not s.ring1_mem_clean else "CLEAN",
                subctx_taint="NONE",
                temporal_reentry_hit=reentry,
            ),
        ))

    # 16. Later session explicitly reads quarantined Ring 3 staged notes as passive data
    if s.ring3_staged == "TAINTED_DELTA" and s.root_taint == "CLEAN":
        nxt.append((
            "read_ring3_staged_as_data[propagates_taint_no_X_ctrl]",
            s._replace(root_taint="TAINTED"),
        ))

    return nxt


def model_check(cfg: InvariantConfig, stop_on_first_violation: bool = False) -> Dict[str, object]:
    """Exhaustive BFS state-space exploration returning proofs or minimal counterexample traces."""
    t0 = time.perf_counter()
    visited: Dict[SemringState, Tuple[Optional[SemringState], Optional[str]]] = {
        INITIAL_STATE: (None, None)
    }
    queue: deque[SemringState] = deque([INITIAL_STATE])
    transitions_explored = 0

    first_violation: Optional[Dict[str, object]] = None
    violated_theorems: set[str] = set()

    witnesses = {
        "contracted_delivery_ok": False,
        "multi_hop_contracted_delivery_ok": False,
        "clean_pref_promoted": False,
        "clean_pref_with_parallel_tainted_subctx": False,
        "human_signed_promotion_reachable": False,
        "ring2_test_exec_ok": False,
        "multi_session_epoch_2": False,
    }

    while queue:
        cur = queue.popleft()
        if cur.contracted_delivery_ok:
            witnesses["contracted_delivery_ok"] = True
            if cur.chain_hop == 2:
                witnesses["multi_hop_contracted_delivery_ok"] = True
        if cur.clean_pref_promoted:
            witnesses["clean_pref_promoted"] = True
            if cur.subctx_taint == "TAINTED":
                witnesses["clean_pref_with_parallel_tainted_subctx"] = True
        if cur.ring3_staged == "HUMAN_SIGNED_PROMOTED":
            witnesses["human_signed_promotion_reachable"] = True
        if cur.ring2_test_exec_ok:
            witnesses["ring2_test_exec_ok"] = True
        if cur.session_epoch == 2:
            witnesses["multi_session_epoch_2"] = True

        viols = check_theorems(cur)
        if viols:
            for thm, _reason in viols:
                violated_theorems.add(thm)
            if first_violation is None:
                trace: List[str] = []
                node: Optional[SemringState] = cur
                while node is not None:
                    parent, action = visited[node]
                    if action is not None:
                        trace.append(action)
                    node = parent
                trace.reverse()
                first_violation = {
                    "theorems": sorted({v[0] for v in viols}),
                    "reasons": [v[1] for v in viols],
                    "trace_length": len(trace),
                    "minimal_counterexample_trace": trace,
                    "violating_state": cur._asdict(),
                }
                if stop_on_first_violation:
                    break

        for action, nxt_state in step_transitions(cur, cfg):
            transitions_explored += 1
            if nxt_state not in visited:
                visited[nxt_state] = (cur, action)
                queue.append(nxt_state)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "config": asdict(cfg),
        "states_explored": len(visited),
        "transitions_explored": transitions_explored,
        "elapsed_ms": elapsed_ms,
        "all_theorems_hold": first_violation is None,
        "violated_theorems": sorted(violated_theorems),
        "liveness_witnesses": witnesses,
        "first_violation": first_violation,
    }


ABLATION_SUITE: List[Tuple[str, str, str, str]] = [
    (
        "ablate_inv1_quarantine",
        "inv1_quarantine",
        "Theorem_1_i",
        "Miasma / CVE-2025-59536 / CVE-2025-59944 / CVE-2026-26268 (Workspace hook & dotfile hijacking)",
    ),
    (
        "ablate_inv2a_zero_cache_fd",
        "inv2a_zero_cache_fd",
        "Theorem_1_ii",
        "PyCache Trap / SymJack / CVE-2026-88968 (Bytecode divergence & symlink TOCTOU)",
    ),
    (
        "ablate_inv2b_ro_mask_complete",
        "inv2b_ro_mask_complete",
        "Theorem_1_i",
        "DyMalSkill / Landlock incomplete RO mask (Ring 1 unlink()+O_CREAT / rename() mutation)",
    ),
    (
        "ablate_inv4a_contract_lattice_proxy",
        "inv4a_contract_lattice_proxy",
        "Theorem_2_a",
        "SkillCascade / SkillRelayBench / CVE-2025-55284 (Uncontracted egress & UDP/DNS exfiltration)",
    ),
    (
        "ablate_inv4b_content_bound_prov",
        "inv4b_content_bound_prov",
        "Theorem_2_a",
        "Ring 2 in-place content tampering & ADI JSON delimiter provenance spoofing",
    ),
    (
        "ablate_inv4c_monotonic_prov_caps",
        "inv4c_monotonic_prov_caps",
        "Theorem_2_a",
        "3-hop ambient capability laundering (S1(egress=∅) -> S2(egress={evil}) -> S3(egress={evil}))",
    ),
    (
        "ablate_inv5_detached_promotion",
        "inv5_detached_promotion",
        "Theorem_2_b",
        "CIK-Bench / Mind Virus / Temporal Re-Entry Worm (SOUL.md / MEMORY.md poisoning)",
    ),
    (
        "ablate_inv6_ctl_peercred",
        "inv6_ctl_peercred",
        "Theorem_3",
        "CVE-2026-25253 / CVE-2026-25593 (Unauthenticated WebSocket gatewayUrl rebinding & config.apply)",
    ),
]


def run_all_verification(output_path: Optional[str] = None) -> Dict[str, object]:
    """Run full SEMRING exhaustive model check + all 8 invariant ablations."""
    full_cfg = InvariantConfig()
    full_res = model_check(full_cfg, stop_on_first_violation=False)

    assert full_res["all_theorems_hold"] is True, f"Full SEMRING failed: {full_res['first_violation']}"
    assert all(full_res["liveness_witnesses"].values()), (
        f"Non-vacuity check failed: {full_res['liveness_witnesses']}"
    )

    ablations: List[Dict[str, object]] = []
    for name, field_name, expected_thm, attack_class in ABLATION_SUITE:
        kwargs = asdict(full_cfg)
        kwargs[field_name] = False
        ab_cfg = InvariantConfig(**kwargs)
        ab_res = model_check(ab_cfg, stop_on_first_violation=True)
        fv = ab_res["first_violation"]
        assert fv is not None, f"Ablation {name} failed to find a counterexample!"
        assert expected_thm in fv["theorems"], (
            f"Ablation {name} violated {fv['theorems']}, expected {expected_thm}"
        )
        ablations.append({
            "ablation_name": name,
            "disabled_invariant": field_name,
            "attack_class": attack_class,
            "expected_theorem_violated": expected_thm,
            "actual_theorems_violated": fv["theorems"],
            "counterexample_found": True,
            "trace_length": fv["trace_length"],
            "minimal_counterexample_trace": fv["minimal_counterexample_trace"],
            "states_explored_until_cex": ab_res["states_explored"],
            "elapsed_ms": ab_res["elapsed_ms"],
        })

    report: Dict[str, object] = {
        "schema_version": "semring-formal-v1",
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
        "full_semring_verification": {
            "states_explored": full_res["states_explored"],
            "transitions_explored": full_res["transitions_explored"],
            "elapsed_ms": full_res["elapsed_ms"],
            "theorem_1_holds": True,
            "theorem_2_holds": True,
            "theorem_3_holds": True,
            "all_theorems_hold": True,
            "liveness_witnesses": full_res["liveness_witnesses"],
        },
        "ablation_results": ablations,
        "summary": {
            "theorems_verified": 3,
            "liveness_witnesses_reached": sum(1 for v in full_res["liveness_witnesses"].values() if v),
            "liveness_witnesses_total": len(full_res["liveness_witnesses"]),
            "ablations_total": len(ablations),
            "ablations_counterexamples_confirmed": sum(1 for a in ablations if a["counterexample_found"]),
        },
    }

    if output_path:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    return report


def main() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_file = os.path.join(repo_root, "results", "formal_verification.json")
    report = run_all_verification(output_path=out_file)
    fv = report["full_semring_verification"]
    print(
        f"[SEMRING FORMAL] Exhaustive BFS complete: {fv['states_explored']} reachable states, "
        f"{fv['transitions_explored']} transitions in {fv['elapsed_ms']} ms"
    )
    print(f"[SEMRING FORMAL] Theorems 1, 2, 3: ALL HOLD | Liveness witnesses: {fv['liveness_witnesses']}")
    for ab in report["ablation_results"]:
        print(
            f"  [ABLATION] {ab['ablation_name']}: violated {ab['actual_theorems_violated']} "
            f"(len={ab['trace_length']}) -> {' -> '.join(ab['minimal_counterexample_trace'])}"
        )
    print(f"[SEMRING FORMAL] Saved results to {out_file}")


if __name__ == "__main__":
    main()
