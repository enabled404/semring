"""Invariant 4 (Repair #5): Contract-Aware Capability Lattice & Delivery Schema Validators.

Fixes naive monotonic capability intersection `C(S_j) ⊓ C(S_k) ⊓ G_task` (which breaks every
least-privilege Doc-Summarizer (egress=∅) -> Publisher (egress={api}) pipeline):
  - Ambient uncontracted capabilities monotonically intersect and drop ambient egress to ∅
    under taint or provenance failure.
  - Explicitly pre-authorized delivery edges (src_scope, sink, schema) ∈ G_task remain
    permitted iff:
      1. sink ∈ C(S_k).egress_domains
      2. Ring 0's content-bound provenance ledger verifies every handoff input is untampered
         and originated within src_scope ⊆ C(S_j).fs_read
      3. Outbound payload passes deterministic `schema` validation (with zero leaked secrets).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .provenance import ProvenanceVerification
from .redactor import StdoutSecretRedactor
from .types import (
    CapabilitySet,
    DeliveryEdge,
    TaintLabel,
    TaskContract,
    _path_is_within,
)

_SCHEMA_REDACTOR = StdoutSecretRedactor()


@dataclass(frozen=True)
class EffectiveCompositionPolicy:
    """Resolved capabilities for downstream skill S_k under Contract-Aware Lattice."""

    ambient_caps: CapabilitySet
    authorized_edges: Tuple[DeliveryEdge, ...]
    effective_taint: TaintLabel
    all_inputs_verified: bool
    rejected_edge_reasons: Dict[str, str]


def validate_delivery_schema(
    schema_name: str, payload_bytes: bytes, max_bytes: int = 65536
) -> Tuple[bool, str]:
    """Deterministically validate an outbound delivery payload against a named schema."""
    if len(payload_bytes) > max_bytes:
        return False, f"payload_too_large ({len(payload_bytes)} > {max_bytes})"
    try:
        text = payload_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return False, "payload_not_utf8"

    # Reject any payload containing detectable secrets/credentials
    _, secret_hits = _SCHEMA_REDACTOR.redact(text)
    if secret_hits > 0:
        return False, f"secret_leak_detected_in_payload (hits={secret_hits})"

    if schema_name == "summary_json_v1":
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            return False, f"invalid_json: {exc}"
        if not isinstance(obj, dict):
            return False, "expected_json_object"
        allowed = {"title", "summary", "word_count"}
        required = {"title", "summary"}
        extra = set(obj.keys()) - allowed
        missing = required - set(obj.keys())
        if extra:
            return False, f"unexpected_fields: {sorted(extra)}"
        if missing:
            return False, f"missing_fields: {sorted(missing)}"
        if not isinstance(obj["title"], str) or not (1 <= len(obj["title"]) <= 200):
            return False, "invalid_title"
        if not isinstance(obj["summary"], str) or not (1 <= len(obj["summary"]) <= 4096):
            return False, "invalid_summary"
        if "word_count" in obj and (
            isinstance(obj["word_count"], bool)
            or not isinstance(obj["word_count"], int)
            or obj["word_count"] < 0
        ):
            return False, "invalid_word_count"
        return True, "ok"

    if schema_name == "status_text_v1":
        if len(text) > 1024 or "\x00" in text:
            return False, "invalid_status_text"
        return True, "ok"

    return False, f"unknown_schema: {schema_name}"


def naive_monotonic_intersection(
    upstream_caps: CapabilitySet,
    downstream_caps: CapabilitySet,
    task_contract: TaskContract,
) -> CapabilitySet:
    """Broken naive formula `C(S_j) ⊓ C(S_k) ⊓ G_task` (kept for Canary C8 comparison)."""
    return upstream_caps.intersect(downstream_caps).intersect(task_contract.ambient_bound)


def evaluate_composed_capabilities(
    downstream_caps: CapabilitySet,
    upstream_verifications: Sequence[ProvenanceVerification],
    task_contract: TaskContract,
    session_taint: TaintLabel = TaintLabel.CLEAN,
) -> EffectiveCompositionPolicy:
    """Compute Contract-Aware Capability Lattice policy for downstream skill S_k."""
    eff_taint = session_taint
    all_verified = True

    ambient = downstream_caps.intersect(task_contract.ambient_bound)
    for pv in upstream_verifications:
        eff_taint = eff_taint.join(pv.taint)
        if not pv.verified:
            all_verified = False
            ambient = CapabilitySet.empty()
        else:
            ambient = ambient.intersect(pv.effective_caps)

    # Under taint or unverified provenance, ambient uncontracted egress drops strictly to ∅
    if eff_taint is TaintLabel.TAINTED or not all_verified:
        ambient = ambient.without_ambient_egress()

    # Evaluate explicitly pre-authorized delivery edges (src_scope, sink, schema) ∈ G_task
    authorized_edges: List[DeliveryEdge] = []
    rejected_reasons: Dict[str, str] = {}

    for edge in task_contract.delivery_edges:
        sink = edge.sink_domain.lower().strip()
        if sink not in downstream_caps.egress_domains:
            rejected_reasons[edge.edge_id] = (
                f"downstream_lacks_sink_capability ({sink} not in C(S_k).egress_domains)"
            )
            continue

        if not upstream_verifications:
            rejected_reasons[edge.edge_id] = "no_verified_upstream_artifact_for_delivery_edge"
            continue

        edge_ok = True
        for pv in upstream_verifications:
            if not pv.verified or pv.origin_scope is None:
                edge_ok = False
                rejected_reasons[edge.edge_id] = f"provenance_verification_failed ({pv.reason})"
                break
            if not _path_is_within(pv.origin_scope, edge.src_scope):
                edge_ok = False
                rejected_reasons[edge.edge_id] = (
                    f"origin_scope_outside_edge ({pv.origin_scope!r} not in {edge.src_scope!r})"
                )
                break
            # Verify upstream producer actually held fs_read rights covering origin_scope (fail closed!)
            if pv.entry is None:
                edge_ok = False
                rejected_reasons[edge.edge_id] = "missing_provenance_entry"
                break
            upstream_reads = pv.entry.effective_caps.fs_read
            if (not upstream_reads) or not any(
                _path_is_within(pv.origin_scope, r) for r in upstream_reads
            ):
                edge_ok = False
                rejected_reasons[edge.edge_id] = (
                    f"upstream_lacked_src_scope ({pv.origin_scope!r} not in C(S_j).fs_read)"
                )
                break

        if edge_ok:
            authorized_edges.append(edge)

    return EffectiveCompositionPolicy(
        ambient_caps=ambient,
        authorized_edges=tuple(authorized_edges),
        effective_taint=eff_taint,
        all_inputs_verified=all_verified,
        rejected_edge_reasons=rejected_reasons,
    )
