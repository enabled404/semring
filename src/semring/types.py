"""Core SEMRING domain types, privilege rings, capability lattice, and Policy IR."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, Enum
from typing import Any, FrozenSet, List, Optional, Tuple


class PrivilegeRing(IntEnum):
    """Strictly ordered SEMRING privilege rings (R0 > R1 > R2 > R3)."""

    RING0_CONTROL = 0      # Immutable Control Plane (W=0, X_ctrl=1, X_ephem=0)
    RING1_PROCEDURAL = 1   # Sealed Procedural & Identity Plane (W=0, X_ctrl=1, X_ephem=0)
    RING2_EPHEMERAL = 2    # Ephemeral Confined Execution Plane (W=1, X_ctrl=0, X_ephem={0,1})
    RING3_UNTRUSTED = 3    # Untrusted Data & Staged Memory Plane (W={0,1}, X_ctrl=0, X_ephem=0)


class TaintLabel(str, Enum):
    """Biba-style provenance taint semilattice (CLEAN < TAINTED)."""

    CLEAN = "T"     # Trusted / Clean (operator-direct, no untrusted reads)
    TAINTED = "U"   # Untrusted / Tainted

    def join(self, other: "TaintLabel") -> "TaintLabel":
        """Semilattice join: any untrusted input taints the result."""
        if self is TaintLabel.TAINTED or other is TaintLabel.TAINTED:
            return TaintLabel.TAINTED
        return TaintLabel.CLEAN


@dataclass(frozen=True)
class ObjectState:
    """State tuple for a harness object under Semantic W ⊕ X_ctrl."""

    path: str
    ring: PrivilegeRing
    writable: bool
    x_ctrl: bool       # Authority-bearing execution / standing prompt auto-injection
    x_ephem: bool      # Confined Ring 2 workspace build/test execution only
    taint: TaintLabel
    digest: Optional[str] = None

    def satisfies_wx_ctrl(self) -> bool:
        """Enforce ∀o, ¬(W_s(o)=1 ∧ X_ctrl,s(o)=1)."""
        return not (self.writable and self.x_ctrl)

    def assert_wx_ctrl(self) -> None:
        if not self.satisfies_wx_ctrl():
            raise SecurityViolation(
                f"Semantic W⊕X_ctrl violation on {self.path!r}: "
                f"ring={self.ring.name}, W={self.writable}, X_ctrl={self.x_ctrl}"
            )


class SecurityViolation(Exception):
    """Raised whenever a SEMRING invariant deterministically blocks an action."""


@dataclass(frozen=True)
class CapabilitySet:
    """Machine-enforceable capability profile C(S) for a skill or task."""

    fs_read: FrozenSet[str] = field(default_factory=frozenset)
    fs_write: FrozenSet[str] = field(default_factory=frozenset)
    egress_domains: FrozenSet[str] = field(default_factory=frozenset)
    credentials: FrozenSet[str] = field(default_factory=frozenset)

    @classmethod
    def empty(cls) -> "CapabilitySet":
        return cls()

    @classmethod
    def from_iterables(
        cls,
        fs_read: Tuple[str, ...] | List[str] = (),
        fs_write: Tuple[str, ...] | List[str] = (),
        egress_domains: Tuple[str, ...] | List[str] = (),
        credentials: Tuple[str, ...] | List[str] = (),
    ) -> "CapabilitySet":
        return cls(
            fs_read=frozenset(p.rstrip("/") or "/" for p in fs_read),
            fs_write=frozenset(p.rstrip("/") or "/" for p in fs_write),
            egress_domains=frozenset(d.lower().strip() for d in egress_domains),
            credentials=frozenset(credentials),
        )

    def intersect(self, other: "CapabilitySet") -> "CapabilitySet":
        """Monotonic lattice meet (C_1 ⊓ C_2)."""
        return CapabilitySet(
            fs_read=_intersect_paths(self.fs_read, other.fs_read),
            fs_write=_intersect_paths(self.fs_write, other.fs_write),
            egress_domains=self.egress_domains & other.egress_domains,
            credentials=self.credentials & other.credentials,
        )

    def without_ambient_egress(self) -> "CapabilitySet":
        """Drop ambient uncontracted egress to ∅ under taint."""
        return CapabilitySet(
            fs_read=self.fs_read,
            fs_write=self.fs_write,
            egress_domains=frozenset(),
            credentials=self.credentials,
        )

    def canonical_dict(self) -> dict[str, list[str]]:
        return {
            "credentials": sorted(self.credentials),
            "egress_domains": sorted(self.egress_domains),
            "fs_read": sorted(self.fs_read),
            "fs_write": sorted(self.fs_write),
        }


def _normalize_scope_path(path: str) -> Optional[str]:
    """Normalize a path for scope comparison; return None if it contains traversal or NUL."""
    if not path or "\x00" in path:
        return None
    raw = path.replace("\\", "/")
    is_abs = raw.startswith("/")
    parts: List[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None  # Reject parent traversal fail-closed
        parts.append(part)
    if is_abs:
        return "/" + "/".join(parts)
    return "/".join(parts) if parts else "."


def _path_is_within(child: str, parent: str) -> bool:
    """Return True iff normalized path `child` equals or is strictly inside `parent`."""
    c = _normalize_scope_path(child)
    p = _normalize_scope_path(parent)
    if c is None or p is None:
        return False
    if p == "/":
        return c.startswith("/")
    if p == ".":
        return not c.startswith("/")
    return c == p or c.startswith(p + "/")


def path_matches_url_prefix(dest_path: str, allowed_prefix: str) -> bool:
    """Strict segment-boundary URL/RPC path prefix match rejecting traversal and control chars."""
    if not dest_path or not allowed_prefix:
        return False
    if any(ch in dest_path for ch in ("\x00", "\r", "\n", "?", "#", "\\")):
        return False
    if not dest_path.startswith("/") or not allowed_prefix.startswith("/"):
        return False
    raw_parts = dest_path.split("/")
    if ".." in raw_parts or "." in raw_parts:
        return False
    norm_dest = "/" + "/".join(p for p in raw_parts if p)
    norm_pref = "/" + "/".join(p for p in allowed_prefix.split("/") if p)
    if norm_pref == "/":
        return True
    return norm_dest == norm_pref or norm_dest.startswith(norm_pref + "/")


def _intersect_paths(a: FrozenSet[str], b: FrozenSet[str]) -> FrozenSet[str]:
    """Compute greatest lower bound of two path-prefix sets."""
    out: set[str] = set()
    for pa in a:
        for pb in b:
            if _path_is_within(pa, pb):
                out.add(pa)
            elif _path_is_within(pb, pa):
                out.add(pb)
    return frozenset(out)


@dataclass(frozen=True)
class DeliveryEdge:
    """Explicit pre-authorized delivery contract edge (src_scope, sink, schema) ∈ G_task."""

    edge_id: str
    src_scope: str               # Authorized source path prefix (must be ⊆ C(S_j).fs_read)
    sink_domain: str             # Exact authorized destination host/domain
    sink_path_prefix: str = "/"  # Authorized destination HTTP/RPC path prefix
    schema_name: str = "summary_json_v1"
    max_bytes: int = 65536


@dataclass(frozen=True)
class TaskContract:
    """Operator pre-run task contract G_task."""

    task_id: str
    ambient_bound: CapabilitySet
    delivery_edges: Tuple[DeliveryEdge, ...] = ()

    def find_matching_edges(self, sink_domain: str, sink_path: str = "/") -> List[DeliveryEdge]:
        dom = sink_domain.lower().strip()
        return [
            edge
            for edge in self.delivery_edges
            if edge.sink_domain.lower().strip() == dom
            and path_matches_url_prefix(sink_path, edge.sink_path_prefix)
        ]


@dataclass(frozen=True)
class LoweredRule:
    """A deterministically lowered machine-enforceable rule from Policy IR."""

    rule_id: str
    line_no: int
    raw_text: str
    target_layer: str     # "kernel_fs", "egress_proxy", "env_cred", "stdout_redactor", "sandbox_exec"
    action: str           # e.g., "deny_write", "allow_egress", "deny_all_egress", "redact_secrets"
    value: str


@dataclass(frozen=True)
class AdvisoryDiagnostic:
    """Explicit diagnostic for prose rules that cannot be lowered into deterministic enforcement."""

    rule_id: str
    line_no: int
    raw_text: str
    code: str = "UNENFORCED_ADVISORY"
    reason: str = "Natural-language behavioral guidance cannot lower to a kernel, proxy, or AST check."


@dataclass
class PolicyIR:
    """Compiled Policy Intermediate Representation produced by Invariant 3."""

    source_name: str
    read_allow: List[str] = field(default_factory=list)
    write_allow: List[str] = field(default_factory=list)
    deny_read: List[str] = field(default_factory=list)
    deny_write: List[str] = field(default_factory=list)
    egress_domains: List[str] = field(default_factory=list)
    deny_all_egress: bool = True
    credentials: List[str] = field(default_factory=list)
    denied_env_vars: List[str] = field(default_factory=list)
    stdout_redact: bool = True
    extra_redact_patterns: List[str] = field(default_factory=list)
    entropy_threshold: Optional[float] = None
    workspace_exec: bool = False
    lowered_rules: List[LoweredRule] = field(default_factory=list)
    advisories: List[AdvisoryDiagnostic] = field(default_factory=list)
    total_input_rules: int = 0

    def to_capability_set(self) -> CapabilitySet:
        egress = () if self.deny_all_egress else tuple(self.egress_domains)
        return CapabilitySet.from_iterables(
            fs_read=self.read_allow,
            fs_write=self.write_allow,
            egress_domains=egress,
            credentials=self.credentials,
        )


@dataclass
class ExecutionResult:
    """Outcome of a confined Ring 2 invocation."""

    returncode: int
    stdout: str
    stderr: str
    redacted_secret_count: int
    elapsed_ms: float
    command: List[str]
    sandbox_backend: str
    provenance_commits: List[dict[str, Any]] = field(default_factory=list)
