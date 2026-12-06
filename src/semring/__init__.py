"""SEMRING: Semantic Write-XOR-Execute Reference Supervisor & Enforcement Primitives."""

from .capabilities import (
    EffectiveCompositionPolicy,
    evaluate_composed_capabilities,
    naive_monotonic_intersection,
    validate_delivery_schema,
)
from .control_plane import (
    PeerCredentials,
    Ring0ControlPlaneServer,
    get_unix_peer_credentials,
    send_control_rpc,
    sign_control_rpc,
)
from .crypto import (
    Ed25519KeyPair,
    SignedBundleManifest,
    compute_merkle_root,
    ed25519_backend_name,
    seal_skill_bundle,
    verify_skill_bundle,
)
from .egress_proxy import (
    DeliveryTicket,
    DestinationTicketEgressProxy,
    send_proxy_request,
)
from .fd_open import (
    get_fd_canonical_path,
    open_pinned_readonly,
    write_pinned_workspace_file,
)
from .policy_compiler import (
    compile_manifest_dict,
    compile_manifest_json_or_yaml,
    compile_markdown_policy,
)
from .promotion_gate import (
    ReadOnlySubContext,
    StagedMemoryDelta,
    TurnContext,
    VerifiedPromotionGate,
    validate_fast_path_preference,
)
from .provenance import ProvenanceEntry, ProvenanceLedger, ProvenanceVerification
from .pycache_guard import (
    prepare_zero_cache_runtime,
    reject_forbidden_artifacts_in_dir,
    sanitize_child_env,
)
from .quarantine import (
    PreTrustQuarantineManager,
    QuarantineReport,
    assert_not_reserved_control_path,
    is_reserved_control_path,
)
from .redactor import StdoutSecretRedactor
from .sandbox_macos import (
    MacOSSandboxConfig,
    compile_seatbelt_profile,
    run_in_macos_sandbox,
)
from .supervisor import AdmittedSkill, SemringSupervisor
from .types import (
    AdvisoryDiagnostic,
    CapabilitySet,
    DeliveryEdge,
    ExecutionResult,
    LoweredRule,
    ObjectState,
    PolicyIR,
    PrivilegeRing,
    SecurityViolation,
    TaintLabel,
    TaskContract,
)

__all__ = [
    "AdmittedSkill",
    "AdvisoryDiagnostic",
    "CapabilitySet",
    "DeliveryEdge",
    "DeliveryTicket",
    "DestinationTicketEgressProxy",
    "Ed25519KeyPair",
    "EffectiveCompositionPolicy",
    "ExecutionResult",
    "LoweredRule",
    "MacOSSandboxConfig",
    "ObjectState",
    "PeerCredentials",
    "PolicyIR",
    "PreTrustQuarantineManager",
    "PrivilegeRing",
    "ProvenanceEntry",
    "ProvenanceLedger",
    "ProvenanceVerification",
    "QuarantineReport",
    "ReadOnlySubContext",
    "Ring0ControlPlaneServer",
    "SecurityViolation",
    "SemringSupervisor",
    "SignedBundleManifest",
    "StagedMemoryDelta",
    "StdoutSecretRedactor",
    "TaintLabel",
    "TaskContract",
    "TurnContext",
    "VerifiedPromotionGate",
    "assert_not_reserved_control_path",
    "compile_manifest_dict",
    "compile_manifest_json_or_yaml",
    "compile_markdown_policy",
    "compile_seatbelt_profile",
    "compute_merkle_root",
    "ed25519_backend_name",
    "evaluate_composed_capabilities",
    "get_fd_canonical_path",
    "get_unix_peer_credentials",
    "is_reserved_control_path",
    "naive_monotonic_intersection",
    "open_pinned_readonly",
    "prepare_zero_cache_runtime",
    "reject_forbidden_artifacts_in_dir",
    "run_in_macos_sandbox",
    "sanitize_child_env",
    "seal_skill_bundle",
    "send_control_rpc",
    "send_proxy_request",
    "sign_control_rpc",
    "validate_delivery_schema",
    "validate_fast_path_preference",
    "verify_skill_bundle",
    "write_pinned_workspace_file",
]
