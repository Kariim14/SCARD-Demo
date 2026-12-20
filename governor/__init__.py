"""GP-0067 C07 (Safety Governor) — deterministic local prototype package.

Provides typed CS-03 v0.8 contract adapters, RFC 8785 JCS / SHA-256 / Ed25519
cryptography, signed policy anti-rollback, ordered Gates 1-8 evaluation,
GovernorDecision production, exclusive grant/release signing, monotonic
revocation snapshots, and tamper-evident source-attested audit logging.
"""

from .audit import GovernorAuditLogger, GovernorService, verify_audit_chain
from .clock import Clock, FixedTestClock, SystemClock, format_utc_ms, parse_utc_timestamp
from .decision import DecisionEngine, DecisionOutcome
from .errors import GovernorRequestError
from .evaluator import (
    DefensiveContext,
    EvaluationContext,
    GateFinding,
    ObservationMetadata,
    PolicyEvaluationResult,
    PolicyEvaluator,
    SensorHealth,
)
from .policy import (
    InventoryCatalogueStore,
    PolicyBundle,
    PolicySnapshotManager,
    build_default_lab9_catalogue,
    build_local_demo_catalogue,
)
from .revocation import RevocationCache, RevocationManager
from .signer import AuthorizationSigner, GrantVerificationResult, verify_signed_grant

__all__ = [
    "AuthorizationSigner",
    "Clock",
    "DecisionEngine",
    "DecisionOutcome",
    "DefensiveContext",
    "EvaluationContext",
    "FixedTestClock",
    "GateFinding",
    "GovernorAuditLogger",
    "GovernorRequestError",
    "GovernorService",
    "GrantVerificationResult",
    "InventoryCatalogueStore",
    "ObservationMetadata",
    "PolicyBundle",
    "PolicyEvaluationResult",
    "PolicyEvaluator",
    "PolicySnapshotManager",
    "RevocationCache",
    "RevocationManager",
    "SensorHealth",
    "SystemClock",
    "build_default_lab9_catalogue",
    "build_local_demo_catalogue",
    "format_utc_ms",
    "parse_utc_timestamp",
    "verify_audit_chain",
    "verify_signed_grant",
]
