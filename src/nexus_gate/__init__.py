"""Nexus Gate: Deterministic sub-millisecond policy engine for AI agents."""

from .audit import (
    GENESIS_HASH,
    AuditLogger,
    AuditRecord,
    AuditVerificationResult,
    verify_audit_log,
)
from .engine import (
    ApprovalRequiredError,
    EvaluationResult,
    PolicyDeniedError,
    PolicyEngine,
)
from .policy import (
    ArgConstraint,
    Decision,
    Policy,
    PolicyRule,
    PolicyValidationError,
    RateLimit,
    WhenCondition,
    load_policy,
    validate_policy,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "GENESIS_HASH",
    "AuditLogger",
    "AuditRecord",
    "AuditVerificationResult",
    "verify_audit_log",
    "ApprovalRequiredError",
    "EvaluationResult",
    "PolicyDeniedError",
    "PolicyEngine",
    "ArgConstraint",
    "Decision",
    "Policy",
    "PolicyRule",
    "PolicyValidationError",
    "RateLimit",
    "WhenCondition",
    "load_policy",
    "validate_policy",
]
