//! Rule catalog metadata and check registry (PRD section 8.1).

#![forbid(unsafe_code)]

use std::sync::Arc;

use scope_core::check::Check;
use scope_core::model::{Method, Severity};
use serde::Serialize;

use crate::arith001::ReleaseOverflowChecksCheck;
use crate::auth001::MissingAuthCheck;
use crate::auth002::ReinitializableInitCheck;
use crate::parse::SorobanParseCheck;
use crate::sec001::SecretSeedCheck;
use crate::stor001::MissingTtlExtensionCheck;
use crate::sup001::MissingCargoLockCheck;
use crate::tx_rules::{MixedNetworkIndicatorsCheck, NonTlsEndpointCheck};
use crate::v05_rules::{
    NarrowingCastCheck, UnauthenticatedUpgradeCheck, UnboundedStorageGrowthCheck,
    UnpinnedDependencyCheck, UntrustedCrossContractCallCheck,
};

/// Stability status of a rule (PRD section 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    /// Meets VERIFY-3, fixture count, and precision gate.
    Stable,
    /// Severity capped at `low` and excluded from `BLOCKED`/`REVIEW_REQUIRED`.
    Experimental,
}

/// Public rule catalog entry displayed by `scope rules list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuleMeta {
    /// Stable rule ID (e.g., `SCP-SEC-001`).
    pub id: &'static str,
    /// Human-readable title.
    pub title: &'static str,
    /// Default severity.
    pub severity: Severity,
    /// Analysis method.
    pub method: Method,
    /// Implementation phase (e.g., `"phase-1"`).
    pub phase: &'static str,
    /// Stability status.
    pub status: RuleStatus,
}

/// All currently implemented rules in Phase 1.
pub const IMPLEMENTED_RULES: &[RuleMeta] = &[
    RuleMeta {
        id: "SCP-SEC-001",
        title: "Stellar secret seed literal in a text file",
        severity: Severity::Critical,
        method: Method::Deterministic,
        phase: "phase-1",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-SUP-001",
        title: "Soroban contract workspace without Cargo.lock",
        severity: Severity::Low,
        method: Method::Deterministic,
        phase: "phase-1",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-ARITH-001",
        title: "Release profile without overflow-checks",
        severity: Severity::Medium,
        method: Method::Deterministic,
        phase: "phase-1",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-AUTH-001",
        title: "State-changing contract function without require_auth",
        severity: Severity::High,
        method: Method::Heuristic,
        phase: "phase-2",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-AUTH-002",
        title: "Re-initializable initializer",
        severity: Severity::High,
        method: Method::Heuristic,
        phase: "phase-2",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-STOR-001",
        title: "Persistent or instance storage written but TTL never extended",
        severity: Severity::Medium,
        method: Method::Heuristic,
        phase: "phase-2",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-AUTH-003",
        title: "Contract upgrade call without require_auth",
        severity: Severity::High,
        method: Method::Heuristic,
        phase: "phase-4",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-XCALL-001",
        title: "Cross-contract call to a caller-supplied address",
        severity: Severity::Medium,
        method: Method::Heuristic,
        phase: "phase-4",
        status: RuleStatus::Experimental,
    },
    RuleMeta {
        id: "SCP-STOR-002",
        title: "Unbounded growth of a stored collection",
        severity: Severity::Medium,
        method: Method::Heuristic,
        phase: "phase-4",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-SUP-002",
        title: "Wildcard version or unpinned git dependency",
        severity: Severity::Low,
        method: Method::Deterministic,
        phase: "phase-4",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-ARITH-002",
        title: "Narrowing integer cast",
        severity: Severity::Low,
        method: Method::Heuristic,
        phase: "phase-4",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-TX-001",
        title: "Non-TLS Horizon or Soroban RPC endpoint literal (pattern-level)",
        severity: Severity::Medium,
        method: Method::Deterministic,
        phase: "phase-5",
        status: RuleStatus::Stable,
    },
    RuleMeta {
        id: "SCP-TX-002",
        title: "Mainnet and testnet indicators in one file (pattern-level)",
        severity: Severity::Medium,
        method: Method::Heuristic,
        phase: "phase-5",
        status: RuleStatus::Stable,
    },
];

/// Returns all implemented checks ready for [`scope_core::check::CheckRunner`].
#[must_use]
pub fn all_checks() -> Vec<Arc<dyn Check>> {
    vec![
        Arc::new(SorobanParseCheck),
        Arc::new(SecretSeedCheck),
        Arc::new(MissingCargoLockCheck),
        Arc::new(ReleaseOverflowChecksCheck),
        Arc::new(MissingAuthCheck),
        Arc::new(ReinitializableInitCheck),
        Arc::new(MissingTtlExtensionCheck),
        Arc::new(UnauthenticatedUpgradeCheck),
        Arc::new(UntrustedCrossContractCallCheck),
        Arc::new(UnboundedStorageGrowthCheck),
        Arc::new(UnpinnedDependencyCheck),
        Arc::new(NarrowingCastCheck),
        Arc::new(NonTlsEndpointCheck),
        Arc::new(MixedNetworkIndicatorsCheck),
    ]
}
