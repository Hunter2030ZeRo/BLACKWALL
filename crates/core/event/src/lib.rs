#![forbid(unsafe_code)]

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
pub struct AssetId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Service,
    Dependency,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub id: AssetId,
    pub name: String,
    pub kind: AssetKind,
    #[serde(default)]
    pub critical: bool,
}

/// The source depends on the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub source: AssetId,
    pub target: AssetId,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemIntegrity {
    #[default]
    Unknown,
    Nominal,
    Degraded,
    Damaged,
    Compromised,
}

impl SystemIntegrity {
    pub fn impaired(self) -> bool {
        matches!(self, Self::Degraded | Self::Damaged | Self::Compromised)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegritySource {
    Upstream,
    Operator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TrafficWindow {
    pub elapsed_ms: u64,
    pub requests: u32,
    pub over_budget: u32,
    pub budget_per_second: u32,
    pub burst: u32,
    pub paced_flow_recent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Pressure {
    /// None represents a shared overflow budget.
    pub peer: Option<IpAddr>,
    pub rejected: bool,
    /// Counts since the last pressure sample. No connection identifiers.
    pub traffic: Option<TrafficWindow>,
}

/// Only upstream denials count. Local rejections cannot sustain this evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AccessWindow {
    pub route: u8,
    pub episode: u64,
    pub repeat_peers: u16,
    pub persistent_peers: u16,
    pub confirmed_peers: u16,
    pub unauthorized: u32,
    pub forbidden: u32,
    pub recovered: u32,
    pub reflex_rejected: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SignalKind {
    Sequence(Sequence),
    Workflow(WorkflowWindow),
    Security(SecurityReport),
    Contract(ContractViolation),
    Access(AccessWindow),
    Pressure(Pressure),
    Integrity {
        integrity: SystemIntegrity,
        source: IntegritySource,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Signal {
    pub asset: AssetId,
    /// Monotonic milliseconds since startup.
    pub at_ms: u64,
    #[serde(flatten)]
    pub kind: SignalKind,
}

/// A bounded summary of confirmed transition conflicts. Identifiers, key
/// material and request fields are not part of the event or model input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WorkflowWindow {
    pub flow: u8,
    pub route: u8,
    pub step: u8,
    pub episode: u64,
    pub duplicates: u32,
    pub conflicts: u32,
    pub out_of_order: u32,
    pub retries: u32,
    pub enforcing: bool,
}

/// Explicit operation semantics are per route, never inferred from a request.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    #[default]
    Legacy,
    Read,
    Write,
}

/// Local correlation identifiers and body contents never enter the event graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Sequence {
    pub route: u8,
    pub episode: u64,
    pub distinct_denied_objects: u8,
    /// Grants on other objects within the denial sequence.
    pub intervening_grants: u32,
    /// The denied IDs share a structured family. The family key stays in Reflex.
    pub common_family: bool,
    pub operation: Operation,
    /// Bounded read rechecks, or the legacy family-specific guard.
    pub scoped: bool,
    pub span_ms: u64,
    pub expires_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch: Option<ReadWatch>,
}

/// Evidence for another decision within the same absolute episode lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReadWatch {
    pub opened_ms: u64,
    pub round: u8,
    pub new_denials: u8,
    pub same_group: bool,
    pub intervening_grants: u32,
}

/// Redacted observations since the episode opened. A local block has no
/// upstream verdict and cannot by itself establish a false positive.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SessionEffect {
    pub blocked: u32,
    pub other_grants: u32,
    pub other_denials: u32,
    pub narrowed: bool,
}

/// Accepted only through the private control socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Finding {
    AuthorizationBypass,
    DataExposure,
    IntegrityViolation,
    Clear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SecurityReport {
    pub route: u8,
    pub revision: u64,
    pub finding: Finding,
    pub initial_until_ms: u64,
    pub expires_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Violation {
    InvalidDocument,
    ForbiddenField,
    ResourceMismatch,
    MediaType,
    UnknownLength,
    Size,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ContractViolation {
    pub route: u8,
    pub response: bool,
    pub violation: Violation,
    pub blocked: bool,
}
