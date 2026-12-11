use blackwall_event::SystemIntegrity;
use serde::Serialize;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatStatus {
    #[default]
    Unknown,
    Clear,
    Suspicious,
    UnderAttack,
    Contained,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SystemStatus {
    pub threat: ThreatStatus,
    pub integrity: SystemIntegrity,
}
