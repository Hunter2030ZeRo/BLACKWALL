#![forbid(unsafe_code)]

mod action;
mod decision;
mod status;

pub use action::Action;
pub use blackwall_event::SystemIntegrity;
pub use decision::Decision;
pub use status::{SystemStatus, ThreatStatus};

use blackwall_event::AccessWindow;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    MultiSource,
    Persistent,
    Confirmed,
    Uncertain,
}

impl Basis {
    pub fn matches(self, repeat: u16, persistent: u16, confirmed: u16) -> bool {
        match self {
            Self::MultiSource => repeat >= 2,
            Self::Persistent => persistent > 0,
            Self::Confirmed => confirmed > 0,
            Self::Uncertain => false,
        }
    }
}

/// A short-lived template authorized for one specific local observation.
#[derive(Debug, Clone, Copy)]
pub struct GuardPlan {
    basis: Basis,
    source: AccessWindow,
    duration_ms: u64,
}

impl GuardPlan {
    pub fn source(self) -> AccessWindow {
        self.source
    }
    pub fn duration_ms(self) -> u64 {
        self.duration_ms
    }
    pub fn basis(self) -> Basis {
        self.basis
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Observe,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub per_second: u32,
    pub burst: u32,
}

impl Budget {
    fn valid(self) -> bool {
        (1..=1_000_000).contains(&self.per_second) && (1..=1_000_000).contains(&self.burst)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentLimit {
    pub budget: Budget,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    #[serde(default)]
    pub mode: Mode,
    pub per_peer: Budget,
    pub overflow: Budget,
    #[serde(default)]
    pub agent_limit: Option<AgentLimit>,
}

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    rules: Rules,
    critical: bool,
}

impl Policy {
    pub fn compile(rules: Rules, critical: bool) -> Result<Self, &'static str> {
        if !rules.per_peer.valid() || !rules.overflow.valid() {
            return Err("request budgets require rate and burst between 1 and 1000000");
        }
        if critical && rules.mode == Mode::Enforce {
            return Err("critical services require observe mode");
        }
        if let Some(limit) = rules.agent_limit {
            if critical || rules.mode != Mode::Enforce {
                return Err("agent limits require enforce mode on a non-critical service");
            }
            if !limit.budget.valid()
                || limit.budget.per_second >= rules.per_peer.per_second
                || limit.budget.burst > rules.per_peer.burst
                || !(1_000..=60_000).contains(&limit.duration_ms)
            {
                return Err("agent limits must tighten the per-peer budget for 1000–60000 ms");
            }
        }
        Ok(Self { rules, critical })
    }

    pub fn rules(self) -> Rules {
        self.rules
    }

    pub fn reject_excess(self) -> bool {
        self.rules.mode == Mode::Enforce
    }

    /// Only a locally bound route may use this profile. Never interpret a
    /// model-supplied peer, duration or rule as an authorization.
    pub fn guard_plan(self, source: AccessWindow, basis: Basis) -> Option<GuardPlan> {
        if !self.reject_excess()
            || self.critical
            || !basis.matches(
                source.repeat_peers,
                source.persistent_peers,
                source.confirmed_peers,
            )
        {
            return None;
        }
        Some(GuardPlan {
            source,
            basis,
            duration_ms: self.rules.agent_limit?.duration_ms,
        })
    }

    pub fn permits_session(self, sequence: blackwall_event::Sequence, at: u64) -> bool {
        self.reject_excess()
            && !self.critical
            && sequence.distinct_denied_objects >= 3
            && match sequence.operation {
                blackwall_event::Operation::Read => sequence.scoped,
                blackwall_event::Operation::Write => {
                    sequence.intervening_grants == 0 && !sequence.scoped
                }
                blackwall_event::Operation::Legacy => {
                    sequence.intervening_grants == 0 || (sequence.scoped && sequence.common_family)
                }
            }
            && sequence.span_ms <= 300_000
            && match sequence.watch {
                None => at.checked_add(60_000) == Some(sequence.expires_ms),
                Some(w) => {
                    sequence.operation == blackwall_event::Operation::Read
                        && w.opened_ms.checked_add(60_000) == Some(sequence.expires_ms)
                        && at >= w.opened_ms
                        && at < sequence.expires_ms
                        && match w.round {
                            0 => w.opened_ms == at && w.new_denials == 0,
                            1..=2 => w.new_denials == 2 && w.same_group && sequence.common_family,
                            _ => false,
                        }
                }
            }
    }

    /// The operator sets the maximum duration before a report arrives.
    pub fn permits_hold(
        self,
        report: blackwall_event::SecurityReport,
        configured_ms: Option<u64>,
        at_ms: u64,
    ) -> bool {
        self.reject_excess()
            && !self.critical
            && report.finding != blackwall_event::Finding::Clear
            && configured_ms.is_some_and(|ms| {
                (6000..=60000).contains(&ms) && at_ms.checked_add(ms) == Some(report.expires_ms)
            })
    }

    pub fn decide(self, action: Action, has_peer: bool) -> Decision {
        match action {
            Action::Observe | Action::Inspect => Decision::Allow,
            Action::RateLimit if has_peer && self.rules.agent_limit.is_some() => Decision::Allow,
            Action::GuardSession | Action::HoldRoute | Action::GuardRoute | Action::RateLimit => {
                Decision::Deny
            }
            Action::Block | Action::Isolate if self.critical => Decision::Deny,
            Action::Block | Action::Isolate | Action::Restore => Decision::RequireApproval,
        }
    }
}
