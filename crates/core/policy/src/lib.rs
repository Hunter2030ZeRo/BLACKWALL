#![forbid(unsafe_code)]

mod action;
mod decision;
mod status;

pub use action::Action;
pub use blackwall_event::SystemIntegrity;
pub use decision::Decision;
pub use status::{SystemStatus, ThreatStatus};

use serde::{Deserialize, Serialize};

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

    pub fn decide(self, action: Action, has_peer: bool) -> Decision {
        match action {
            Action::Observe | Action::Inspect => Decision::Allow,
            Action::RateLimit if has_peer && self.rules.agent_limit.is_some() => Decision::Allow,
            Action::RateLimit => Decision::Deny,
            Action::Block | Action::Isolate if self.critical => Decision::Deny,
            Action::Block | Action::Isolate | Action::Restore => Decision::RequireApproval,
        }
    }
}
