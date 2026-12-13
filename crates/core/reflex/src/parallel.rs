use std::panic::catch_unwind;

use blackwall_event::{AssetId, Signal, SignalKind, SystemIntegrity};
use blackwall_policy::Action;
use rayon::{ThreadPool, ThreadPoolBuildError, ThreadPoolBuilder};
use serde::Serialize;

use crate::agent::{pressure_recommendation, traffic_finding};
use crate::{Agent, EventKind, Rationale, Recommendation, StateGraph};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    TrafficPressure,
    ServiceIntegrity,
    DependencyImpact,
}

const ROLES: [AgentRole; 3] = [
    AgentRole::TrafficPressure,
    AgentRole::ServiceIntegrity,
    AgentRole::DependencyImpact,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentFinding {
    Pressure { samples: usize },
    SharedOverflow,
    RecentlyReviewed,
    Service { integrity: SystemIntegrity },
    ImpairedDependency { asset: AssetId },
    NoKnownDependencyIssue,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct AgentStatus {
    pub role: AgentRole,
    pub last_checked_ms: Option<u64>,
    pub assessments: u64,
    pub finding: Option<AgentFinding>,
}

pub struct ParallelAgent {
    pool: ThreadPool,
    protected: AssetId,
    workers: [AgentStatus; ROLES.len()],
}

impl ParallelAgent {
    pub fn new(protected: AssetId) -> Result<Self, ThreadPoolBuildError> {
        let pool = ThreadPoolBuilder::new()
            .num_threads(ROLES.len())
            .stack_size(256 * 1024)
            .thread_name(|index| format!("bw-analyst-{index}"))
            .build()?;
        let workers = ROLES.map(|role| AgentStatus {
            role,
            last_checked_ms: None,
            assessments: 0,
            finding: None,
        });
        Ok(Self {
            pool,
            protected,
            workers,
        })
    }
}

impl Agent for ParallelAgent {
    fn assess(&mut self, graph: &StateGraph, event: Signal) -> Option<Recommendation> {
        let protected = self.protected;
        // Each fixed worker reads the same committed graph version. The coordinator
        // applies only one typed proposal after all relevant checks have returned.
        let findings = self.pool.broadcast(|context| {
            let index = context.index();
            let finding = catch_unwind(|| match ROLES[index] {
                AgentRole::TrafficPressure => match event.kind {
                    SignalKind::Pressure(pressure) => Some(traffic_finding(graph, event, pressure)),
                    SignalKind::Integrity { .. }
                    | SignalKind::Access(_)
                    | SignalKind::Sequence(_)
                    | SignalKind::Workflow(_)
                    | SignalKind::Security(_)
                    | SignalKind::Contract(_) => None,
                },
                AgentRole::ServiceIntegrity => Some(AgentFinding::Service {
                    integrity: graph.integrity(protected),
                }),
                AgentRole::DependencyImpact => Some(match graph.impaired_dependency(protected) {
                    Some(asset) => AgentFinding::ImpairedDependency { asset },
                    None => AgentFinding::NoKnownDependencyIssue,
                }),
            })
            .unwrap_or(Some(AgentFinding::Error));
            (index, finding)
        });

        for (index, finding) in findings {
            if let Some(finding) = finding {
                let worker = &mut self.workers[index];
                worker.finding = Some(finding);
                worker.last_checked_ms = Some(event.at_ms);
                worker.assessments = worker.assessments.saturating_add(1);
            }
        }

        let Some(AgentFinding::Service { integrity }) = self.workers[1].finding else {
            return None;
        };
        let impacted = match self.workers[2].finding {
            Some(AgentFinding::ImpairedDependency { asset }) => Some(asset),
            Some(AgentFinding::NoKnownDependencyIssue) => None,
            _ => return None,
        };

        match event.kind {
            SignalKind::Pressure(pressure) if event.asset == protected => {
                pressure_recommendation(pressure, self.workers[0].finding?, || {
                    if integrity.impaired() {
                        Some(protected)
                    } else {
                        impacted
                    }
                })
            }
            SignalKind::Integrity { integrity, .. }
                if integrity.impaired()
                    && (event.asset == protected || impacted == Some(event.asset))
                    && last_integrity(graph, event.asset) != Some(integrity) =>
            {
                Some(Recommendation {
                    action: Action::Inspect,
                    peer: None,
                    rationale: Rationale::ImpairedAsset { asset: event.asset },
                })
            }
            _ => None,
        }
    }

    fn workers(&self) -> &[AgentStatus] {
        &self.workers
    }
}

fn last_integrity(graph: &StateGraph, asset: AssetId) -> Option<SystemIntegrity> {
    // The current signal was committed just before dispatch.
    graph
        .events()
        .rev()
        .skip(1)
        .take(256)
        .find_map(|record| match record.kind {
            EventKind::Signal {
                signal: SignalKind::Integrity { integrity, .. },
            } if record.asset == asset => Some(integrity),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn each_role_runs_on_a_distinct_persistent_worker() {
        let agent = ParallelAgent::new(AssetId(1)).unwrap();
        let workers = || {
            agent
                .pool
                .broadcast(|context| (context.index(), std::thread::current().id()))
        };
        let first = workers();
        let second = workers();
        assert_eq!(first, second);
        assert_eq!(
            first
                .iter()
                .map(|(_, thread)| thread)
                .collect::<HashSet<_>>()
                .len(),
            ROLES.len()
        );
    }
}
