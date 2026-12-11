use std::net::IpAddr;

use blackwall_event::{AssetId, Pressure, Signal, SignalKind};
use blackwall_policy::Action;
use serde::Serialize;

use crate::graph::{EventKind, PRESSURE_MS, StateGraph};

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case", tag = "reason")]
pub enum Rationale {
    SharedOverflow,
    ImpairedAsset { asset: AssetId },
    RepeatedPressure,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Recommendation {
    pub action: Action,
    pub peer: Option<IpAddr>,
    #[serde(flatten)]
    pub rationale: Rationale,
}

pub trait Agent: Send + 'static {
    fn assess(&mut self, graph: &StateGraph, event: Signal) -> Option<Recommendation>;

    fn workers(&self) -> &[crate::AgentStatus] {
        &[]
    }
}

#[derive(Default)]
pub struct CorrelationAgent;

impl Agent for CorrelationAgent {
    fn assess(&mut self, graph: &StateGraph, event: Signal) -> Option<Recommendation> {
        let SignalKind::Pressure(pressure) = event.kind else {
            return None;
        };
        pressure_recommendation(pressure, traffic_finding(graph, event, pressure), || {
            graph.impaired_asset(event.asset)
        })
    }
}

pub(crate) fn traffic_finding(
    graph: &StateGraph,
    event: Signal,
    pressure: Pressure,
) -> crate::AgentFinding {
    use crate::AgentFinding;
    let recent = graph.events().rev().take(256).filter(|record| {
        record.asset == event.asset && event.at_ms.saturating_sub(record.at_ms) <= PRESSURE_MS
    });
    let mut samples = 0;
    for record in recent {
        match record.kind {
            EventKind::Recommendation { recommendation, .. }
                if recommendation.peer == pressure.peer
                    && (pressure.peer.is_some()
                        || matches!(recommendation.rationale, Rationale::SharedOverflow)) =>
            {
                return AgentFinding::RecentlyReviewed;
            }
            EventKind::Signal {
                signal: SignalKind::Pressure(Pressure { peer, .. }),
            } if peer == pressure.peer => samples += 1,
            _ => {}
        }
    }
    if pressure.peer.is_none() {
        AgentFinding::SharedOverflow
    } else {
        AgentFinding::Pressure { samples }
    }
}

pub(crate) fn pressure_recommendation(
    pressure: Pressure,
    finding: crate::AgentFinding,
    impaired: impl FnOnce() -> Option<AssetId>,
) -> Option<Recommendation> {
    use crate::AgentFinding;
    let (action, rationale) = match finding {
        AgentFinding::SharedOverflow => (Action::Inspect, Rationale::SharedOverflow),
        AgentFinding::Pressure { samples } if samples >= 3 => match impaired() {
            Some(asset) => (Action::Inspect, Rationale::ImpairedAsset { asset }),
            None => (Action::RateLimit, Rationale::RepeatedPressure),
        },
        _ => return None,
    };
    Some(Recommendation {
        action,
        peer: pressure.peer,
        rationale,
    })
}
