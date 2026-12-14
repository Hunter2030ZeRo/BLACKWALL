#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use blackwall_event::{Asset, AssetId, Dependency, Signal, SignalKind, SystemIntegrity};
use blackwall_policy::{Action, Decision, SystemStatus, ThreatStatus};
use serde::Serialize;

mod impact;
pub use impact::ServiceImpact;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case", tag = "reason")]
pub enum Rationale {
    SharedOverflow,
    ImpairedAsset { asset: AssetId },
    RepeatedPressure,
    ModelReview,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Recommendation {
    pub action: Action,
    pub peer: Option<IpAddr>,
    #[serde(flatten)]
    pub rationale: Rationale,
}

pub const PRESSURE_MS: u64 = 10_000;

#[derive(Serialize)]
pub struct AssetGraph {
    assets: BTreeMap<AssetId, Asset>,
    dependencies: Vec<Dependency>,
}

impl AssetGraph {
    pub fn new(
        assets: Vec<Asset>,
        mut dependencies: Vec<Dependency>,
    ) -> Result<Self, &'static str> {
        if assets.is_empty() || assets.len() > 256 || dependencies.len() > 1024 {
            return Err("asset graph requires 1–256 assets and at most 1024 dependency edges");
        }
        let mut by_id = BTreeMap::new();
        for asset in assets {
            if asset.name.trim().is_empty() || asset.name.len() > 96 {
                return Err("asset names require 1–96 bytes");
            }
            if by_id.insert(asset.id, asset).is_some() {
                return Err("duplicate asset ID");
            }
        }

        dependencies.sort_unstable();
        if dependencies.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate dependency edge");
        }
        if dependencies.iter().any(|edge| {
            edge.source == edge.target
                || !by_id.contains_key(&edge.source)
                || !by_id.contains_key(&edge.target)
        }) {
            return Err("dependency edges require two distinct, known assets");
        }
        Ok(Self {
            assets: by_id,
            dependencies,
        })
    }

    pub fn dependencies_of(&self, source: AssetId) -> impl Iterator<Item = AssetId> + '_ {
        let start = self
            .dependencies
            .partition_point(|edge| edge.source < source);
        self.dependencies[start..]
            .iter()
            .take_while(move |edge| edge.source == source)
            .map(|edge| edge.target)
    }

    pub fn asset(&self, id: AssetId) -> Option<&Asset> {
        self.assets.get(&id)
    }

    pub fn assets(&self) -> impl Iterator<Item = &Asset> {
        self.assets.values()
    }
}

pub type EventId = u64;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum EventKind {
    Signal {
        signal: SignalKind,
    },
    Recommendation {
        recommendation: Recommendation,
        decision: Decision,
    },
    Execution {
        outcome: Execution,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "result")]
pub enum Execution {
    Applied {
        until_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        revalidated_ms: Option<u64>,
    },
    SessionGuarded {
        route: u8,
        episode: u64,
        until_ms: u64,
    },
    RouteHeld {
        route: u8,
        revision: u64,
        until_ms: u64,
    },
    GuardInstalled {
        route: u8,
        until_ms: u64,
        revalidated_ms: u64,
    },
    PolicyDenied,
    StaleEvidence,
    UntrackedPeer,
    AlreadyActive,
    ExecutorUnavailable,
    ImpairedUpstream,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct EventRecord {
    pub id: EventId,
    pub asset: AssetId,
    pub at_ms: u64,
    pub previous_on_asset: Option<EventId>,
    pub caused_by: Option<EventId>,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Default, Clone, Copy)]
struct Current {
    integrity: SystemIntegrity,
    integrity_event: Option<EventId>,
    pressure: Option<(u64, bool)>,
    event: Option<EventId>,
}

#[derive(Debug, Serialize)]
pub struct AssetState {
    pub asset: AssetId,
    pub status: SystemStatus,
    pub last_pressure_ms: Option<u64>,
    pub last_event: Option<EventId>,
    pub integrity_event: Option<EventId>,
}

#[derive(Serialize)]
pub struct Snapshot<'a> {
    pub uptime_ms: u64,
    pub asset_graph: &'a AssetGraph,
    pub states: Vec<AssetState>,
    pub event_graph: Vec<EventRecord>,
    pub events_evicted: u64,
}

pub struct StateGraph {
    assets: AssetGraph,
    current: BTreeMap<AssetId, Current>,
    events: VecDeque<EventRecord>,
    capacity: usize,
    next: EventId,
    evicted: u64,
}

impl StateGraph {
    pub fn new(assets: AssetGraph, capacity: usize) -> Result<Self, &'static str> {
        if !(16..=8192).contains(&capacity) {
            return Err("event_capacity must be between 16 and 8192");
        }
        Ok(Self {
            current: assets
                .assets
                .keys()
                .map(|&id| (id, Current::default()))
                .collect(),
            assets,
            events: VecDeque::with_capacity(capacity),
            capacity,
            next: 1,
            evicted: 0,
        })
    }

    pub fn record_signal(&mut self, signal: Signal) -> Option<EventId> {
        // Keep successive reviews navigable without putting session identifiers
        // in the graph. Missing history must never redirect a link to a new case.
        let previous_review = if let SignalKind::Sequence(s) = signal.kind
            && let Some(w) = s.watch
            && w.round > 0
        {
            self.events
                .iter()
                .rev()
                .find(|event| {
                    event.asset == signal.asset
                        && matches!(event.kind,
                    EventKind::Signal {signal: SignalKind::Sequence(prior)}
                    if prior.route == s.route && prior.episode == s.episode
                        && prior.watch.is_some_and(|p| p.round == w.round - 1))
                })
                .map(|event| event.id)
        } else {
            None
        };
        let id = self.append(
            signal.asset,
            signal.at_ms,
            previous_review,
            EventKind::Signal {
                signal: signal.kind,
            },
        )?;
        let state = self.current.get_mut(&signal.asset)?;
        match signal.kind {
            SignalKind::Sequence(_)
            | SignalKind::Workflow(_)
            | SignalKind::Access(_)
            | SignalKind::Security(_)
            | SignalKind::Contract(_) => {}
            SignalKind::Pressure(pressure) => {
                state.pressure = Some((signal.at_ms, pressure.rejected))
            }
            SignalKind::Integrity { integrity, .. } => {
                state.integrity = integrity;
                state.integrity_event = Some(id);
            }
        }
        Some(id)
    }

    pub fn append(
        &mut self,
        asset: AssetId,
        at_ms: u64,
        caused_by: Option<EventId>,
        kind: EventKind,
    ) -> Option<EventId> {
        let state = self.current.get_mut(&asset)?;
        let id = self.next;
        self.next += 1;
        let previous_on_asset = state.event.replace(id);
        if self.events.len() == self.capacity {
            self.events.pop_front();
            self.evicted += 1;
        }
        self.events.push_back(EventRecord {
            id,
            asset,
            at_ms,
            previous_on_asset,
            caused_by,
            kind,
        });
        Some(id)
    }

    pub fn events(&self) -> impl DoubleEndedIterator<Item = &EventRecord> {
        self.events.iter()
    }

    pub fn assets(&self) -> &AssetGraph {
        &self.assets
    }

    pub fn impaired_asset(&self, asset: AssetId) -> Option<AssetId> {
        self.find_impaired(asset, true)
    }

    pub fn integrity(&self, asset: AssetId) -> SystemIntegrity {
        self.current
            .get(&asset)
            .map_or(SystemIntegrity::Unknown, |state| state.integrity)
    }

    pub fn impaired_dependency(&self, asset: AssetId) -> Option<AssetId> {
        self.find_impaired(asset, false)
    }

    fn find_impaired(&self, asset: AssetId, include_root: bool) -> Option<AssetId> {
        // Traverse tracked dependencies, visiting each asset at most once even in a cycle.
        let mut pending = VecDeque::from([asset]);
        let mut visited = BTreeSet::from([asset]);
        while let Some(id) = pending.pop_front() {
            if (id != asset || include_root) && self.integrity(id).impaired() {
                return Some(id);
            }
            for dependency in self.assets.dependencies_of(id) {
                if visited.insert(dependency) {
                    pending.push_back(dependency);
                }
            }
        }
        None
    }

    pub fn snapshot(&self, now_ms: u64) -> Snapshot<'_> {
        let floor = self.events.front().map_or(self.next, |event| event.id);
        let retained = |id: &EventId| (floor..self.next).contains(id);
        let states = self
            .current
            .iter()
            .map(|(&asset, state)| {
                let threat = match state.pressure {
                    Some((at, rejected)) if now_ms.saturating_sub(at) <= PRESSURE_MS => {
                        if rejected {
                            ThreatStatus::Contained
                        } else {
                            ThreatStatus::Suspicious
                        }
                    }
                    Some(_) => ThreatStatus::Clear,
                    None => ThreatStatus::Unknown,
                };
                AssetState {
                    asset,
                    status: SystemStatus {
                        threat,
                        integrity: state.integrity,
                    },
                    last_pressure_ms: state.pressure.map(|(time, _)| time),
                    last_event: state.event.filter(retained),
                    integrity_event: state.integrity_event.filter(retained),
                }
            })
            .collect();
        let event_graph = self
            .events
            .iter()
            .map(|&event| EventRecord {
                previous_on_asset: event.previous_on_asset.filter(retained),
                caused_by: event.caused_by.filter(retained),
                ..event
            })
            .collect();
        Snapshot {
            uptime_ms: now_ms,
            asset_graph: &self.assets,
            states,
            event_graph,
            events_evicted: self.evicted,
        }
    }
}
