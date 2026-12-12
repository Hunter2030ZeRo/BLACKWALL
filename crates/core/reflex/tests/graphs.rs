use std::net::{IpAddr, Ipv4Addr};

use blackwall_event::{
    Asset, AssetId, AssetKind, Dependency, IntegritySource, Pressure, Signal, SignalKind,
    SystemIntegrity,
};
use blackwall_graph::{AssetGraph, EventKind, Rationale, StateGraph};
use blackwall_policy::{Action, Decision, ThreatStatus};
use blackwall_reflex::{Agent, AgentFinding, CorrelationAgent, ParallelAgent};

const SERVICE: AssetId = AssetId(1);
const DEPENDENCY: AssetId = AssetId(2);
const DATABASE: AssetId = AssetId(3);

fn graph() -> StateGraph {
    let asset = |id, name: &str, kind| Asset {
        id,
        name: name.into(),
        kind,
        critical: false,
    };
    let assets = vec![
        asset(SERVICE, "app", AssetKind::Service),
        asset(DEPENDENCY, "queue", AssetKind::Dependency),
        asset(DATABASE, "db", AssetKind::Dependency),
    ];
    let edge = |source, target| Dependency { source, target };
    let dependencies = vec![
        edge(SERVICE, DEPENDENCY),
        edge(DEPENDENCY, DATABASE),
        edge(DATABASE, SERVICE),
    ];
    StateGraph::new(AssetGraph::new(assets, dependencies).unwrap(), 16).unwrap()
}

fn pressure(at_ms: u64) -> Signal {
    Signal {
        asset: SERVICE,
        at_ms,
        kind: SignalKind::Pressure(Pressure {
            peer: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            rejected: true,
            traffic: None,
        }),
    }
}

#[test]
fn transitive_health_changes_the_recommendation_even_with_a_cycle() {
    for impaired in [false, true] {
        let mut graph = graph();
        if impaired {
            graph.record_signal(Signal {
                asset: DATABASE,
                at_ms: 0,
                kind: SignalKind::Integrity {
                    integrity: SystemIntegrity::Degraded,
                    source: IntegritySource::Operator,
                },
            });
        }
        let mut agent = CorrelationAgent;
        for at in [1, 1_001] {
            let signal = pressure(at);
            graph.record_signal(signal);
            assert!(agent.assess(&graph, signal).is_none());
        }
        let signal = pressure(2_001);
        let trigger = graph.record_signal(signal).unwrap();
        let rec = agent.assess(&graph, signal).unwrap();
        assert_eq!(
            rec.action,
            if impaired {
                Action::Inspect
            } else {
                Action::RateLimit
            }
        );
        if impaired {
            assert!(matches!(
                rec.rationale,
                Rationale::ImpairedAsset { asset: DATABASE }
            ));
        }
        graph.append(
            SERVICE,
            signal.at_ms,
            Some(trigger),
            EventKind::Recommendation {
                recommendation: rec,
                decision: Decision::Allow,
            },
        );
        assert!(agent.assess(&graph, signal).is_none());
        let snapshot = graph.snapshot(2_005);
        assert_eq!(snapshot.states[0].status.threat, ThreatStatus::Contained);
        assert_eq!(
            snapshot.event_graph.last().unwrap().caused_by,
            Some(trigger)
        );
        assert_eq!(
            graph.snapshot(20_000).states[0].status.threat,
            ThreatStatus::Clear
        );
    }
}

#[test]
fn eviction_preserves_current_state_and_removes_dangling_graph_links() {
    let mut graph = graph();
    graph.record_signal(Signal {
        asset: DATABASE,
        at_ms: 0,
        kind: SignalKind::Integrity {
            integrity: SystemIntegrity::Damaged,
            source: IntegritySource::Operator,
        },
    });
    for at in 1..=20 {
        graph.record_signal(pressure(at));
    }
    let snapshot = graph.snapshot(20);
    assert_eq!(snapshot.events_evicted, 5);
    assert_eq!(snapshot.event_graph.len(), 16);
    assert_eq!(snapshot.event_graph[0].previous_on_asset, None);
    assert_eq!(
        snapshot.event_graph[1].previous_on_asset,
        Some(snapshot.event_graph[0].id)
    );
    assert_eq!(
        snapshot.states[2].status.integrity,
        SystemIntegrity::Damaged
    );
    assert_eq!(snapshot.states[2].integrity_event, None);
}

#[test]
fn parallel_agents_correlate_pressure_with_transitive_integrity_before_recommending() {
    let mut graph = graph();
    let mut agent = ParallelAgent::new(SERVICE).unwrap();
    let bad_dependency = Signal {
        asset: DATABASE,
        at_ms: 0,
        kind: SignalKind::Integrity {
            integrity: SystemIntegrity::Degraded,
            source: IntegritySource::Operator,
        },
    };
    graph.record_signal(bad_dependency);
    assert_eq!(
        agent.assess(&graph, bad_dependency).unwrap().action,
        Action::Inspect
    );
    graph.record_signal(bad_dependency);
    assert!(agent.assess(&graph, bad_dependency).is_none());

    for at in [1, 1_001] {
        let signal = pressure(at);
        graph.record_signal(signal);
        assert!(agent.assess(&graph, signal).is_none());
    }
    let signal = pressure(2_001);
    graph.record_signal(signal);
    let suggestion = agent.assess(&graph, signal).unwrap();
    assert_eq!(suggestion.action, Action::Inspect);
    assert!(matches!(
        suggestion.rationale,
        Rationale::ImpairedAsset { asset: DATABASE }
    ));
    let [traffic, service, dependency] = agent.workers() else {
        panic!("expected three workers");
    };
    assert_eq!(traffic.assessments, 3);
    assert_eq!(traffic.finding, Some(AgentFinding::Pressure { samples: 3 }));
    assert_eq!(service.assessments, 5);
    assert_eq!(
        dependency.finding,
        Some(AgentFinding::ImpairedDependency { asset: DATABASE })
    );
}
