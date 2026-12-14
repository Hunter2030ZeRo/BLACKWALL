//! Bounded, name-free dependency evidence for the graph thread and the planner.
use super::{AssetId, BTreeMap, BTreeSet, StateGraph, SystemIntegrity, VecDeque};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ServiceImpact {
    pub impaired_count: usize,
    pub unknown_count: usize,
    pub failures: Vec<FailurePath>,
    pub unverified_critical: Vec<AssetId>,
    pub affected_services: usize,
    pub affected_critical: usize,
    pub affected_sample: Vec<AssetId>,
}

#[derive(Debug, Serialize)]
pub struct FailurePath {
    pub asset: AssetId,
    pub integrity: SystemIntegrity,
    pub hops: usize,
    pub path: Vec<AssetId>,
}

impl StateGraph {
    /// Traverse the entire bounded graph for counts. Only samples leave the daemon.
    pub fn service_impact(&self, root: AssetId) -> ServiceImpact {
        let mut result = ServiceImpact {
            impaired_count: 0,
            unknown_count: 0,
            failures: vec![],
            unverified_critical: vec![],
            affected_services: 0,
            affected_critical: 0,
            affected_sample: vec![],
        };
        let mut parents = BTreeMap::from([(root, root)]);
        let mut todo = VecDeque::from([root]);
        let mut affected = BTreeSet::new();
        while let Some(asset) = todo.pop_front() {
            let integrity = self.integrity(asset);
            if integrity.impaired() {
                affected.insert(asset);
                result.impaired_count += 1;
                if result.failures.len() < 8 {
                    let mut path = vec![asset];
                    let mut cursor = asset;
                    while cursor != root {
                        cursor = parents[&cursor];
                        path.push(cursor);
                    }
                    path.reverse();
                    let hops = path.len() - 1;
                    // Never imply a nonexistent edge across an omitted segment.
                    path.truncate(8);
                    result.failures.push(FailurePath {
                        asset,
                        integrity,
                        hops,
                        path,
                    });
                }
            } else if integrity == SystemIntegrity::Unknown {
                result.unknown_count += 1;
                if self.assets.asset(asset).is_some_and(|a| a.critical)
                    && result.unverified_critical.len() < 8
                {
                    result.unverified_critical.push(asset);
                }
            }
            for next in self.assets.dependencies_of(asset) {
                if let std::collections::btree_map::Entry::Vacant(slot) = parents.entry(next) {
                    slot.insert(asset);
                    todo.push_back(next);
                }
            }
        }
        if affected.is_empty() {
            return result;
        }
        let mut reverse = BTreeMap::<_, Vec<_>>::new();
        for edge in &self.assets.dependencies {
            reverse.entry(edge.target).or_default().push(edge.source);
        }
        todo.extend(affected.iter().copied());
        while let Some(id) = todo.pop_front() {
            let Some(asset) = self.assets.asset(id) else {
                continue;
            };
            result.affected_critical += usize::from(asset.critical);
            if asset.kind == blackwall_event::AssetKind::Service {
                result.affected_services += 1;
                if result.affected_sample.len() < 8 {
                    result.affected_sample.push(id);
                }
            }
            for &next in reverse.get(&id).into_iter().flatten() {
                if affected.insert(next) {
                    todo.push_back(next);
                }
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AssetGraph;
    use blackwall_event::{Asset, AssetKind, Dependency, IntegritySource, Signal, SignalKind};

    #[test]
    fn transitive_failure_shared_by_two_services_ignores_unrelated_failure_and_cycles() {
        let assets = (1..=5)
            .map(|id| Asset {
                id: AssetId(id),
                name: format!("private-{id}"),
                critical: id == 2 || id == 4,
                kind: if matches!(id, 1 | 4) {
                    AssetKind::Service
                } else {
                    AssetKind::Dependency
                },
            })
            .collect();
        let edges = [(1, 2), (2, 3), (3, 2), (4, 3)].map(|(a, b)| Dependency {
            source: AssetId(a),
            target: AssetId(b),
        });
        let mut graph =
            StateGraph::new(AssetGraph::new(assets, edges.to_vec()).unwrap(), 16).unwrap();
        for (id, integrity) in [
            (5, SystemIntegrity::Damaged),
            (3, SystemIntegrity::Degraded),
        ] {
            graph.record_signal(Signal {
                asset: AssetId(id),
                at_ms: 1,
                kind: SignalKind::Integrity {
                    integrity,
                    source: IntegritySource::Upstream,
                },
            });
        }
        let impact = graph.service_impact(AssetId(1));
        assert_eq!(impact.impaired_count, 1);
        assert_eq!(
            impact.failures[0].path,
            [AssetId(1), AssetId(2), AssetId(3)]
        );
        assert_eq!(impact.unverified_critical, [AssetId(2)]);
        assert_eq!((impact.affected_services, impact.affected_critical), (2, 2));
        assert_eq!(graph.service_impact(AssetId(5)).affected_services, 0);
    }
}
