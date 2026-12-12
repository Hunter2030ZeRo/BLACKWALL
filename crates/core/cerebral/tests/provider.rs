use std::{collections::BTreeMap, sync::Arc, time::Duration};

use blackwall_cerebral::{Completion, Coordinator, Incident, Prompt, Provider};
use blackwall_event::{
    Asset, AssetId, AssetKind, IntegritySource, Signal, SignalKind, SystemIntegrity,
};
use blackwall_graph::{AssetGraph, StateGraph};
use blackwall_policy::Action;
use serde_json::json;

struct InProcess;

impl Provider for InProcess {
    fn model(&self) -> &str {
        "test-backend"
    }

    fn generate(&self, prompt: Prompt) -> Completion<'_> {
        Box::pin(async move {
            let data = prompt.context;
            assert_eq!(data["incident"]["signal_asset_id"], "asset_2");
            assert!(!data.to_string().contains("internal-name"));
            let answer = if let Some(task) = data.get("task") {
                assert!(matches!(
                    task["role"].as_str(),
                    Some("integrity" | "dependencies")
                ));
                json!({"risk":"unclear","summary":"Service state is degraded."})
            } else if let Some(reports) = data.get("reports") {
                assert_eq!(reports.as_array().unwrap().len(), 2);
                assert_eq!(reports[0]["assessment"]["risk"], "unclear");
                json!({"action":"inspect","summary":"Check the degraded service."})
            } else {
                json!({"tasks":[
                    {"role":"integrity","question":"Is service integrity impaired?"},
                    {"role":"dependencies","question":"Are dependencies healthy?"}
                ]})
            };
            Ok(answer.to_string())
        })
    }
}

#[test]
fn provider_can_run_without_http_or_credentials() {
    let asset = AssetId(2);
    let assets = AssetGraph::new(
        vec![Asset {
            id: asset,
            kind: AssetKind::Service,
            name: "internal-name".into(),
            critical: false,
        }],
        vec![],
    )
    .unwrap();
    let mut graph = StateGraph::new(assets, 16).unwrap();
    let signal = Signal {
        asset,
        at_ms: 0,
        kind: SignalKind::Integrity {
            integrity: SystemIntegrity::Degraded,
            source: IntegritySource::Upstream,
        },
    };
    graph.record_signal(signal);
    let incident = Incident::capture(&graph, asset, signal);
    let coordinator =
        Coordinator::new(Arc::new(InProcess), BTreeMap::new(), Duration::from_secs(1));
    let review = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(coordinator.review(incident))
        .unwrap();
    assert_eq!(review.action, Action::Inspect);
    assert_eq!(review.findings.len(), 2);
}
