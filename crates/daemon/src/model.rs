//! Owned by the graph thread. Model I/O runs on an isolated Tokio runtime.
use blackwall_cerebral::{Config, Coordinator, Failure, Incident, Review};
use blackwall_event::{Signal, SignalKind, SystemIntegrity};
use blackwall_graph::{EventId, Rationale, Recommendation, StateGraph};
use serde::Serialize;
use tokio::runtime::Runtime;

use crate::engine::{Engine, Message};

pub struct Settings {
    coordinator: Coordinator,
    interval_ms: u64,
    allow_rate_limit: bool,
}

impl Settings {
    pub fn build(config: Config) -> crate::Result<Self> {
        Ok(Self {
            interval_ms: config.interval_ms,
            allow_rate_limit: config.allow_rate_limit,
            coordinator: config.build()?,
        })
    }
}

pub struct Completed {
    generation: u64,
    pub trigger: EventId,
    pub signal: Signal,
    repeated: bool,
    result: Result<Review, Failure>,
}

#[derive(Serialize)]
pub struct Status {
    model: String,
    generation: u64,
    allow_rate_limit: bool,
    started: u64,
    skipped: u64,
    failed: u64,
    running: bool,
    trigger: Option<EventId>,
    last_ms: Option<u64>,
    error: Option<Failure>,
    review: Option<Review>,
}

pub struct Controller {
    settings: Settings,
    runtime: Runtime,
    next_ms: u64,
    pub status: Status,
}

impl Controller {
    pub fn start(settings: Settings, generation: u64) -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("bw-inference")
            .enable_all()
            .build()?;
        Ok(Self {
            runtime,
            status: Status {
                model: settings.coordinator.model().to_owned(),
                generation,
                allow_rate_limit: settings.allow_rate_limit,
                started: 0,
                skipped: 0,
                failed: 0,
                running: false,
                trigger: None,
                last_ms: None,
                error: None,
                review: None,
            },
            next_ms: 0,
            settings,
        })
    }

    pub fn shutdown(self) {
        // Blocking DNS resolution must not hold up the graph thread on reload.
        self.runtime.shutdown_background();
    }

    pub fn submit(
        &mut self,
        graph: &StateGraph,
        engine: &Engine,
        signal: Signal,
        trigger: EventId,
    ) {
        if let SignalKind::Integrity { integrity, .. } = signal.kind
            && !integrity.impaired()
        {
            return;
        }
        let status = &mut self.status;
        if status.running || signal.at_ms < self.next_ms {
            status.skipped += 1;
            return;
        }
        let mut incident = Incident::capture(graph, engine.asset, signal);
        if self.settings.allow_rate_limit {
            incident.temporary_limit = engine.policy.rules().agent_limit;
        }
        let repeated = incident.repeated_peer();
        self.next_ms = signal.at_ms.saturating_add(self.settings.interval_ms);
        status.running = true;
        status.last_ms = None;
        status.started += 1;
        status.trigger = Some(trigger);
        status.review = None;
        status.error = None;
        let generation = status.generation;
        let queue = engine.queue.downgrade();
        let model = self.settings.coordinator.clone();
        self.runtime.spawn(async move {
            let result = tokio::spawn(async move { model.review(incident).await })
                .await
                .unwrap_or(Err(Failure::WorkerFailed));
            if let Some(tx) = queue.upgrade() {
                let completed = Completed {
                    signal,
                    trigger,
                    repeated,
                    result,
                    generation,
                };
                let _ = tx.send(Message::Reviewed(Box::new(completed))).await;
            }
        });
    }

    pub fn complete(
        &mut self,
        graph: &StateGraph,
        finished: Completed,
        now: u64,
    ) -> Option<Recommendation> {
        let status = &mut self.status;
        if status.generation != finished.generation
            || status.trigger != Some(finished.trigger)
            || !status.running
        {
            return None;
        }
        status.running = false;
        status.last_ms = Some(now);
        let review = match finished.result {
            Ok(value) => value,
            Err(error) => {
                status.failed += 1;
                status.error = Some(error);
                return None;
            }
        };
        let action = review.action;
        status.review = Some(review);
        // No new target or timestamp can come from model output. Evicted evidence
        // cannot be used for a proposal. Reflex checks current pressure at commit.
        if !graph.events().rev().any(|e| e.id == finished.trigger) {
            return None;
        }
        let peer = match finished.signal.kind {
            SignalKind::Pressure(p)
                if self.settings.allow_rate_limit
                    && finished.repeated
                    && graph.integrity(finished.signal.asset) == SystemIntegrity::Nominal =>
            {
                p.peer
            }
            _ => None,
        };
        Some(Recommendation {
            action,
            peer,
            rationale: Rationale::ModelReview,
        })
    }
}
