//! Owned by the graph thread. Model I/O runs on an isolated Tokio runtime.
use blackwall_cerebral::{
    Config, Coordinator, Failure, Forecast, Incident, Phase, PreviousRead, Review,
};
use blackwall_event::{Signal, SignalKind, SystemIntegrity};
use blackwall_graph::{EventId, Execution, Rationale, Recommendation, StateGraph};
use blackwall_policy::Action;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::runtime::Runtime;

use crate::engine::{Engine, Message};

pub struct Settings {
    coordinator: Coordinator,
    interval_ms: u64,
    allow_rate_limit: bool,
    allow_containment: bool,
    allow_session_guard: bool,
    review_only: bool,
    review_pressure: bool,
}

impl Settings {
    pub fn build(config: Config) -> crate::Result<Self> {
        Ok(Self {
            interval_ms: config.interval_ms,
            allow_rate_limit: config.allow_rate_limit,
            allow_containment: config.allow_containment,
            allow_session_guard: config.allow_session_guard,
            review_only: config.review_only,
            review_pressure: config.review_pressure,
            coordinator: config.build()?,
        })
    }
}

pub struct Completed {
    generation: u64,
    pub trigger: EventId,
    pub signal: Signal,
    repeated: bool,
    result: Result<Review, (Phase, Failure)>,
    started_ms: u64,
}

const MAX_PENDING: usize = 16;
const HISTORY: usize = 128;

#[derive(Serialize)]
struct Attempt {
    trigger: EventId,
    started_ms: u64,
    elapsed_ms: u64,
    route: Option<u8>,
    episode: Option<u64>,
    action: Option<Action>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_round: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    forecast: Option<Forecast>,
    basis: Option<blackwall_policy::Basis>,
    failure: Option<(Phase, Failure)>,
    outcome: Option<Execution>,
    #[serde(skip)]
    latest_session: bool,
    workflow: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    impact: Option<blackwall_reflex::sequence::Impact>,
}

#[derive(Clone, Copy)]
struct Pending {
    signal: Signal,
    trigger: EventId,
    corroborated: bool,
}

impl Pending {
    fn priority(&self) -> u8 {
        match self.signal.kind {
            SignalKind::Security(_) => 5,
            SignalKind::Sequence(_) if self.corroborated => 4,
            SignalKind::Sequence(_) => 3,
            SignalKind::Workflow(_) => 2,
            SignalKind::Integrity { .. } => 2,
            SignalKind::Access(_) => 1,
            _ => 0,
        }
    }
}

#[derive(Serialize)]
pub struct Status {
    model: String,
    api_usage: blackwall_cerebral::ApiUsage,
    generation: u64,
    allow_rate_limit: bool,
    allow_containment: bool,
    allow_session_guard: bool,
    review_only: bool,
    review_pressure: bool,
    started: u64,
    skipped: u64,
    reflex_only: u64,
    coalesced: u64,
    dropped: u64,
    expired: u64,
    pending: usize,
    active_guard_skips: u64,
    corroborated_follow_ups: u64,
    attempts: VecDeque<Attempt>,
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
    pending: VecDeque<Pending>,
    wake_scheduled: bool,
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
                allow_containment: settings.allow_containment,
                allow_session_guard: settings.allow_session_guard,
                review_only: settings.review_only,
                api_usage: settings.coordinator.api_usage(),
                review_pressure: settings.review_pressure,
                started: 0,
                skipped: 0,
                reflex_only: 0,
                coalesced: 0,
                dropped: 0,
                expired: 0,
                pending: 0,
                active_guard_skips: 0,
                corroborated_follow_ups: 0,
                attempts: VecDeque::with_capacity(HISTORY),
                failed: 0,
                running: false,
                trigger: None,
                last_ms: None,
                error: None,
                review: None,
            },
            next_ms: 0,
            pending: VecDeque::with_capacity(MAX_PENDING),
            wake_scheduled: false,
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
        engine: &Arc<Engine>,
        signal: Signal,
        trigger: EventId,
    ) {
        match signal.kind {
            SignalKind::Contract(v) if !v.response => {
                self.status.reflex_only += 1;
                return;
            }
            SignalKind::Security(r) if r.finding == blackwall_event::Finding::Clear => {
                self.pending.retain(
                    |p| !matches!(p.signal.kind, SignalKind::Security(s) if s.route == r.route),
                );
                self.status.pending = self.pending.len();
                return;
            }
            SignalKind::Pressure(_) => {
                if !self.settings.review_pressure {
                    self.status.reflex_only += 1;
                } else if self.status.running
                    || engine.now() < self.next_ms
                    || !self.pending.is_empty()
                {
                    self.status.skipped += 1;
                } else {
                    self.launch(graph, engine, signal, trigger);
                }
                return;
            }
            SignalKind::Integrity { integrity, .. } if !integrity.impaired() => return,
            SignalKind::Access(w) if engine.guard_active(w.route) => {
                self.status.active_guard_skips += 1;
                return;
            }
            _ => {}
        }
        let corroborated = matches!(signal.kind, SignalKind::Sequence(s)
            if s.watch.is_some_and(|w| w.round > 0 && w.same_group)
                && self.previous_read(s).is_some_and(|p| p.forecast == Forecast::ContinuedDenials));
        self.status.corroborated_follow_ups += u64::from(corroborated);
        let new = Pending {
            signal,
            trigger,
            corroborated,
        };
        // Refresh the evidence in place without losing the original queue position.
        if let Some(old) = self
            .pending
            .iter_mut()
            .find(|p| match (p.signal.kind, signal.kind) {
                (SignalKind::Security(a), SignalKind::Security(b)) => a.route == b.route,
                (SignalKind::Contract(a), SignalKind::Contract(b)) => a.route == b.route,
                (SignalKind::Access(a), SignalKind::Access(b)) => a.route == b.route,
                (SignalKind::Integrity { .. }, SignalKind::Integrity { .. }) => {
                    p.signal.asset == signal.asset
                }
                _ => false,
            })
        {
            *old = new;
            self.status.coalesced += 1;
        } else {
            if self.pending.len() == MAX_PENDING {
                self.status.dropped += 1;
                if self
                    .pending
                    .back()
                    .is_some_and(|p| p.priority() >= new.priority())
                {
                    return;
                }
                if let Some(displaced) = self.pending.pop_back() {
                    engine.finish_session_review(displaced.signal.kind);
                }
            }
            let pos = self
                .pending
                .partition_point(|p| p.priority() >= new.priority());
            if let SignalKind::Sequence(s) = signal.kind
                && self.settings.allow_session_guard
                && engine.policy.permits_session(s, signal.at_ms)
                && graph.integrity(signal.asset) == SystemIntegrity::Nominal
                && graph.impaired_asset(signal.asset).is_none()
                && self.next_ms < s.expires_ms
            {
                engine.begin_session_review(s);
            }
            self.pending.insert(pos, new);
        }
        self.dispatch(graph, engine);
    }

    pub fn wake(&mut self, graph: &StateGraph, engine: &Arc<Engine>) {
        self.wake_scheduled = false;
        self.dispatch(graph, engine);
    }

    pub fn dispatch(&mut self, graph: &StateGraph, engine: &Arc<Engine>) {
        self.status.pending = self.pending.len();
        if self.status.running || self.pending.is_empty() {
            return;
        }
        let now = engine.now();
        if now < self.next_ms {
            if !self.wake_scheduled {
                self.wake_scheduled = true;
                let delay = std::time::Duration::from_millis(self.next_ms - now);
                let queue = engine.queue.downgrade();
                self.runtime.spawn(async move {
                    tokio::time::sleep(delay).await;
                    if let Some(tx) = queue.upgrade() {
                        let _ = tx.send(Message::Tick).await;
                    }
                });
            }
            return;
        }
        while let Some(Pending {
            signal, trigger, ..
        }) = self.pending.pop_front()
        {
            self.status.pending = self.pending.len();
            let eligible = match signal.kind {
                SignalKind::Security(r) => engine.current_report(r),
                SignalKind::Sequence(s) => engine.current_sequence(s),
                SignalKind::Workflow(_) => now.saturating_sub(signal.at_ms) < 60_000,
                SignalKind::Contract(_) => now.saturating_sub(signal.at_ms) <= 5000,
                SignalKind::Access(w) => {
                    now.saturating_sub(signal.at_ms) <= 2000 && !engine.guard_active(w.route)
                }
                SignalKind::Integrity { integrity, .. } => {
                    graph.integrity(signal.asset) == integrity
                }
                SignalKind::Pressure(_) => false,
            };
            if eligible && graph.events().rev().any(|e| e.id == trigger) {
                self.launch(graph, engine, signal, trigger);
                break;
            }
            engine.finish_session_review(signal.kind);
            self.status.expired += 1;
        }
    }

    fn previous_read(&self, s: blackwall_event::Sequence) -> Option<PreviousRead> {
        let round = s.watch?.round.checked_sub(1)?;
        let a = self.status.attempts.iter().rev().find(|a| {
            a.route == Some(s.route) && a.episode == Some(s.episode) && a.read_round == Some(round)
        })?;
        Some(PreviousRead {
            round,
            forecast: a.forecast?,
            action: a.action?,
            installed: matches!(a.outcome, Some(Execution::SessionGuarded { .. })),
        })
    }

    fn launch(
        &mut self,
        graph: &StateGraph,
        engine: &Arc<Engine>,
        signal: Signal,
        trigger: EventId,
    ) {
        let started_ms = engine.now();
        let mut incident = Incident::capture(graph, engine.asset, signal);
        if let SignalKind::Sequence(s) = signal.kind {
            engine.session_context(s, &mut incident);
            incident.previous_read = self.previous_read(s);
        }
        let status = &mut self.status;
        if let SignalKind::Access(w) = signal.kind {
            incident.prior = Some(engine.route_history(w.route));
        }
        if let SignalKind::Sequence(s) = signal.kind
            && self.settings.allow_session_guard
            && engine.policy.permits_session(s, signal.at_ms)
            && graph.integrity(signal.asset) == SystemIntegrity::Nominal
            && graph.impaired_asset(signal.asset).is_none()
            && started_ms < s.expires_ms
            && engine.begin_session_review(s)
        {
            let remaining = s.expires_ms - started_ms;
            incident.session_guard_ms = Some(if s.watch.is_some() {
                remaining.min(15_000)
            } else {
                remaining
            });
        }
        if let SignalKind::Security(r) = signal.kind
            && self.settings.allow_containment
            && engine.policy.permits_hold(
                r,
                engine.route_config(r.route).containment_ms,
                signal.at_ms,
            )
            && graph.impaired_asset(signal.asset).is_none()
            && started_ms < r.expires_ms
        {
            incident.hold_remaining_ms = Some(r.expires_ms - started_ms);
        }
        if self.settings.allow_rate_limit
            && !matches!(
                signal.kind,
                SignalKind::Sequence(_)
                    | SignalKind::Workflow(_)
                    | SignalKind::Contract(_)
                    | SignalKind::Security(_)
            )
        {
            incident.temporary_limit = engine.policy.rules().agent_limit;
        }
        let repeated = incident.repeated_peer();
        self.next_ms = started_ms.saturating_add(self.settings.interval_ms);
        status.running = true;
        status.last_ms = None;
        status.started += 1;
        status.trigger = Some(trigger);
        status.review = None;
        status.error = None;
        let generation = status.generation;
        let queue = engine.queue.downgrade();
        let model = self.settings.coordinator.clone();
        let source = Arc::downgrade(engine);
        self.runtime.spawn(async move {
            let result = tokio::spawn(async move {
                model
                    .investigate_with_effect(incident, |s| source.upgrade()?.session_effect(s))
                    .await
            })
            .await
            .unwrap_or(Err((Phase::Analysis, Failure::WorkerFailed)));
            if let Some(tx) = queue.upgrade() {
                let completed = Completed {
                    signal,
                    trigger,
                    repeated,
                    started_ms,
                    result,
                    generation,
                };
                let _ = tx.send(Message::Reviewed(Box::new(completed))).await;
            }
        });
    }

    pub fn refresh_impacts(&mut self, trackers: &[blackwall_reflex::sequence::Tracker]) {
        for attempt in &mut self.status.attempts {
            if attempt.latest_session
                && let (Some(route), Some(episode)) = (attempt.route, attempt.episode)
            {
                attempt.impact = trackers[route as usize].impact(episode);
            }
        }
    }

    pub fn supports_session(&self) -> bool {
        self.settings.allow_session_guard
            && !self.settings.review_only
            && self
                .status
                .review
                .as_ref()
                .is_some_and(Review::supports_hold)
    }

    pub fn supports_hold(&self) -> bool {
        self.settings.allow_containment
            && self
                .status
                .review
                .as_ref()
                .is_some_and(Review::supports_hold)
    }

    pub fn guard_basis(&self) -> Option<blackwall_policy::Basis> {
        let review = self.status.review.as_ref()?;
        review
            .basis
            .filter(|_| self.settings.allow_rate_limit && review.supports_guard())
    }

    pub fn record_outcome(&mut self, outcome: Option<Execution>) {
        if let Some(Execution::GuardInstalled { route, .. }) = outcome {
            self.pending
                .retain(|p| !matches!(p.signal.kind, SignalKind::Access(w) if w.route == route));
            self.status.pending = self.pending.len();
        }
        if let Some(attempt) = self.status.attempts.back_mut() {
            attempt.outcome = outcome;
        }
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
        let (route, episode) = match finished.signal.kind {
            SignalKind::Access(w) => (Some(w.route), Some(w.episode)),
            SignalKind::Sequence(s) => (Some(s.route), Some(s.episode)),
            SignalKind::Workflow(w) => (Some(w.route), Some(w.episode)),
            SignalKind::Security(r) => (Some(r.route), Some(r.revision)),
            SignalKind::Contract(v) => (Some(v.route), None),
            _ => (None, None),
        };
        if status.attempts.len() >= HISTORY {
            status.attempts.pop_front();
        }
        // Impact is cumulative for the episode. Expose it only once, while
        // keeping each round's prediction, outcome and timing independently.
        if let SignalKind::Sequence(s) = finished.signal.kind
            && s.watch.is_some_and(|w| w.round > 0)
            && let Some(prior) = status
                .attempts
                .iter_mut()
                .rev()
                .find(|a| a.latest_session && a.route == route && a.episode == episode)
        {
            prior.latest_session = false;
            prior.impact = None;
        }
        status.attempts.push_back(Attempt {
            trigger: finished.trigger,
            started_ms: finished.started_ms,
            elapsed_ms: now.saturating_sub(finished.started_ms),
            route,
            episode,
            action: finished.result.as_ref().ok().map(|r| r.action),
            read_round: match finished.signal.kind {
                SignalKind::Sequence(s) => s.watch.map(|w| w.round),
                _ => None,
            },
            forecast: finished.result.as_ref().ok().and_then(|r| r.forecast),
            basis: finished.result.as_ref().ok().and_then(|r| r.basis),
            failure: finished.result.as_ref().err().copied(),
            outcome: None,
            latest_session: matches!(finished.signal.kind, SignalKind::Sequence(_)),
            workflow: matches!(finished.signal.kind, SignalKind::Workflow(_)),
            impact: None,
        });
        let review = match finished.result {
            Ok(value) => value,
            Err((_, error)) => {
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
            self.record_outcome(Some(Execution::StaleEvidence));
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
