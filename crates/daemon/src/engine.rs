mod workflow;
pub(crate) use workflow::Rejection as WorkflowRejection;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::{model, notice};
use blackwall_event::{AssetId, IntegritySource, Signal, SignalKind, SystemIntegrity};
use blackwall_event::{ContractViolation, Finding, SecurityReport, Sequence};
use blackwall_graph::{EventId, EventKind, Execution, Rationale, StateGraph};
use blackwall_policy::{Action, Decision, Policy, Rules};
use blackwall_reflex::sequence;
use blackwall_reflex::{AccessGuard, Admission, Flow, GuardStats, Install, LeaseResult, Reflex};
use blackwall_reflex::{Agent, RouteSecurity};
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};

pub(crate) enum Message {
    Tick,
    Reload(Option<Box<model::Settings>>),
    Reviewed(Box<model::Completed>),
    Signal(Signal),
    Executed {
        proposal: Proposal,
        at_ms: u64,
        outcome: Execution,
    },
    Health {
        signal: Signal,
        reply: oneshot::Sender<()>,
    },
    Snapshot(oneshot::Sender<Vec<u8>>),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Proposal {
    evidence_ms: u64,
    event: EventId,
    asset: AssetId,
    peer: IpAddr,
}

struct FastPath {
    reflex: Reflex,
    guards: Vec<AccessGuard>,
    security: Vec<RouteSecurity>,
    sequences: Vec<sequence::Tracker>,
    upstream: SystemIntegrity,
    reported: SystemIntegrity,
    dependency_impaired: bool,
}

pub(crate) struct Engine {
    pub asset: AssetId,
    pub policy: Policy,
    pub queue: mpsc::Sender<Message>,
    pub notices: notice::Notices,
    routes: Vec<crate::config::AccessRoute>,
    epoch: Instant,
    fast: Mutex<FastPath>,
    workflows: Mutex<workflow::State>,
    forwarded: AtomicU64,
    rejected: AtomicU64,
    dropped: AtomicU64,
    activity: Mutex<ActivityHistory>,
}

#[derive(Serialize)]
struct Metrics {
    forwarded_requests: u64,
    rejected_requests: u64,
    dropped_messages: u64,
}

#[derive(Clone, Copy, Serialize)]
struct ActivityPoint {
    at_ms: u64,
    window_ms: u64,
    forwarded: u64,
    rejected: u64,
}

#[derive(Default)]
struct ActivityHistory {
    previous: Option<(u64, Metrics)>,
    points: VecDeque<ActivityPoint>,
}

impl Engine {
    pub fn new(
        asset: AssetId,
        policy: Policy,
        reflex: Reflex,
        queue: mpsc::Sender<Message>,
        notices: notice::Notices,
        routes: Vec<crate::config::AccessRoute>,
    ) -> Self {
        Self {
            asset,
            policy,
            queue,
            notices,
            epoch: Instant::now(),
            workflows: workflow::State::new(&routes),
            fast: Mutex::new(FastPath {
                reflex,
                sequences: routes
                    .iter()
                    .map(|r| {
                        use blackwall_event::Operation;
                        sequence::Tracker::new(match r.semantic.as_ref() {
                            Some(s) if s.is_read() => Operation::Read,
                            Some(s) if s.is_write() => Operation::Write,
                            _ => Operation::Legacy,
                        })
                        .with_continuous_read(r.continuous_read)
                    })
                    .collect(),
                security: vec![RouteSecurity::default(); routes.len()],
                guards: routes.iter().map(|_| AccessGuard::default()).collect(),
                upstream: SystemIntegrity::Unknown,
                reported: SystemIntegrity::Unknown,
                dependency_impaired: false,
            }),
            routes,
            forwarded: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            activity: Mutex::new(ActivityHistory::default()),
        }
    }

    pub fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    pub fn route(&self, method: &str, path: &str) -> Option<u8> {
        self.routes
            .iter()
            .position(|r| r.method == method && r.path == path)
            .map(|i| i as u8)
    }

    pub fn route_config(&self, route: u8) -> &crate::config::AccessRoute {
        &self.routes[route as usize]
    }

    pub fn forwarded(&self) {
        self.forwarded.fetch_add(1, Relaxed);
    }

    pub fn rejected(&self) {
        self.rejected.fetch_add(1, Relaxed);
    }

    pub fn decision(
        &self,
        route: u8,
        session: u64,
        object: sequence::Object,
        granted: bool,
        receipt: Option<Sequence>,
    ) {
        let mut fast = self.fast.lock().expect("fast path lock");
        let now = self.now();
        let enforce = self.policy.reject_excess()
            && (!self.routes[route as usize].continuous_read
                || (!fast.dependency_impaired && fast.upstream == SystemIntegrity::Nominal));
        let tracker = &mut fast.sequences[route as usize];
        if let Some(s) = receipt {
            tracker.feedback(
                session,
                s,
                now,
                Some((object, granted)),
                blackwall_cerebral::should_narrow,
            );
        }
        if let Some(s) = tracker.observe(route, session, object, granted, now, enforce) {
            self.emit(Message::Signal(Signal {
                asset: self.asset,
                at_ms: now,
                kind: SignalKind::Sequence(s),
            }));
        }
    }

    pub fn admit_object(
        &self,
        route: u8,
        session: u64,
        object: sequence::Object,
    ) -> sequence::Admission {
        let mut fast = self.fast.lock().expect("fast path lock");
        let now = self.now();
        let tracker = &mut fast.sequences[route as usize];
        let admission = tracker.admit(session, object, now);
        if let sequence::Admission::Reject(s) = admission {
            tracker.feedback(session, s, now, None, blackwall_cerebral::should_narrow);
        }
        admission
    }

    pub fn session_effect(&self, s: Sequence) -> Option<blackwall_event::SessionEffect> {
        let fast = self.fast.lock().expect("fast path lock");
        Some(fast.sequences[s.route as usize].impact(s.episode)?.effect)
    }

    pub fn session_context(&self, s: Sequence, incident: &mut blackwall_cerebral::Incident) {
        let fast = self.fast.lock().expect("fast path lock");
        let tracker = &fast.sequences[s.route as usize];
        incident.session_effect = tracker.impact(s.episode).map(|a| a.effect);
        incident.previous_session_effect = tracker.previous_effect(s.episode);
    }

    pub fn begin_session_review(&self, s: Sequence) -> bool {
        let mut fast = self.fast.lock().expect("fast path lock");
        fast.upstream == SystemIntegrity::Nominal
            && fast.sequences[s.route as usize].begin_review(s, self.now())
    }

    pub fn finish_session_review(&self, kind: SignalKind) {
        if let SignalKind::Sequence(s) = kind {
            self.fast.lock().expect("fast path lock").sequences[s.route as usize]
                .finish_review(s, self.now());
        }
    }

    pub fn current_sequence(&self, s: Sequence) -> bool {
        self.fast.lock().expect("fast path lock").sequences[s.route as usize].current(s, self.now())
    }

    fn guard_session(&self, s: Sequence) -> (u64, Execution) {
        let mut fast = self.fast.lock().expect("fast path lock");
        let now = self.now();
        let result = if fast.upstream != SystemIntegrity::Nominal {
            Execution::ImpairedUpstream
        } else if let Some(until_ms) = fast.sequences[s.route as usize].install(s, now) {
            Execution::SessionGuarded {
                route: s.route,
                episode: s.episode,
                until_ms,
            }
        } else {
            Execution::StaleEvidence
        };
        (now, result)
    }

    pub fn violation(&self, event: ContractViolation) {
        let mut fast = self.fast.lock().expect("fast path lock");
        let now = self.now();
        if fast.security[event.route as usize].sample(event, now) {
            self.emit(Message::Signal(Signal {
                asset: self.asset,
                at_ms: now,
                kind: SignalKind::Contract(event),
            }));
        }
        if event.blocked && !event.response {
            self.rejected.fetch_add(1, Relaxed);
        }
    }

    pub fn report(&self, route: u8, finding: Finding) -> Result<(), &'static str> {
        let duration = self
            .routes
            .get(route as usize)
            .and_then(|r| r.containment_ms)
            .ok_or("security reports require a route with containment_ms")?;
        let mut fast = self.fast.lock().expect("fast path lock");
        let now = self.now();
        // Even a saturated audit queue must never prevent containment or release.
        if let Some(report) = fast.security[route as usize].update(
            route,
            finding,
            now,
            duration,
            self.policy.reject_excess(),
        ) {
            self.emit(Message::Signal(Signal {
                asset: self.asset,
                at_ms: now,
                kind: SignalKind::Security(report),
            }));
        }
        Ok(())
    }

    pub fn current_report(&self, report: SecurityReport) -> bool {
        self.fast.lock().expect("fast path lock").security[report.route as usize]
            .current(report, self.now())
    }

    fn extend(&self, report: SecurityReport) -> (u64, Execution) {
        let mut fast = self.fast.lock().expect("fast path lock");
        let now = self.now();
        let result = if fast.upstream.impaired() {
            Execution::ImpairedUpstream
        } else if fast.security[report.route as usize].extend(report, now) {
            Execution::RouteHeld {
                route: report.route,
                revision: report.revision,
                until_ms: report.expires_ms,
            }
        } else {
            Execution::StaleEvidence
        };
        (now, result)
    }

    #[cfg(test)]
    fn admit(&self, peer: IpAddr, flow: &mut Flow) -> Admission {
        self.admit_route(peer, flow, None)
    }

    pub fn admit_route(&self, peer: IpAddr, flow: &mut Flow, route: Option<u8>) -> Admission {
        let mut fast = self.fast.lock().expect("fast path lock");
        let now = self.now();
        // Route-local rejections must not drain credit from unrelated requests.
        let admission = if let Some(i) = route
            && fast.security[i as usize].reject(now)
        {
            Admission {
                rejected: true,
                held: true,
                ..Admission::default()
            }
        } else if self.policy.reject_excess()
            && let Some(i) = route
            && fast.guards[i as usize].reject(peer.to_canonical(), now)
        {
            Admission {
                rejected: true,
                ..Admission::default()
            }
        } else {
            fast.reflex.admit_flow(peer, now, flow)
        };
        drop(fast);
        if admission.rejected {
            self.rejected.fetch_add(1, Relaxed);
        }
        if let Some(pressure) = admission.signal {
            self.emit(Message::Signal(Signal {
                asset: self.asset,
                at_ms: now,
                kind: SignalKind::Pressure(pressure),
            }));
        }
        admission
    }

    pub fn upstream(&self, status: SystemIntegrity) {
        self.response(
            status,
            None,
            std::net::Ipv4Addr::UNSPECIFIED.into(),
            0,
            false,
        );
    }

    pub fn response(
        &self,
        status: SystemIntegrity,
        route: Option<u8>,
        peer: IpAddr,
        code: u16,
        confirmed: bool,
    ) {
        let mut fast = self.fast.lock().expect("fast path lock");
        fast.upstream = status;
        if status.impaired() {
            for tracker in &mut fast.sequences {
                tracker.revoke(self.now());
            }
            for route in &mut fast.security {
                route.revoke_extension();
            }
            for guard in &mut fast.guards {
                guard.revoke(self.now());
            }
        }
        if fast.reported != status {
            let kind = SignalKind::Integrity {
                integrity: status,
                source: IntegritySource::Upstream,
            };
            if self.emit(Message::Signal(Signal {
                asset: self.asset,
                at_ms: self.now(),
                kind,
            })) {
                fast.reported = status;
            }
        }
        if let Some(route) = route {
            let now = self.now();
            if let Some(window) = fast.guards[route as usize].observe(
                route,
                peer.to_canonical(),
                code,
                confirmed,
                now,
            ) {
                self.emit(Message::Signal(Signal {
                    asset: self.asset,
                    at_ms: now,
                    kind: SignalKind::Access(window),
                }));
            }
        }
    }

    fn revoke_guards(&self) {
        let mut fast = self.fast.lock().expect("fast path lock");
        for tracker in &mut fast.sequences {
            tracker.revoke(self.now());
        }
        for route in &mut fast.security {
            route.revoke_extension();
        }
        for guard in &mut fast.guards {
            guard.revoke(self.now());
        }
    }

    pub fn guard_active(&self, route: u8) -> bool {
        self.fast.lock().expect("fast path lock").guards[route as usize]
            .stats
            .until_ms
            > self.now()
    }

    pub fn route_history(&self, route: u8) -> blackwall_cerebral::RouteHistory {
        let s = self.fast.lock().expect("fast path lock").guards[route as usize].stats;
        blackwall_cerebral::RouteHistory {
            guards_installed: s.installed,
            policy_rejected: s.policy_rejected,
            recovered: s.recovered,
            untracked: s.untracked,
        }
    }

    fn security_snapshot(&self) -> Vec<RouteSecurity> {
        self.fast.lock().expect("fast path lock").security.clone()
    }

    fn guards(&self) -> Vec<GuardStats> {
        let fast = self.fast.lock().expect("fast path lock");
        fast.guards.iter().map(|g| g.stats).collect()
    }

    fn guard(&self, signal: Signal, plan: blackwall_policy::GuardPlan) -> (u64, Execution) {
        let mut fast = self.fast.lock().expect("fast path lock");
        let now = self.now();
        if fast.upstream != SystemIntegrity::Nominal {
            return (now, Execution::ImpairedUpstream);
        }
        let window = plan.source();
        let result = fast.guards[window.route as usize].install(plan, signal.at_ms, now);
        (
            now,
            match result {
                Install::Applied {
                    until_ms,
                    observed_ms,
                } => Execution::GuardInstalled {
                    route: window.route,
                    until_ms,
                    revalidated_ms: observed_ms,
                },
                Install::Active => Execution::AlreadyActive,
                Install::Stale => Execution::StaleEvidence,
            },
        )
    }

    pub fn execute(&self, proposal: Proposal) {
        let (at_ms, outcome) = self.apply(proposal, false);
        self.emit(Message::Executed {
            proposal,
            at_ms,
            outcome,
        });
    }

    fn apply(&self, proposal: Proposal, model: bool) -> (u64, Execution) {
        let mut fast = self.fast.lock().expect("fast path lock");
        let at_ms = self.now();
        if proposal.asset != self.asset {
            return (at_ms, Execution::PolicyDenied);
        }
        if fast.upstream.impaired() || (model && fast.upstream != SystemIntegrity::Nominal) {
            return (at_ms, Execution::ImpairedUpstream);
        }
        let result = if model {
            fast.reflex
                .revalidate_and_tighten(proposal.peer, proposal.evidence_ms, at_ms)
        } else {
            fast.reflex
                .tighten(proposal.peer, proposal.evidence_ms, at_ms)
        };
        let outcome = match result {
            LeaseResult::Applied { until_ms } => Execution::Applied {
                until_ms,
                revalidated_ms: None,
            },
            LeaseResult::Revalidated {
                until_ms,
                observed_ms,
            } => Execution::Applied {
                until_ms,
                revalidated_ms: Some(observed_ms),
            },
            LeaseResult::PolicyDenied => Execution::PolicyDenied,
            LeaseResult::StaleEvidence => Execution::StaleEvidence,
            LeaseResult::UntrackedPeer => Execution::UntrackedPeer,
            LeaseResult::AlreadyActive => Execution::AlreadyActive,
        };
        (at_ms, outcome)
    }

    fn emit(&self, message: Message) -> bool {
        if self.queue.try_send(message).is_ok() {
            return true;
        }
        self.dropped.fetch_add(1, Relaxed);
        false
    }

    fn metrics(&self) -> Metrics {
        Metrics {
            forwarded_requests: self.forwarded.load(Relaxed),
            rejected_requests: self.rejected.load(Relaxed),
            dropped_messages: self.dropped.load(Relaxed),
        }
    }

    pub fn sample_activity(&self) {
        let now = self.now();
        let metrics = self.metrics();
        let mut history = self.activity.lock().expect("activity lock");
        if let Some((previous_ms, previous)) = history.previous.take() {
            if history.points.len() == 60 {
                history.points.pop_front();
            }
            history.points.push_back(ActivityPoint {
                at_ms: now,
                window_ms: now.saturating_sub(previous_ms),
                forwarded: metrics
                    .forwarded_requests
                    .saturating_sub(previous.forwarded_requests),
                rejected: metrics
                    .rejected_requests
                    .saturating_sub(previous.rejected_requests),
            });
        }
        history.previous = Some((now, metrics));
    }
}

pub(crate) fn spawn(
    engine: std::sync::Weak<Engine>,
    mut graph: StateGraph,
    mut agent: impl Agent,
    mut inbox: mpsc::Receiver<Message>,
    proposals: mpsc::Sender<Proposal>,
    settings: Option<model::Settings>,
) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("blackwall-agent".into())
        .spawn(move || {
            let mut generation = 1;
            let mut cerebral = settings.and_then(|s| {
                model::Controller::start(s, generation)
                    .inspect_err(|_| eprintln!("Cerebral unavailable, continuing with Reflex"))
                    .ok()
            });
            while let Some(message) = inbox.blocking_recv() {
                let Some(engine) = engine.upgrade() else {
                    break;
                };
                let (signal, reply) = match message {
                    Message::Tick => {
                        if let Some(c) = &mut cerebral {
                            c.wake(&graph, &engine);
                        }
                        continue;
                    }
                    Message::Reload(settings) => {
                        generation += 1;
                        match settings
                            .map(|s| model::Controller::start(*s, generation))
                            .transpose()
                        {
                            Ok(updated) => {
                                engine.revoke_guards();
                                if let Some(previous) = std::mem::replace(&mut cerebral, updated) {
                                    previous.shutdown();
                                }
                            }
                            Err(_) => eprintln!(
                                "Unable to reload Cerebral, keeping previous configuration"
                            ),
                        }
                        continue;
                    }
                    Message::Reviewed(result) => {
                        let (signal, trigger) = (result.signal, result.trigger);
                        if let Some(controller) = &mut cerebral
                            && let Some(rec) = controller.complete(&graph, *result, engine.now())
                        {
                            let outcome = propose(
                                &engine,
                                &mut graph,
                                rec,
                                signal,
                                trigger,
                                &proposals,
                                Some(controller),
                            );
                            controller.record_outcome(outcome);
                        }
                        engine.finish_session_review(signal.kind);
                        if let Some(controller) = &mut cerebral {
                            controller.dispatch(&graph, &engine);
                        }
                        continue;
                    }
                    Message::Signal(signal) => (signal, None),
                    Message::Health { signal, reply } => (signal, Some(reply)),
                    Message::Executed {
                        proposal,
                        at_ms,
                        outcome,
                    } => {
                        graph.append(
                            proposal.asset,
                            at_ms,
                            Some(proposal.event),
                            EventKind::Execution { outcome },
                        );
                        continue;
                    }
                    Message::Snapshot(reply) => {
                        #[derive(Serialize)]
                        struct Status<'a> {
                            #[cfg(feature = "soak-attribution")]
                            soak_attribution: bool,
                            protected_asset: AssetId,
                            service_impact: blackwall_graph::ServiceImpact,
                            policy: Rules,
                            metrics: Metrics,
                            agent_notice: notice::Snapshot,
                            access_guards: Vec<GuardStats>,
                            route_security: Vec<RouteSecurity>,
                            sequences: Vec<sequence::Stats>,
                            workflows: Vec<blackwall_reflex::workflow::Stats>,
                            workflow_limits: Vec<workflow::Limit>,
                            agents: &'a [blackwall_reflex::AgentStatus],
                            cerebral: Option<&'a model::Status>,
                            activity: Vec<ActivityPoint>,
                            #[serde(flatten)]
                            graph: blackwall_graph::Snapshot<'a>,
                        }
                        if !reply.is_closed() {
                            if let Some(controller) = &mut cerebral {
                                let fast = engine.fast.lock().expect("fast path lock");
                                controller.refresh_impacts(&fast.sequences);
                            }
                            let (workflows, workflow_limits) = engine.workflow_snapshot();
                            let status = Status {
                                #[cfg(feature = "soak-attribution")]
                                soak_attribution: true,
                                workflows,
                                workflow_limits,
                                protected_asset: engine.asset,
                                service_impact: graph.service_impact(engine.asset),
                                policy: engine.policy.rules(),
                                metrics: engine.metrics(),
                                agent_notice: engine.notices.snapshot(),
                                access_guards: engine.guards(),
                                route_security: engine.security_snapshot(),
                                sequences: engine
                                    .fast
                                    .lock()
                                    .expect("fast path lock")
                                    .sequences
                                    .iter()
                                    .map(|t| t.stats)
                                    .collect(),
                                agents: agent.workers(),
                                cerebral: cerebral.as_ref().map(|c| &c.status),
                                activity: engine
                                    .activity
                                    .lock()
                                    .expect("activity lock")
                                    .points
                                    .iter()
                                    .copied()
                                    .collect(),
                                graph: graph.snapshot(engine.now()),
                            };
                            let data = serde_json::to_vec(&status).unwrap_or_else(|_| {
                                br#"{"error":"snapshot serialization failed"}"#.to_vec()
                            });
                            let _ = reply.send(data);
                        }
                        continue;
                    }
                };
                let Some(trigger) = graph.record_signal(signal) else {
                    continue;
                };
                if let SignalKind::Integrity { integrity, .. } = signal.kind {
                    let dependency_impaired = graph.impaired_dependency(engine.asset).is_some();
                    engine
                        .fast
                        .lock()
                        .expect("fast path lock")
                        .dependency_impaired = dependency_impaired;
                    if integrity.impaired() && (signal.asset == engine.asset || dependency_impaired)
                    {
                        engine.revoke_guards();
                    }
                }
                if let Some(reply) = reply {
                    let _ = reply.send(());
                }
                if let Some(rec) = agent.assess(&graph, signal) {
                    propose(&engine, &mut graph, rec, signal, trigger, &proposals, None);
                }
                if let Some(controller) = &mut cerebral {
                    controller.submit(&graph, &engine, signal, trigger);
                }
            }
            if let Some(controller) = cerebral {
                controller.shutdown();
            }
        })
}

fn propose(
    engine: &Engine,
    graph: &mut StateGraph,
    recommendation: blackwall_graph::Recommendation,
    signal: Signal,
    trigger: EventId,
    proposals: &mpsc::Sender<Proposal>,
    controller: Option<&model::Controller>,
) -> Option<Execution> {
    let matching_peer = matches!(signal.kind, SignalKind::Pressure(p)
        if p.peer.is_some() && p.peer == recommendation.peer);
    let mut decision = engine.policy.decide(
        recommendation.action,
        matching_peer && signal.asset == engine.asset,
    );
    if decision == Decision::Allow
        && recommendation.action == Action::RateLimit
        && graph.impaired_asset(signal.asset).is_some()
    {
        decision = Decision::Deny;
    }
    let hold = match signal.kind {
        SignalKind::Security(report)
            if recommendation.action == Action::HoldRoute
                && matches!(recommendation.rationale, Rationale::ModelReview)
                && controller.is_some_and(model::Controller::supports_hold)
                && signal.asset == engine.asset
                && graph.impaired_asset(signal.asset).is_none()
                && engine.policy.permits_hold(
                    report,
                    engine.route_config(report.route).containment_ms,
                    signal.at_ms,
                ) =>
        {
            Some(report)
        }
        _ => None,
    };
    let plan = match (
        signal.kind,
        controller.and_then(model::Controller::guard_basis),
    ) {
        (SignalKind::Access(w), Some(basis))
            if recommendation.action == Action::GuardRoute
                && matches!(recommendation.rationale, Rationale::ModelReview)
                && signal.asset == engine.asset
                && graph.integrity(signal.asset) == SystemIntegrity::Nominal
                && graph.impaired_asset(signal.asset).is_none() =>
        {
            engine.policy.guard_plan(w, basis)
        }
        _ => None,
    };
    let session = match signal.kind {
        SignalKind::Sequence(s)
            if recommendation.action == Action::GuardSession
                && matches!(recommendation.rationale, Rationale::ModelReview)
                && controller.is_some_and(model::Controller::supports_session)
                && signal.asset == engine.asset
                && graph.impaired_asset(signal.asset).is_none()
                && graph.integrity(signal.asset) == SystemIntegrity::Nominal
                && engine.policy.permits_session(s, signal.at_ms) =>
        {
            Some(s)
        }
        _ => None,
    };
    if plan.is_some() || hold.is_some() || session.is_some() {
        decision = Decision::Allow;
    }
    let kind = EventKind::Recommendation {
        recommendation,
        decision,
    };
    let event = graph.append(signal.asset, engine.now(), Some(trigger), kind)?;
    if let Some(s) = session {
        let (at, outcome) = engine.guard_session(s);
        graph.append(
            signal.asset,
            at,
            Some(event),
            EventKind::Execution { outcome },
        );
        return Some(outcome);
    }
    if let Some(report) = hold {
        let (at, outcome) = engine.extend(report);
        graph.append(
            signal.asset,
            at,
            Some(event),
            EventKind::Execution { outcome },
        );
        return Some(outcome);
    }
    if let Some(plan) = plan {
        let (at, outcome) = engine.guard(signal, plan);
        graph.append(
            signal.asset,
            at,
            Some(event),
            EventKind::Execution { outcome },
        );
        return Some(outcome);
    }
    if decision == Decision::Deny {
        return Some(Execution::PolicyDenied);
    }
    if decision == Decision::Allow
        && recommendation.action == Action::RateLimit
        && let Some(peer) = recommendation.peer
    {
        let proposal = Proposal {
            asset: signal.asset,
            peer,
            evidence_ms: signal.at_ms,
            event,
        };
        if matches!(recommendation.rationale, Rationale::ModelReview) {
            // Resolve now on the graph owner: no graph update or configuration
            // swap can slip between the dependency check and the local commit.
            let (at_ms, outcome) = engine.apply(proposal, true);
            graph.append(
                signal.asset,
                at_ms,
                Some(event),
                EventKind::Execution { outcome },
            );
            return Some(outcome);
        } else if proposals.try_send(proposal).is_err() {
            graph.append(
                signal.asset,
                engine.now(),
                Some(event),
                EventKind::Execution {
                    outcome: Execution::ExecutorUnavailable,
                },
            );
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, mpsc as blocking};
    use std::time::Duration;

    use blackwall_event::{Asset, AssetKind};
    use blackwall_graph::{AssetGraph, Recommendation};
    use blackwall_policy::{Budget, Mode};

    use super::*;

    // No socket, model or upstream. Stress the real admission lock and route lookup
    // with a fixed mix of known histories before the first probe becomes eligible.
    #[test]
    #[ignore = "run in release mode on an idle host"]
    fn parallel_guard_cost() {
        use blackwall_policy::{AgentLimit, Basis};
        use std::sync::Barrier;
        for threads in [1, 8] {
            for install in [false, true] {
                let budget = Budget {
                    per_second: 1_000_000,
                    burst: 1_000_000,
                };
                let policy = Policy::compile(
                    Rules {
                        mode: Mode::Enforce,
                        per_peer: budget,
                        overflow: budget,
                        agent_limit: Some(AgentLimit {
                            budget: Budget {
                                per_second: 5,
                                burst: 5,
                            },
                            duration_ms: 8000,
                        }),
                    },
                    false,
                )
                .unwrap();
                let (queue, mut inbox) = mpsc::channel(32);
                let engine = Engine::new(
                    AssetId(1),
                    policy,
                    Reflex::new(policy, 1024).unwrap(),
                    queue,
                    notice::Notices::new(Default::default()).unwrap(),
                    vec![crate::config::AccessRoute {
                        method: "GET".into(),
                        path: "/fixture".into(),
                        continuous_read: false,
                        semantic: None,
                        containment_ms: None,
                        request: None,
                        response: None,
                    }],
                );
                let peer = |n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
                for (n, tries) in [(1, 4), (2, 2)] {
                    for _ in 0..tries {
                        engine.response(SystemIntegrity::Nominal, Some(0), peer(n), 403, false);
                    }
                }
                if install {
                    while let Ok(msg) = inbox.try_recv() {
                        if let Message::Signal(s) = msg
                            && let SignalKind::Access(w) = s.kind
                        {
                            let plan = policy.guard_plan(w, Basis::MultiSource).unwrap();
                            assert!(matches!(
                                engine.guard(s, plan).1,
                                Execution::GuardInstalled { .. }
                            ));
                        }
                    }
                }
                let barrier = Barrier::new(threads);
                let mut samples = thread::scope(|scope| {
                    let jobs: Vec<_> = (0..threads)
                        .map(|_| {
                            scope.spawn(|| {
                                let mut flows = [Flow::default(), Flow::default(), Flow::default()];
                                let mut latencies = Vec::with_capacity(192_000 / threads);
                                barrier.wait();
                                for i in 0..192_000 / threads {
                                    let n = i % 3;
                                    let now = Instant::now();
                                    let route = engine.route("GET", "/fixture");
                                    let decision =
                                        engine.admit_route(peer(1 + n as u8), &mut flows[n], route);
                                    latencies.push(now.elapsed().as_nanos() as u64);
                                    assert_eq!(decision.rejected, n == 0 || (install && n == 1));
                                }
                                latencies
                            })
                        })
                        .collect();
                    jobs.into_iter()
                        .flat_map(|job| job.join().unwrap())
                        .collect::<Vec<_>>()
                });
                let elapsed = engine.now();
                assert!(
                    elapsed < 1000,
                    "repeat on an idle host before the probe interval"
                );
                samples.sort_unstable();
                let stats = engine.guards()[0];
                assert_eq!(stats.reflex_rejected, 64_000);
                assert_eq!(stats.policy_rejected, if install { 64_000 } else { 0 });
                println!(
                    "guard-bench threads={threads} policy={install} n={} p50_ns={} p99_ns={} wall_ms={elapsed}",
                    samples.len(),
                    samples[samples.len() / 2 - 1],
                    samples[samples.len() * 99 / 100 - 1]
                );
            }
        }
    }

    struct SlowAgent {
        entered: blocking::SyncSender<()>,
        resume: blocking::Receiver<()>,
    }

    impl Agent for SlowAgent {
        fn assess(&mut self, _graph: &StateGraph, _event: Signal) -> Option<Recommendation> {
            let _ = self.entered.try_send(());
            let _ = self.resume.recv();
            None
        }
    }

    #[test]
    fn reflex_keeps_enforcing_with_a_stalled_agent_and_full_inbox() {
        let asset = AssetId(1);
        let graph = AssetGraph::new(
            vec![Asset {
                id: asset,
                kind: AssetKind::Service,
                name: "web".into(),
                critical: false,
            }],
            vec![],
        )
        .unwrap();
        let budget = Budget {
            per_second: 1,
            burst: 1,
        };
        let policy = Policy::compile(
            Rules {
                mode: Mode::Enforce,
                per_peer: budget,
                overflow: budget,
                agent_limit: None,
            },
            false,
        )
        .unwrap();
        let (send, receive) = mpsc::channel(1);
        let (propose, _actions) = mpsc::channel(1);
        let (entered, entered_rx) = blocking::sync_channel(1);
        let (resume_tx, resume) = blocking::channel();
        let engine = Arc::new(Engine::new(
            asset,
            policy,
            Reflex::new(policy, 1024).unwrap(),
            send,
            notice::Notices::new(Default::default()).unwrap(),
            vec![],
        ));
        let worker = spawn(
            Arc::downgrade(&engine),
            StateGraph::new(graph, 16).unwrap(),
            SlowAgent { entered, resume },
            receive,
            propose,
            None,
        )
        .unwrap();

        let peer = |number| IpAddr::V4(Ipv4Addr::new(192, 0, 2, number));
        assert!(!engine.admit(peer(1), &mut Flow::default()).rejected);
        assert!(engine.admit(peer(1), &mut Flow::default()).rejected);
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        engine.upstream(SystemIntegrity::Nominal);
        assert!(!engine.admit(peer(2), &mut Flow::default()).rejected);
        assert!(engine.admit(peer(2), &mut Flow::default()).rejected);
        assert_eq!(engine.metrics().dropped_messages, 1);
        drop(resume_tx);
        drop(engine);
        worker.join().unwrap();
    }
}
