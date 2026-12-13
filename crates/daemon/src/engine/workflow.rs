//! Reservations cover the upstream request and paired response inspection.
//! Dropping the future on cancellation releases capacity without inventing a verdict.
use super::{Engine, Message};
use crate::semantic::Workflow;
use blackwall_event::{Signal, SignalKind, WorkflowWindow};
use blackwall_reflex::workflow::{Receipt, Request, Stats, Tracker};
use serde::Serialize;
use std::sync::Mutex;

#[derive(Default, Clone, Copy, Serialize)]
pub(super) struct Limit {
    in_flight: u32,
    peak: u32,
    busy: u64,
    rejected: u64,
}

#[derive(Default)]
pub(super) struct State {
    flows: Vec<Tracker>,
    limits: Vec<Limit>,
}

impl State {
    pub(super) fn new(routes: &[crate::config::AccessRoute]) -> Mutex<Self> {
        let count = routes
            .iter()
            .filter_map(|r| r.semantic.as_ref()?.workflow.as_ref())
            .map(|w| w.flow as usize + 1)
            .max()
            .unwrap_or(0);
        Mutex::new(Self {
            flows: (0..count).map(|_| Tracker::default()).collect(),
            limits: vec![Limit::default(); if count == 0 { 0 } else { routes.len() }],
        })
    }
}

pub(crate) enum Rejection {
    Busy,
    Conflict,
}

pub(crate) struct Reservation<'a> {
    engine: &'a Engine,
    route: u8,
    flow: u8,
    receipt: Option<Receipt>,
    pub(crate) granted: Option<bool>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut state = self.engine.workflows.lock().expect("workflow lock");
        state.limits[self.route as usize].in_flight -= 1;
        if let Some(receipt) = self.receipt.take() {
            state.flows[self.flow as usize].complete(receipt, self.granted, self.engine.now());
        }
    }
}

impl Engine {
    pub(super) fn workflow_snapshot(&self) -> (Vec<Stats>, Vec<Limit>) {
        let state = self.workflows.lock().expect("workflow lock");
        (
            state.flows.iter().map(|t| t.stats).collect(),
            state.limits.clone(),
        )
    }

    pub(crate) fn begin_workflow(
        &self,
        route: u8,
        spec: &Workflow,
        request: Option<Request>,
    ) -> Result<Reservation<'_>, Rejection> {
        let enforcing = self.policy.reject_excess();
        let mut state = self.workflows.lock().expect("workflow lock");
        let now = self.now();
        let limit = &mut state.limits[route as usize];
        if limit.in_flight >= spec.max_in_flight {
            limit.busy += 1;
            if enforcing {
                limit.rejected += 1;
                return Err(Rejection::Busy);
            }
        }
        let mut receipt = None;
        if let Some(request) = request {
            let admission = state.flows[spec.flow as usize].admit(request, now, enforcing);
            if let Some(w) = admission.review {
                self.emit(Message::Signal(Signal {
                    asset: self.asset,
                    at_ms: now,
                    kind: SignalKind::Workflow(WorkflowWindow {
                        route,
                        flow: spec.flow,
                        step: spec.step,
                        enforcing,
                        episode: w.episode,
                        duplicates: w.duplicates,
                        conflicts: w.conflicts,
                        out_of_order: w.out_of_order,
                        retries: w.retries,
                    }),
                }));
            }
            if enforcing && admission.violation.is_some() {
                return Err(Rejection::Conflict);
            }
            receipt = admission.receipt;
        }
        let limit = &mut state.limits[route as usize];
        limit.in_flight += 1;
        limit.peak = limit.peak.max(limit.in_flight);
        Ok(Reservation {
            engine: self,
            route,
            flow: spec.flow,
            receipt,
            granted: None,
        })
    }
}
