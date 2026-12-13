//! One tracker per ordered, single-use workflow. Only paired application
//! decisions can establish completed steps. The service owns idempotency.
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_STEPS: usize = 8;
const SETS: usize = 64;
const WAYS: usize = 4;
const LIFETIME: u64 = 300_000;
const WINDOW: u64 = 60_000;
// Generation is unique across tracker replacements as well as recycled slots.
// Allocate only on insertion, never on lookups or completion.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// All identifiers and the canonical input fingerprint are process-local hashes.
#[derive(Clone, Copy)]
pub struct Request {
    pub session: u64,
    pub object: u64,
    pub step: u8,
    pub key: u64,
    pub payload: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    Duplicate,
    Conflict,
    OutOfOrder,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Review {
    pub episode: u64,
    pub duplicates: u32,
    pub conflicts: u32,
    pub out_of_order: u32,
    /// Exact retries between the first and third violation.
    pub retries: u32,
}

#[derive(Default, Clone, Copy, Serialize)]
pub struct Stats {
    pub forwarded: u64,
    pub rejected: u64,
    pub duplicates: u64,
    pub conflicts: u64,
    pub out_of_order: u64,
    pub retries: u64,
    pub concurrent: u64,
    pub completed: u64,
    pub replays: u64,
    pub denied: u64,
    pub unconfirmed: u64,
    pub invalidated: u64,
    pub episodes: u64,
    pub untracked: u64,
    pub review_untracked: u64,
}

#[derive(Default)]
pub struct Admission {
    pub receipt: Option<Receipt>,
    pub violation: Option<Violation>,
    pub review: Option<Review>,
}

/// A single-use ticket. A late reply cannot populate a recycled slot.
pub struct Receipt {
    request: Request,
    slot: usize,
    generation: u64,
    contradicted: bool,
}

#[derive(Clone, Copy)]
struct Entry {
    session: u64,
    object: u64,
    generation: u64,
    until: u64,
    pending: u64,
    steps: [Option<(u64, u64)>; MAX_STEPS],
}

impl Entry {
    // A grant for a later step establishes only that step. Earlier requests
    // with no receipt could be retries after a restart or a parallel change.
    fn classify(&self, request: Request) -> Result<bool, Violation> {
        let step = usize::from(request.step);
        if self.steps[step] == Some((request.key, request.payload)) {
            return Ok(true);
        }
        if self
            .steps
            .iter()
            .flatten()
            .any(|&(key, _)| key == request.key)
        {
            return Err(Violation::Conflict);
        }
        if self.steps[step].is_some() {
            return Err(Violation::Duplicate);
        }
        if self.pending == 0
            && let Some(last) = self.steps.iter().rposition(Option::is_some)
            && step > last + 1
        {
            return Err(Violation::OutOfOrder);
        }
        Ok(false)
    }
}

#[derive(Clone, Copy)]
struct Hit {
    at: u64,
    kind: Violation,
    retries: u32,
}

#[derive(Clone, Copy)]
struct History {
    session: u64,
    until: u64,
    // Empty during the cooldown following a review.
    hits: [Option<Hit>; 2],
}

#[derive(Default)]
pub struct Tracker {
    entries: Vec<[Option<Entry>; WAYS]>,
    histories: Vec<[Option<History>; WAYS]>,
    pub stats: Stats,
}

fn bucket(request: Request) -> usize {
    (request.session ^ request.object) as usize % SETS
}

impl Tracker {
    pub fn admit(&mut self, request: Request, now: u64, enforce: bool) -> Admission {
        if usize::from(request.step) >= MAX_STEPS {
            return self.untracked();
        }
        if self.entries.is_empty() {
            self.entries.resize(SETS, [None; WAYS]);
        }
        let set = &mut self.entries[bucket(request)];
        let Some(slot) = set
            .iter()
            .position(|cell| {
                cell.as_ref().is_some_and(|e| {
                    e.session == request.session && e.object == request.object && now < e.until
                })
            })
            .or_else(|| {
                set.iter()
                    .position(|cell| cell.as_ref().is_none_or(|e| now >= e.until))
            })
        else {
            return self.untracked();
        };
        let cell = &mut set[slot];
        if cell.as_ref().is_some_and(|e| now >= e.until) {
            *cell = None;
        }
        let entry = cell.get_or_insert_with(|| Entry {
            session: request.session,
            object: request.object,
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            until: now.saturating_add(LIFETIME),
            pending: 0,
            steps: [None; MAX_STEPS],
        });
        let result = entry.classify(request);
        let violation = result.err();
        let receipt = if enforce && violation.is_some() {
            self.stats.rejected += 1;
            None
        } else {
            self.stats.forwarded += 1;
            self.stats.concurrent += u64::from(entry.pending > 0);
            entry.pending += 1;
            Some(Receipt {
                request,
                slot,
                generation: entry.generation,
                contradicted: violation.is_some(),
            })
        };
        let review = match result {
            Ok(false) => None,
            Ok(true) => {
                self.stats.retries += 1;
                self.note(request.session, now, None)
            }
            Err(kind) => {
                match kind {
                    Violation::Duplicate => self.stats.duplicates += 1,
                    Violation::Conflict => self.stats.conflicts += 1,
                    Violation::OutOfOrder => self.stats.out_of_order += 1,
                }
                self.note(request.session, now, Some(kind))
            }
        };
        Admission {
            receipt,
            violation,
            review,
        }
    }

    fn untracked(&mut self) -> Admission {
        self.stats.forwarded += 1;
        self.stats.untracked += 1;
        Admission::default()
    }

    /// None includes a cancelled or unpaired response. Its possible effects
    /// are unknown, so stop inferring future step order from the old record.
    pub fn complete(&mut self, receipt: Receipt, granted: Option<bool>, now: u64) {
        let request = receipt.request;
        let Some(set) = self.entries.get_mut(bucket(request)) else {
            self.stats.unconfirmed += 1;
            return;
        };
        let cell = &mut set[receipt.slot];
        let Some(entry) = cell
            .as_mut()
            .filter(|e| e.generation == receipt.generation && now < e.until)
        else {
            self.stats.unconfirmed += 1;
            return;
        };
        match granted {
            None => {
                self.stats.unconfirmed += 1;
                *cell = None;
                return;
            }
            Some(false) => self.stats.denied += 1,
            // Keep this ticket pending until after classification: successful
            // concurrent responses may arrive in a different order.
            Some(true) => match entry.classify(request) {
                Ok(true) if !receipt.contradicted => self.stats.replays += 1,
                Ok(false) if !receipt.contradicted => {
                    entry.steps[usize::from(request.step)] = Some((request.key, request.payload));
                    self.stats.completed += 1;
                }
                _ => {
                    // Observe mode or two incompatible grants invalidate the
                    // local picture. Never choose a winner by arrival order.
                    self.stats.invalidated += 1;
                    *cell = None;
                    return;
                }
            },
        }
        entry.pending -= 1;
        if entry.pending == 0 && entry.steps.iter().all(Option::is_none) {
            *cell = None;
        }
    }

    /// Retain two timed witnesses per credential, across objects in this flow.
    /// A third within the window emits counts only, then starts a cooldown.
    fn note(&mut self, session: u64, now: u64, kind: Option<Violation>) -> Option<Review> {
        if self.histories.is_empty() {
            kind?;
            self.histories.resize(SETS, [None; WAYS]);
        }
        let set = &mut self.histories[session as usize % SETS];
        let active = set
            .iter_mut()
            .flatten()
            .find(|h| h.session == session && now < h.until);
        let Some(kind) = kind else {
            for hit in active?.hits.iter_mut().flatten() {
                hit.retries = hit.retries.saturating_add(1);
            }
            return None;
        };
        let next = Hit {
            at: now,
            kind,
            retries: 0,
        };
        let until = now.saturating_add(WINDOW);
        let Some(history) = active else {
            if let Some(cell) = set.iter_mut().find(|c| c.is_none_or(|h| now >= h.until)) {
                *cell = Some(History {
                    session,
                    until,
                    hits: [Some(next), None],
                });
            } else {
                self.stats.review_untracked += 1;
            }
            return None;
        };
        let first = history.hits[0]?;
        history.until = until;
        let Some(second) = history.hits[1] else {
            history.hits[1] = Some(next);
            return None;
        };
        if now.saturating_sub(first.at) >= WINDOW {
            history.hits = [Some(second), Some(next)];
            return None;
        }
        history.hits = [None; 2];
        self.stats.episodes += 1;
        let mut review = Review {
            episode: self.stats.episodes,
            retries: first.retries,
            ..Default::default()
        };
        for hit in [first, second, next] {
            match hit.kind {
                Violation::Duplicate => review.duplicates += 1,
                Violation::Conflict => review.conflicts += 1,
                Violation::OutOfOrder => review.out_of_order += 1,
            }
        }
        Some(review)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Violation::*;

    fn req(step: u8) -> Request {
        Request {
            session: 1,
            object: 2,
            step,
            key: u64::from(step),
            payload: 4,
        }
    }

    fn accept(t: &mut Tracker, request: Request, now: u64) {
        let ticket = t.admit(request, now, true).receipt.expect("forwarded");
        t.complete(ticket, Some(true), now);
    }

    #[test]
    fn retry_uses_the_original_step_and_never_repeats_a_transition() {
        let mut t = Tracker::default();
        accept(&mut t, req(0), 0);
        let duplicate = Request { key: 9, ..req(0) };
        assert_eq!(t.admit(duplicate, 1, true).violation, Some(Duplicate));
        assert_eq!(
            t.admit(
                Request {
                    payload: 7,
                    ..req(0)
                },
                2,
                true
            )
            .violation,
            Some(Conflict)
        );
        assert_eq!(
            t.admit(Request { key: 0, ..req(1) }, 3, true).violation,
            Some(Conflict)
        );
        assert_eq!(t.admit(req(2), 4, true).violation, Some(OutOfOrder));
        accept(&mut t, req(1), 5);
        accept(&mut t, req(2), 6);
        accept(&mut t, req(0), 7);
        assert_eq!(t.admit(duplicate, 8, true).violation, Some(Duplicate));
        assert_eq!(
            (t.stats.completed, t.stats.replays, t.stats.retries),
            (3, 1, 1)
        );
        assert_eq!((t.stats.forwarded, t.stats.rejected), (4, 5));
    }

    #[test]
    fn missing_or_denied_history_cannot_justify_a_local_block() {
        let mut t = Tracker::default();
        let first = t.admit(req(0), 0, true).receipt.unwrap();
        t.complete(first, Some(false), 1);
        accept(&mut t, req(2), 2);
        // Success at step 2 is not evidence about the key used for step 0.
        accept(&mut t, req(0), 3);
        let uncertain = t.admit(req(1), 4, true).receipt.unwrap();
        t.complete(uncertain, None, 5);
        accept(&mut t, Request { key: 8, ..req(2) }, 6);
        assert_eq!(
            (t.stats.denied, t.stats.unconfirmed, t.stats.rejected),
            (1, 1, 0)
        );
    }

    #[test]
    fn concurrent_arrival_order_never_overwrites_or_rolls_back_a_grant() {
        let mut t = Tracker::default();
        accept(&mut t, req(0), 0);
        let next = t.admit(req(1), 1, true).receipt.unwrap();
        let concurrent = t.admit(req(2), 2, true).receipt.unwrap();
        t.complete(concurrent, Some(true), 3);
        t.complete(next, Some(true), 4);
        accept(&mut t, req(3), 5);
        let earlier = t.admit(req(4), 6, true).receipt.unwrap();
        let different = Request { key: 13, ..req(4) };
        accept(&mut t, different, 7);
        t.complete(earlier, Some(true), 8);
        assert_eq!((t.stats.concurrent, t.stats.invalidated), (2, 1));
        accept(&mut t, req(4), 9);
        assert_eq!(t.stats.rejected, 0);
    }

    #[test]
    fn expiry_cancellation_and_cold_start_isolate_old_receipts() {
        let mut t = Tracker::default();
        let stale = t.admit(req(0), 0, true).receipt.unwrap();
        accept(&mut t, Request { key: 9, ..req(0) }, LIFETIME);
        t.complete(stale, Some(true), LIFETIME + 1);
        assert_eq!(
            t.admit(req(0), LIFETIME + 2, true).violation,
            Some(Duplicate)
        );
        let ticket = t.admit(req(1), LIFETIME + 3, true).receipt.unwrap();
        let other = t.admit(req(2), LIFETIME + 3, true).receipt.unwrap();
        t.complete(ticket, None, LIFETIME + 4);
        t.complete(other, Some(true), LIFETIME + 5);
        accept(&mut t, Request { key: 10, ..req(2) }, LIFETIME + 6);
        assert_eq!(t.stats.unconfirmed, 3);
        accept(&mut Tracker::default(), req(2), 0);
    }

    #[test]
    fn a_replaced_tracker_cannot_complete_an_old_ticket() {
        let mut old = Tracker::default();
        let first = old.admit(req(0), 0, true).receipt.unwrap();
        let second = old.admit(req(1), 1, true).receipt.unwrap();
        let mut current = Tracker::default();
        current.complete(first, Some(true), 2);
        accept(&mut current, req(0), 3);
        current.complete(second, Some(true), 4);
        assert_eq!(current.stats.unconfirmed, 2);
        assert_eq!(current.admit(req(2), 5, true).violation, Some(OutOfOrder));
    }

    #[test]
    fn observation_never_blocks_and_conflicting_service_evidence_resets_inference() {
        let mut t = Tracker::default();
        accept(&mut t, req(0), 0);
        let advisory = t.admit(req(2), 1, false);
        assert_eq!(advisory.violation, Some(OutOfOrder));
        t.complete(advisory.receipt.unwrap(), Some(true), 2);
        accept(&mut t, Request { key: 7, ..req(0) }, 3);
        assert_eq!(
            (t.stats.invalidated, t.stats.rejected, t.stats.forwarded),
            (1, 0, 3)
        );
    }

    #[test]
    fn three_violations_join_across_objects_but_not_across_credentials() {
        let mut t = Tracker::default();
        let other = Request {
            object: 3,
            ..req(0)
        };
        let peer = Request {
            session: 3,
            ..req(0)
        };
        for first in [req(0), other, peer] {
            accept(&mut t, first, 0);
        }
        let changed = Request { key: 9, ..req(0) };
        assert!(t.admit(changed, 1, true).review.is_none());
        assert!(
            t.admit(Request { key: 9, ..peer }, 2, true)
                .review
                .is_none()
        );
        assert!(
            t.admit(
                Request {
                    payload: 7,
                    ..other
                },
                3,
                true
            )
            .review
            .is_none()
        );
        accept(&mut t, other, 4);
        let review = t.admit(req(2), 5, true).review.unwrap();
        assert_eq!((review.episode, review.retries), (1, 1));
        assert_eq!(
            (review.duplicates, review.conflicts, review.out_of_order),
            (1, 1, 1)
        );
        for i in 0..4 {
            assert!(t.admit(changed, WINDOW + i, true).review.is_none());
        }
        // Drop a single expired witness while retaining the other two.
        for now in [WINDOW + 5, WINDOW + 6, WINDOW * 2 + 5] {
            assert!(t.admit(changed, now, true).review.is_none());
        }
        assert_eq!(
            t.admit(changed, WINDOW * 2 + 5, true)
                .review
                .unwrap()
                .episode,
            2
        );
    }

    #[test]
    fn full_sets_are_bounded_and_never_displace_live_evidence() {
        let mut t = Tracker::default();
        let collision = |i: usize| Request {
            object: 2 + (i * SETS) as u64,
            ..req(0)
        };
        for i in 0..WAYS {
            accept(&mut t, collision(i), 0);
        }
        let full = t.admit(collision(WAYS), 1, true);
        assert!(full.violation.is_none() && full.receipt.is_none());
        assert_eq!(t.stats.untracked, 1);
        assert_eq!(t.admit(req(2), 2, true).violation, Some(OutOfOrder));
        accept(&mut t, collision(WAYS), LIFETIME);
        assert_eq!(t.entries.len(), SETS);
    }
}
