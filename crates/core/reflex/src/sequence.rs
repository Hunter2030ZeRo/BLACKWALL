//! Per-route correlation of application decisions, independent of HTTP rate and IP.
use blackwall_event::Sequence;
use serde::Serialize;

const WINDOW: u64 = 300_000;
const INITIAL: u64 = 5_000;
const LIFETIME: u64 = 60_000;

/// Never store raw IDs. Shape is a weak hint for one bounded recheck, not authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Integer,
    Digits,
    Letters,
    Mixed,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    pub id: u64,
    pub shape: Shape,
}

#[derive(Clone, Copy)]
struct Grant {
    session: u64,
    target: u64,
    at: u64,
}

#[derive(Clone, Copy, Default)]
struct History {
    session: u64,
    first: u64,
    targets: [u64; 3],
    count: usize,
    incident: Option<Sequence>,
    common_shape: Option<Shape>,
    rechecked: bool,
    reviewing: bool,
    until: u64,
}

impl History {
    fn live(&self, now: u64) -> bool {
        self.incident
            .map_or(now.saturating_sub(self.first) <= WINDOW, |s| {
                now < s.expires_ms
            })
    }
}

#[derive(Default, Clone, Copy, Serialize)]
pub struct Stats {
    pub denied_decisions: u64,
    pub episodes: u64,
    pub recovered: u64,
    pub untracked: u64,
    pub initial_rejected: u64,
    pub review_rejected: u64,
    pub prior_grant_rechecks: u64,
    pub distinct_shape_rechecks: u64,
    pub extensions: u64,
    pub policy_rejected: u64,
}

#[derive(Default)]
pub struct Tracker {
    // Direct mapped, one most recent confirmed object per occupied slot.
    grants: Vec<Option<Grant>>,
    sets: Vec<[Option<History>; 4]>,
    pub stats: Stats,
}

impl Tracker {
    pub fn observe(
        &mut self,
        route: u8,
        session: u64,
        object: Object,
        granted: bool,
        now: u64,
        enforce: bool,
    ) -> Option<Sequence> {
        let target = object.id;
        if enforce {
            if self.grants.is_empty() && granted {
                self.grants.resize(256, None);
            }
            if let Some(slot) = self.grants.get_mut(session as usize % 256) {
                if granted {
                    *slot = Some(Grant {
                        session,
                        target,
                        at: now,
                    });
                } else if slot.is_some_and(|g| g.session == session && g.target == target) {
                    *slot = None;
                }
            }
        }
        if self.sets.is_empty() {
            if granted {
                return None;
            }
            self.sets.resize(64, [None; 4]);
        }
        let set = &mut self.sets[session as usize % 64];
        for slot in &mut *set {
            if slot.is_some_and(|h| !h.live(now)) {
                *slot = None;
            }
        }
        let index = set
            .iter()
            .position(|slot| slot.is_some_and(|h| h.session == session));
        if granted {
            if let Some(i) = index
                && set[i].is_some_and(|h| h.incident.is_none() || h.targets.contains(&target))
            {
                // Success on an unrelated object never clears a live incident.
                set[i] = None;
                self.stats.recovered += 1;
            }
            return None;
        }
        self.stats.denied_decisions += 1;
        let Some(i) = index.or_else(|| set.iter().position(Option::is_none)) else {
            self.stats.untracked += 1;
            return None;
        };
        let h = set[i].get_or_insert(History {
            session,
            first: now,
            ..Default::default()
        });
        if h.incident.is_some() || h.targets[..h.count].contains(&target) {
            return None;
        }
        if h.count == 0 {
            h.common_shape = Some(object.shape);
        } else if h.common_shape != Some(object.shape) {
            h.common_shape = None;
        }
        h.targets[h.count] = target;
        h.count += 1;
        if h.count < h.targets.len() {
            return None;
        }
        self.stats.episodes += 1;
        let incident = Sequence {
            route,
            episode: self.stats.episodes,
            distinct_denied_objects: h.count as u8,
            span_ms: now.saturating_sub(h.first),
            expires_ms: now.saturating_add(LIFETIME),
        };
        h.incident = Some(incident);
        if enforce {
            h.until = now.saturating_add(INITIAL);
        }
        Some(incident)
    }

    pub fn reject(&mut self, session: u64, object: Object, now: u64) -> bool {
        let Some(set) = self.sets.get_mut(session as usize % 64) else {
            return false;
        };
        for h in set.iter_mut().flatten() {
            let Some(s) = h.incident else {
                continue;
            };
            if h.session != session
                || now >= s.expires_ms
                || (!h.reviewing && now >= h.until)
                || h.targets.contains(&object.id)
            {
                continue;
            }
            if self
                .grants
                .get(session as usize % 256)
                .copied()
                .flatten()
                .is_some_and(|g| {
                    g.session == session
                        && g.target == object.id
                        && now.saturating_sub(g.at) <= WINDOW
                })
            {
                self.stats.prior_grant_rechecks += 1;
                return false;
            }
            // Reserve under the admission lock. Even parallel requests share one try.
            if !h.rechecked && h.common_shape.is_some_and(|v| v != object.shape) {
                h.rechecked = true;
                self.stats.distinct_shape_rechecks += 1;
                return false;
            }
            if now < s.expires_ms - LIFETIME + INITIAL {
                self.stats.initial_rejected += 1;
            } else if h.reviewing {
                self.stats.review_rejected += 1;
            } else {
                self.stats.policy_rejected += 1;
            }
            return true;
        }
        false
    }

    pub fn begin_review(&mut self, s: Sequence, now: u64) -> bool {
        if now >= s.expires_ms {
            return false;
        }
        if let Some(h) = self
            .sets
            .iter_mut()
            .flatten()
            .flatten()
            .find(|h| h.incident == Some(s) && h.until != 0 && h.until < s.expires_ms)
        {
            h.reviewing = true;
            return true;
        }
        false
    }

    pub fn finish_review(&mut self, s: Sequence) {
        if let Some(h) = self
            .sets
            .iter_mut()
            .flatten()
            .flatten()
            .find(|h| h.incident == Some(s))
        {
            h.reviewing = false;
        }
    }

    pub fn current(&self, s: Sequence, now: u64) -> bool {
        now < s.expires_ms
            && self
                .sets
                .iter()
                .flatten()
                .flatten()
                .any(|h| h.incident == Some(s))
    }

    pub fn extend(&mut self, s: Sequence, now: u64) -> bool {
        if now >= s.expires_ms {
            return false;
        }
        for h in self.sets.iter_mut().flatten().flatten() {
            if h.incident == Some(s) && h.reviewing {
                h.reviewing = false;
                h.until = s.expires_ms;
                self.stats.extensions += 1;
                return true;
            }
        }
        false
    }

    pub fn revoke(&mut self) {
        for h in self.sets.iter_mut().flatten().flatten() {
            if let Some(s) = h.incident {
                h.reviewing = false;
                h.until = h.until.min(s.expires_ms - LIFETIME + INITIAL);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn obj(id: u64) -> Object {
        Object {
            id,
            shape: Shape::Integer,
        }
    }

    fn incident(t: &mut Tracker) -> Sequence {
        t.observe(0, 1, obj(10), false, 10, true);
        t.observe(0, 1, obj(11), false, 20, true);
        t.observe(0, 1, obj(12), false, 30, true).unwrap()
    }

    #[test]
    fn pending_handoff_has_no_gap_and_respects_absolute_expiry() {
        let mut t = Tracker::default();
        let s = incident(&mut t);
        assert!(t.begin_review(s, 31));
        assert!(t.reject(1, obj(13), 5029));
        assert!(t.reject(1, obj(13), 5030));
        assert!(t.reject(1, obj(13), 16030));
        assert!(t.extend(s, 16030));
        t.finish_review(s);
        assert!(t.reject(1, obj(13), 16030));
        assert!(!t.reject(1, obj(13), s.expires_ms));
        assert_eq!(
            (
                t.stats.initial_rejected,
                t.stats.review_rejected,
                t.stats.policy_rejected
            ),
            (1, 2, 1)
        );
    }

    #[test]
    fn failed_review_or_reload_releases_only_pending_protection() {
        for revoke in [false, true] {
            let mut t = Tracker::default();
            let s = incident(&mut t);
            assert!(t.begin_review(s, 31));
            if revoke {
                t.revoke();
            } else {
                t.finish_review(s);
            }
            assert!(t.reject(1, obj(13), 32));
            assert!(!t.reject(1, obj(13), 5030));
            assert!(!t.extend(s, 5031));
        }
        let mut t = Tracker::default();
        let s = incident(&mut t);
        assert!(t.begin_review(s, 31));
        assert!(!t.reject(1, obj(13), s.expires_ms));
        assert!(!t.extend(s, s.expires_ms));
    }

    #[test]
    fn cached_grants_are_local_and_a_denial_removes_the_exception() {
        let mut t = Tracker::default();
        t.observe(0, 1, obj(4), true, 1, true);
        t.observe(0, 2, obj(5), true, 2, true);
        let s = incident(&mut t);
        assert!(t.begin_review(s, 31));
        assert!(!t.reject(1, obj(4), 10000));
        assert!(t.reject(1, obj(5), 10000));
        t.observe(0, 1, obj(4), false, 10001, true);
        assert!(t.reject(1, obj(4), 10002));
        assert!(t.current(s, 10003));
    }

    #[test]
    fn long_gaps_retries_and_recovery() {
        let mut t = Tracker::default();
        let deny = |t: &mut Tracker, target, at| t.observe(0, 1, obj(target), false, at, true);
        assert!(deny(&mut t, 1, 0).is_none());
        assert!(deny(&mut t, 2, 300_001).is_none());
        assert!(deny(&mut t, 2, 340_000).is_none());
        assert!(deny(&mut t, 3, 400_000).is_none());
        let s = deny(&mut t, 4, 500_000).unwrap();
        assert!(t.reject(1, obj(5), 501_000));
        assert!(!t.reject(2, obj(5), 501_000));
        assert!(!t.reject(1, obj(4), 501_000));
        assert!(!t.reject(1, obj(5), 505_000));
        assert!(t.begin_review(s, 509_000));
        assert!(t.extend(s, 510_000));
        assert!(t.reject(1, obj(5), 511_000));
        t.revoke();
        assert!(!t.reject(1, obj(5), 511_000));
        t.observe(0, 1, obj(4), true, 512_000, true);
        assert!(!t.extend(s, 513_000));
    }
}
