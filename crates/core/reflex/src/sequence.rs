//! Per-route correlation of application decisions, independent of HTTP rate and IP.
mod grants;

use blackwall_event::{Operation, Sequence, SessionEffect};
use serde::Serialize;

const WINDOW: u64 = 300_000;
const INITIAL: u64 = 5_000;
const LIFETIME: u64 = 60_000;
const LOG_SIZE: usize = 128;

/// Never store raw IDs. Shape and family are hints for upstream rechecks only.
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
    pub family: Option<u64>,
}

#[derive(Clone, Copy)]
struct Denial {
    object: Object,
    at: u64,
    grants_since: u32,
    separate: bool,
}

#[derive(Clone, Copy, Default)]
struct History {
    session: u64,
    denied: [Option<Denial>; 3],
    incident: Option<Sequence>,
    observed: Option<Sequence>,
    rechecked: bool,
    reviewing: bool,
    until: u64,
    scope: bool,
    pending: Option<u64>,
    next_check: u64,
    // Only a fourth denial in the same structured group can start this clock.
    family_until: u64,
    conflicting: bool,
}

impl History {
    fn active(&self, now: u64) -> bool {
        self.incident.is_some_and(|s| now < s.expires_ms) && (self.reviewing || now < self.until)
    }

    // A partial sequence rolls forward by object. Once opened, freeze its
    // three witnesses until an exact recovery or the fixed episode deadline.
    fn retain(&mut self, now: u64) -> bool {
        if let Some(s) = self.incident {
            return now < s.expires_ms;
        }
        for slot in &mut self.denied {
            if slot.is_some_and(|d| now.saturating_sub(d.at) > WINDOW) {
                *slot = None;
            }
        }
        self.denied.iter().any(Option::is_some)
    }

    fn same_family(&self, object: Object) -> bool {
        self.incident.is_some_and(|s| s.common_family)
            && self.denied[0].is_some_and(|d| d.object.family == object.family)
    }

    fn other_family(&self, object: Object) -> bool {
        self.incident.is_some_and(|s| s.common_family)
            && object.family.is_some()
            && self.denied[0].is_some_and(|d| d.object.family != object.family)
    }

    fn has(&self, object: Object) -> bool {
        self.denied
            .iter()
            .flatten()
            .any(|d| d.object.id == object.id)
    }
}

#[derive(Default, Clone, Copy, Serialize)]
pub struct Stats {
    pub denied_decisions: u64,
    pub episodes: u64,
    pub mixed_episodes: u64,
    pub scoped_episodes: u64,
    pub recovered: u64,
    pub untracked: u64,
    pub initial_rejected: u64,
    pub review_rejected: u64,
    pub prior_grant_rechecks: u64,
    pub distinct_shape_rechecks: u64,
    pub scope_rechecks: u64,
    pub scope_granted: u64,
    pub scope_denied: u64,
    pub scope_revoked: u64,
    pub effect_reviews: u64,
    pub narrowed: u64,
    pub extensions: u64,
    pub policy_rejected: u64,
}

/// Bounded audit data, never a source of authority. The planned end is clipped
/// on recovery, review failure or revocation, including when the route goes idle.
#[derive(Clone, Copy, Serialize)]
pub struct Impact {
    pub episode: u64,
    pub opened_ms: u64,
    pub review_ms: Option<u64>,
    pub installed_ms: Option<u64>,
    pub narrowed_ms: Option<u64>,
    pub scope_revoked_ms: Option<u64>,
    pub until_ms: u64,
    pub initial_rejected: u32,
    pub review_rejected: u32,
    pub policy_rejected: u32,
    pub scoped: bool,
    pub effect: SessionEffect,
}

#[derive(Default)]
pub struct Tracker {
    operation: Operation,
    grants: grants::Grants,
    sets: Vec<[Option<History>; 4]>,
    impacts: Vec<Impact>,
    pub stats: Stats,
}

// Only an actual admission under a live guard gets an episode receipt. A
// response already in flight when protection starts cannot justify narrowing.
pub enum Admission {
    Forward(Option<Sequence>),
    Reject(Sequence),
}

fn index(episode: u64) -> usize {
    episode.wrapping_sub(1) as usize % LOG_SIZE
}

fn impact(log: &mut [Impact], s: Sequence) -> Option<&mut Impact> {
    log.get_mut(index(s.episode))
        .filter(|a| a.episode == s.episode)
}

impl Tracker {
    pub fn new(operation: Operation) -> Self {
        Self {
            operation,
            ..Self::default()
        }
    }

    pub fn impact(&self, episode: u64) -> Option<Impact> {
        self.impacts
            .get(index(episode))
            .copied()
            .filter(|a| a.episode == episode)
    }

    pub fn previous_effect(&self, episode: u64) -> Option<SessionEffect> {
        self.impacts
            .iter()
            .filter(|a| a.episode < episode && a.installed_ms.is_some())
            .max_by_key(|a| a.episode)
            .map(|a| a.effect)
    }

    pub fn observe(
        &mut self,
        route: u8,
        session: u64,
        object: Object,
        granted: bool,
        now: u64,
        enforce: bool,
    ) -> Option<Sequence> {
        if enforce {
            self.grants.update(session, object.id, granted, now);
        }
        if self.sets.is_empty() {
            if granted {
                return None;
            }
            self.sets.resize(64, [None; 4]);
        }
        let set = &mut self.sets[session as usize % 64];
        for slot in &mut *set {
            if slot.as_mut().is_some_and(|h| !h.retain(now)) {
                *slot = None;
            }
        }
        let existing = set
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|h| h.session == session));
        if granted {
            let i = existing?;
            let h = set[i].as_mut()?;
            if let Some(s) = h.incident {
                if h.has(object) {
                    if let Some(a) = impact(&mut self.impacts, s) {
                        a.until_ms = a.until_ms.min(now);
                    }
                    set[i] = None;
                    self.stats.recovered += 1;
                }
                return None;
            }
            for slot in &mut h.denied {
                if let Some(d) = slot {
                    if d.object.id == object.id {
                        *slot = None;
                        self.stats.recovered += 1;
                    } else {
                        d.grants_since = d.grants_since.saturating_add(1);
                        d.separate &= object.family.is_some() && object.family != d.object.family;
                    }
                }
            }
            return None;
        }
        self.stats.denied_decisions += 1;
        let Some(i) = existing.or_else(|| set.iter().position(Option::is_none)) else {
            self.stats.untracked += 1;
            return None;
        };
        let h = set[i].get_or_insert(History {
            session,
            ..Default::default()
        });
        if h.incident.is_some() {
            return None;
        }
        // A retry refreshes that object only. It cannot supply two votes.
        let pos = h
            .denied
            .iter()
            .position(|d| d.is_some_and(|v| v.object.id == object.id))
            .or_else(|| h.denied.iter().position(Option::is_none))?;
        h.denied[pos] = Some(Denial {
            object,
            at: now,
            grants_since: 0,
            separate: true,
        });
        let [Some(a), Some(b), Some(c)] = h.denied else {
            return None;
        };
        let all = [a, b, c];
        let first = all.iter().map(|d| d.at).min()?;
        let intervening_grants = all.iter().map(|d| d.grants_since).max()?;
        let common_family =
            object.family.is_some() && all.iter().all(|d| d.object.family == object.family);
        let mixed = intervening_grants > 0;
        let scoped = match self.operation {
            Operation::Read => true,
            Operation::Write => false,
            Operation::Legacy => mixed && common_family && all.iter().all(|d| d.separate),
        };
        if mixed && !scoped {
            // Do not let an advisory episode hide a subsequent cluster. Keep
            // every distinct denial since the latest grant for that evidence.
            for slot in &mut h.denied {
                if slot.is_some_and(|d| d.grants_since > 0) {
                    *slot = None;
                }
            }
            if h.observed.is_some_and(|s| now < s.expires_ms) {
                return None;
            }
        }
        self.stats.episodes += 1;
        self.stats.mixed_episodes += u64::from(mixed);
        self.stats.scoped_episodes += u64::from(scoped);
        let incident = Sequence {
            route,
            episode: self.stats.episodes,
            distinct_denied_objects: 3,
            operation: self.operation,
            intervening_grants,
            common_family,
            scoped,
            span_ms: now.saturating_sub(first),
            expires_ms: now.saturating_add(LIFETIME),
        };
        if mixed && !scoped {
            h.observed = Some(incident);
        } else {
            h.observed = None;
            h.incident = Some(incident);
        }
        h.scope = scoped;
        // Mixed evidence alone must not authorize a blanket guard.
        if enforce && (!mixed || scoped) {
            h.until = now.saturating_add(INITIAL);
        }
        let record = Impact {
            episode: incident.episode,
            opened_ms: now,
            review_ms: None,
            installed_ms: None,
            narrowed_ms: None,
            scope_revoked_ms: None,
            until_ms: h.until,
            initial_rejected: 0,
            review_rejected: 0,
            policy_rejected: 0,
            scoped,
            effect: SessionEffect::default(),
        };
        if self.impacts.is_empty() {
            self.impacts.reserve_exact(LOG_SIZE);
        }
        if self.impacts.len() < LOG_SIZE {
            self.impacts.push(record);
        } else {
            self.impacts[index(incident.episode)] = record;
        }
        Some(incident)
    }

    pub fn admit(&mut self, session: u64, object: Object, now: u64) -> Admission {
        let Some(h) = self.sets.get_mut(session as usize % 64).and_then(|set| {
            set.iter_mut()
                .flatten()
                .find(|h| h.session == session && h.active(now))
        }) else {
            return Admission::Forward(None);
        };
        let s = h.incident.expect("active episode");
        if h.has(object) {
            return Admission::Forward(Some(s));
        }
        if self.grants.contains(session, object.id, now) {
            self.stats.prior_grant_rechecks += 1;
            return Admission::Forward(Some(s));
        }
        // Reserve before forwarding. A missing/invalid response leaves the
        // slot occupied. A fresh denial cannot transfer a hold to another group.
        let recheck = match s.operation {
            Operation::Read => now >= h.family_until || !h.same_family(object),
            Operation::Write => false,
            Operation::Legacy => h.scope && !h.conflicting && h.other_family(object),
        };
        if recheck && h.pending.is_none() && now >= h.next_check {
            h.pending = Some(object.id);
            h.next_check = now.saturating_add(1000);
            self.stats.scope_rechecks += 1;
            return Admission::Forward(Some(s));
        }
        let shape = h.denied[0].expect("active evidence").object.shape;
        if s.operation == Operation::Legacy
            && !h.rechecked
            && shape != object.shape
            && h.denied.iter().flatten().all(|d| d.object.shape == shape)
        {
            h.rechecked = true;
            self.stats.distinct_shape_rechecks += 1;
            return Admission::Forward(Some(s));
        }

        let record = impact(&mut self.impacts, s);
        let (counter, stage) = if now < s.expires_ms - LIFETIME + INITIAL {
            (
                &mut self.stats.initial_rejected,
                record.map(|a| (&mut a.initial_rejected, &mut a.effect)),
            )
        } else if h.reviewing {
            (
                &mut self.stats.review_rejected,
                record.map(|a| (&mut a.review_rejected, &mut a.effect)),
            )
        } else {
            (
                &mut self.stats.policy_rejected,
                record.map(|a| (&mut a.policy_rejected, &mut a.effect)),
            )
        };
        *counter += 1;
        if let Some((count, effect)) = stage {
            *count = count.saturating_add(1);
            effect.blocked = effect.blocked.saturating_add(1);
        }
        Admission::Reject(s)
    }

    #[cfg(test)]
    fn reject(&mut self, session: u64, object: Object, now: u64) -> bool {
        matches!(self.admit(session, object, now), Admission::Reject(_))
    }

    /// Run the controller's bounded, local impact check under the admission
    /// lock. It can only reduce the live guard. It cannot change its deadline.
    pub fn feedback(
        &mut self,
        session: u64,
        s: Sequence,
        now: u64,
        response: Option<(Object, bool)>,
        should_narrow: fn(Sequence, SessionEffect) -> bool,
    ) {
        let Some(h) = self.sets.get_mut(session as usize % 64).and_then(|set| {
            set.iter_mut()
                .flatten()
                .find(|h| h.session == session && h.incident == Some(s) && h.active(now))
        }) else {
            return;
        };
        let mut record = impact(&mut self.impacts, s);
        if let Some((object, granted)) = response {
            if h.pending == Some(object.id) {
                h.pending = None;
                if granted {
                    self.stats.scope_granted += 1;
                } else {
                    self.stats.scope_denied += 1;
                    if s.operation == Operation::Read && h.same_family(object) {
                        h.family_until = now.saturating_add(15_000);
                    }
                }
            }
            if !granted && !h.has(object) {
                if s.operation == Operation::Legacy && h.scope && !h.conflicting {
                    // Never extend a broader policy on an earlier, scoped vote.
                    h.reviewing = false;
                    h.until = h.until.min(s.expires_ms - LIFETIME + INITIAL);
                    self.stats.scope_revoked += 1;
                    if let Some(a) = &mut record {
                        a.scope_revoked_ms = Some(now);
                        a.until_ms = a.until_ms.min(h.until.max(now));
                    }
                }
                h.conflicting = s.operation == Operation::Legacy;
                if let Some(a) = &mut record {
                    a.effect.other_denials = a.effect.other_denials.saturating_add(1);
                }
            } else if granted
                && (s.operation == Operation::Read || h.other_family(object))
                && let Some(a) = &mut record
            {
                a.effect.other_grants = a.effect.other_grants.saturating_add(1);
            }
        }
        if let Some(a) = record
            && (h.reviewing || a.installed_ms.is_some())
        {
            self.stats.effect_reviews += 1;
            if s.operation == Operation::Legacy
                && !h.scope
                && !h.conflicting
                && s.common_family
                && should_narrow(s, a.effect)
            {
                h.scope = true;
                a.effect.narrowed = true;
                a.narrowed_ms = Some(now);
                self.stats.narrowed += 1;
            }
        }
    }

    fn find(&mut self, s: Sequence) -> Option<&mut History> {
        self.sets
            .iter_mut()
            .flatten()
            .flatten()
            .find(|h| h.incident == Some(s))
    }

    pub fn begin_review(&mut self, s: Sequence, now: u64) -> bool {
        if now >= s.expires_ms {
            return false;
        }
        if let Some(h) = self.find(s)
            && !(h.scope && h.conflicting)
            && h.until != 0
            && h.until < s.expires_ms
        {
            h.reviewing = true;
            if let Some(a) = impact(&mut self.impacts, s) {
                a.review_ms.get_or_insert(now);
                a.until_ms = s.expires_ms;
            }
            return true;
        }
        false
    }

    pub fn finish_review(&mut self, s: Sequence, now: u64) {
        if let Some(h) = self.find(s)
            && h.reviewing
        {
            h.reviewing = false;
            let end = h.until.max(now).min(s.expires_ms);
            if let Some(a) = impact(&mut self.impacts, s) {
                a.until_ms = end;
            }
        }
    }

    pub fn current(&self, s: Sequence, now: u64) -> bool {
        now < s.expires_ms
            && self
                .sets
                .iter()
                .flatten()
                .flatten()
                .any(|h| h.incident == Some(s) || h.observed == Some(s))
    }

    pub fn extend(&mut self, s: Sequence, now: u64) -> bool {
        if now < s.expires_ms
            && let Some(h) = self.find(s)
            && h.reviewing
        {
            h.reviewing = false;
            h.until = s.expires_ms;
            self.stats.extensions += 1;
            if let Some(a) = impact(&mut self.impacts, s) {
                a.installed_ms = Some(now);
            }
            return true;
        }
        false
    }

    pub fn revoke(&mut self, now: u64) {
        for h in self.sets.iter_mut().flatten().flatten() {
            if let Some(s) = h.incident {
                h.reviewing = false;
                h.until = h.until.min(s.expires_ms - LIFETIME + INITIAL);
                if let Some(a) = impact(&mut self.impacts, s) {
                    a.until_ms = a.until_ms.min(h.until.max(now));
                }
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
            family: None,
        }
    }

    fn incident(t: &mut Tracker) -> Sequence {
        t.observe(0, 1, obj(10), false, 10, true);
        t.observe(0, 1, obj(11), false, 20, true);
        t.observe(0, 1, obj(12), false, 30, true).unwrap()
    }

    #[test]
    fn bounded_reads_need_a_live_verdict_and_do_not_assume_names_are_permissions() {
        let mut t = Tracker::new(Operation::Read);
        let s = incident(&mut t);
        assert!(s.scoped && !s.common_family);
        assert!(t.begin_review(s, 32));
        let probe = Object {
            family: Some(4),
            ..obj(14)
        };
        let sibling = Object {
            family: Some(4),
            ..obj(15)
        };
        assert!(!t.reject(1, probe, 33));
        assert!(t.reject(1, sibling, 3000)); // in flight, even after the pacing interval
        assert!(!t.reject(2, sibling, 3000));
        t.feedback(1, s, 3001, Some((probe, false)), |_, _| false);
        t.observe(0, 1, probe, false, 3001, true);
        assert!(!t.reject(1, sibling, 3002)); // no hold from an unrelated denial
        t.feedback(1, s, 3004, Some((sibling, true)), |_, _| false);
        t.observe(0, 1, sibling, true, 3004, true);
        assert!(!t.reject(1, sibling, 3005)); // exact prior grant
        assert!(t.reject(1, obj(17), 3006)); // still paced
        t.observe(0, 1, obj(10), true, 18_002, true);
        assert!(!t.extend(s, 18_003));
        assert!(!t.reject(1, obj(17), 18_004));
        assert_eq!((t.stats.scope_denied, t.stats.scope_granted), (1, 1));
    }

    #[test]
    fn only_a_corroborated_group_has_a_backoff_and_it_does_not_move() {
        for shape in [Shape::Integer, Shape::Mixed] {
            for family in [None, Some(7)] {
                let object = |id| Object { id, shape, family };
                let mut t = Tracker::new(Operation::Read);
                t.observe(0, 1, object(1), false, 1, true);
                t.observe(0, 1, object(2), false, 2, true);
                let s = t.observe(0, 1, object(3), false, 3, true).unwrap();
                assert!(t.begin_review(s, 4));
                assert!(!t.reject(1, object(4), 5));
                t.feedback(1, s, 6, Some((object(4), false)), |_, _| false);
                let other = Object {
                    family: Some(9),
                    ..object(5)
                };
                assert!(!t.reject(1, other, 1005));
                t.feedback(1, s, 1006, Some((other, false)), |_, _| false);
                assert!(!t.reject(1, Object { id: 6, ..other }, 2005));
                t.feedback(
                    1,
                    s,
                    2006,
                    Some((Object { id: 6, ..other }, true)),
                    |_, _| false,
                );
                assert_eq!(t.reject(1, object(7), 15_005), family.is_some());
                if family.is_some() {
                    assert!(!t.reject(1, object(7), 15_006));
                }
            }
        }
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
        t.finish_review(s, 16030);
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
                t.revoke(32);
            } else {
                t.finish_review(s, 32);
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
    fn independent_window_drops_only_expired_or_recovered_objects() {
        let mut t = Tracker::default();
        for (id, at, granted) in [
            (1, 0, false),
            (2, 20, false),
            (1, 30, true),
            (3, 40, false),
            (4, WINDOW + 21, false),
            (4, WINDOW + 22, false),
        ] {
            assert!(t.observe(0, 1, obj(id), granted, at, true).is_none());
        }
        let s = t.observe(0, 1, obj(5), false, WINDOW + 23, true).unwrap();
        assert_eq!(s.span_ms, WINDOW - 17);
        assert_eq!(s.intervening_grants, 0);
        assert!(t.reject(1, obj(6), WINDOW + 24));
    }

    #[test]
    fn advisory_mixed_episode_does_not_hide_a_subsequent_cluster() {
        let mut t = Tracker::default();
        t.observe(0, 1, obj(1), false, 1, true);
        t.observe(0, 1, obj(9), true, 2, true);
        t.observe(0, 1, obj(2), false, 3, true);
        let advisory = t.observe(0, 1, obj(3), false, 4, true).unwrap();
        assert_eq!(advisory.intervening_grants, 1);
        assert!(!t.begin_review(advisory, 5));
        assert!(!t.reject(1, obj(4), 5));
        let fresh = t.observe(0, 1, obj(4), false, 6, true).unwrap();
        assert_eq!(fresh.intervening_grants, 0);
        assert!(!t.current(advisory, 7));
        assert!(t.reject(1, obj(5), 7));
    }

    #[test]
    fn conflicting_recheck_cannot_broaden_a_scoped_review_or_policy() {
        for installed in [false, true] {
            let mut t = Tracker::default();
            let key = |id, family| Object {
                family: Some(family),
                ..obj(id)
            };
            t.observe(0, 1, key(1, 7), false, 0, true);
            t.observe(0, 1, key(10, 8), true, 1, true);
            t.observe(0, 1, key(2, 7), false, 2, true);
            let s = t.observe(0, 1, key(3, 7), false, 3, true).unwrap();
            assert!(s.scoped && t.begin_review(s, 4));
            if installed {
                assert!(t.extend(s, 5));
            }
            assert!(matches!(
                t.admit(1, key(20, 9), 6000),
                Admission::Forward(Some(_))
            ));
            assert!(t.reject(1, key(21, 9), 8000));
            t.feedback(1, s, 8001, Some((key(20, 9), false)), |_, _| false);
            assert!(!t.extend(s, 8002));
            assert!(!t.begin_review(s, 8003));
            assert!(!t.reject(1, key(21, 9), 8004));
            assert_eq!(t.stats.scope_revoked, 1);
            assert_eq!(t.impact(s.episode).unwrap().until_ms, 8001);
        }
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
        t.revoke(511_000);
        assert!(!t.reject(1, obj(5), 511_000));
        t.observe(0, 1, obj(4), true, 512_000, true);
        assert!(!t.extend(s, 513_000));
    }
}
