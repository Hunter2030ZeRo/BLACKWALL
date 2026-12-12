//! Per-route correlation of application decisions, independent of HTTP rate and IP.
use blackwall_event::Sequence;
use serde::Serialize;

const WINDOW: u64 = 300_000;
const INITIAL: u64 = 5_000;

#[derive(Clone, Copy, Default)]
struct History {
    session: u64,
    first: u64,
    targets: [u64; 3],
    count: usize,
    incident: Option<Sequence>,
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
    pub extensions: u64,
    pub policy_rejected: u64,
}

#[derive(Default)]
pub struct Tracker {
    sets: Vec<[Option<History>; 4]>,
    pub stats: Stats,
}

impl Tracker {
    pub fn observe(
        &mut self,
        route: u8,
        session: u64,
        target: u64,
        granted: bool,
        now: u64,
        enforce: bool,
    ) -> Option<Sequence> {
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
            if let Some(i) = index {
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
            expires_ms: now.saturating_add(60_000),
        };
        h.incident = Some(incident);
        if enforce {
            h.until = now.saturating_add(INITIAL);
        }
        Some(incident)
    }

    pub fn reject(&mut self, session: u64, target: u64, now: u64) -> bool {
        let Some(set) = self.sets.get(session as usize % 64) else {
            return false;
        };
        for h in set.iter().flatten() {
            if h.session == session && now < h.until && !h.targets.contains(&target) {
                if h.incident
                    .is_some_and(|s| now < s.expires_ms - 60_000 + INITIAL)
                {
                    self.stats.initial_rejected += 1;
                } else {
                    self.stats.policy_rejected += 1;
                }
                return true;
            }
        }
        false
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
            if h.incident == Some(s) && h.until != 0 && h.until < s.expires_ms {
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
                h.until = h.until.min(s.expires_ms - 60_000 + INITIAL);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn long_gaps_retries_and_recovery() {
        let mut t = Tracker::default();
        let deny = |t: &mut Tracker, target, at| t.observe(0, 1, target, false, at, true);
        assert!(deny(&mut t, 1, 0).is_none());
        assert!(deny(&mut t, 2, 300_001).is_none());
        assert!(deny(&mut t, 2, 340_000).is_none());
        assert!(deny(&mut t, 3, 400_000).is_none());
        let s = deny(&mut t, 4, 500_000).unwrap();
        assert!(t.reject(1, 5, 501_000));
        assert!(!t.reject(2, 5, 501_000));
        assert!(!t.reject(1, 4, 501_000));
        assert!(!t.reject(1, 5, 505_000));
        assert!(t.extend(s, 510_000));
        assert!(t.reject(1, 5, 511_000));
        t.revoke();
        assert!(!t.reject(1, 5, 511_000));
        t.observe(0, 1, 4, true, 512_000, true);
        assert!(!t.extend(s, 513_000));
    }
}
