//! Confirmed grants only qualify a request for another upstream decision.
use super::WINDOW;

const SETS: usize = 64;
const WAYS: usize = 4;
const TARGETS: usize = 8;

#[derive(Default)]
pub(super) struct Grants {
    sets: Vec<[Session; WAYS]>,
}

#[derive(Clone, Copy, Default)]
struct Session {
    key: u64,
    len: usize,
    entries: [Grant; TARGETS],
}

#[derive(Clone, Copy, Default)]
struct Grant {
    target: u64,
    at: u64,
}

impl Grants {
    pub(super) fn contains(&self, session: u64, target: u64, now: u64) -> bool {
        self.sets.get(session as usize % SETS).is_some_and(|set| {
            set.iter().any(|s| {
                s.key == session
                    && s.entries[..s.len].iter().any(|g| {
                        g.target == target && now.checked_sub(g.at).is_some_and(|age| age <= WINDOW)
                    })
            })
        })
    }

    pub(super) fn update(&mut self, session: u64, target: u64, granted: bool, now: u64) {
        if self.sets.is_empty() {
            if !granted {
                return;
            }
            self.sets.resize(SETS, [Session::default(); WAYS]);
        }
        let set = &mut self.sets[session as usize % SETS];
        let slot = set.iter().position(|s| s.len != 0 && s.key == session);
        if !granted {
            if let Some(i) = slot {
                let s = &mut set[i];
                if let Some(j) = s.entries[..s.len].iter().position(|g| g.target == target) {
                    s.entries[j..s.len].rotate_left(1);
                    s.len -= 1;
                }
            }
            return;
        }

        // Newest first at both levels, even for grants in the same millisecond.
        // A lookup never refreshes a grant. Only a successful response does.
        let i = slot.unwrap_or_else(|| {
            set.iter()
                .position(|s| s.len == 0 || now.saturating_sub(s.entries[0].at) > WINDOW)
                .unwrap_or(WAYS - 1)
        });
        set[..=i].rotate_right(1);
        let s = &mut set[0];
        if slot.is_none() {
            s.key = session;
            s.len = 0;
        }
        let j = s.entries[..s.len]
            .iter()
            .position(|g| g.target == target)
            .unwrap_or_else(|| {
                s.len = (s.len + 1).min(TARGETS);
                s.len - 1
            });
        s.entries[..=j].rotate_right(1);
        s.entries[0] = Grant { target, at: now };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_and_revocation_are_per_object() {
        let mut grants = Grants::default();
        grants.update(0, 0, false, 0);
        assert!(grants.sets.is_empty());
        grants.update(0, 0, true, 0);
        grants.update(0, 1, true, 1);
        grants.update(0, 2, true, 2);
        grants.update(0, 1, false, 3);
        assert!(!grants.contains(0, 1, 3));
        assert!(grants.contains(0, 0, WINDOW));
        assert!(!grants.contains(0, 0, WINDOW + 1));
        assert!(grants.contains(0, 2, WINDOW + 1));
    }

    #[test]
    fn equal_timestamps_keep_the_latest_distinct_grants() {
        let mut grants = Grants::default();
        for target in 0..8 {
            grants.update(1, target, true, 10);
        }
        grants.update(1, 0, true, 10);
        grants.update(1, 8, true, 10);
        for target in 0..=8 {
            assert_eq!(grants.contains(1, target, 10), target != 1);
        }
    }

    #[test]
    fn collisions_never_transfer_grants_and_empty_slots_are_reused() {
        let mut grants = Grants::default();
        for key in [0, 64, 128, 192] {
            grants.update(key, key, true, 1);
        }
        grants.update(128, 128, false, 1);
        grants.update(256, 9, true, 1);
        assert!(grants.contains(0, 0, 1));
        assert!(!grants.contains(256, 128, 1));
        grants.update(320, 7, true, 1);
        assert!(!grants.contains(0, 0, 1));
        assert!(!grants.contains(320, 0, 1));
        assert!(grants.contains(64, 64, 1));
    }
}
