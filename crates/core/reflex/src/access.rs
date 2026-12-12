//! Fixed storage for operator-selected endpoints. Only peer addresses and
//! aggregate observations are retained. No request headers or payloads.
use super::{MAX_PROPOSAL_AGE_MS as FRESH, PRESSURE_MS as WINDOW, SAMPLE_MS, WAYS};
use blackwall_event::AccessWindow;
use serde::Serialize;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;

const SETS: usize = 64;

#[derive(Clone, Copy)]
struct Peer {
    addr: IpAddr,
    first: u64,
    last: u64,
    probe_ms: u64,
    failures: u32,
    confirmed: bool,
}

#[derive(Default, Clone, Copy, Serialize)]
pub struct GuardStats {
    pub upstream_denied: u64,
    pub reflex_rejected: u64,
    pub policy_rejected: u64,
    pub recovered: u64,
    pub untracked: u64,
    pub installed: u64,
    pub until_ms: u64,
    pub last_effect: Option<Effect>,
}

#[derive(Default, Clone, Copy, Serialize)]
pub struct Totals {
    pub upstream_success: u64,
    pub upstream_denied: u64,
    pub reflex_rejected: u64,
    pub policy_rejected: u64,
}

#[derive(Clone, Copy, Serialize)]
pub struct Effect {
    pub episode: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub after_end_ms: u64,
    pub revoked: bool,
    pub during: Totals,
    pub after: Totals,
}

impl GuardStats {
    fn totals(&mut self, now: u64) -> Option<&mut Totals> {
        let window = self.last_effect.as_mut()?;
        if window.revoked || now >= window.after_end_ms {
            return None;
        }
        if now < window.end_ms {
            Some(&mut window.during)
        } else {
            Some(&mut window.after)
        }
    }
}

#[derive(Default)]
struct Counts {
    unauthorized: u32,
    forbidden: u32,
    recovered: u32,
    rejected: u32,
}

#[derive(Clone, Copy)]
pub enum Install {
    Applied { until_ms: u64, observed_ms: u64 },
    Active,
    Stale,
}

pub struct AccessGuard {
    hash: RandomState,
    peers: Box<[[Option<Peer>; WAYS]]>,
    last_signal: Option<u64>,
    episode: u64,
    recent: Counts,
    pub stats: GuardStats,
}

impl Default for AccessGuard {
    fn default() -> Self {
        Self {
            hash: RandomState::new(),
            peers: vec![[None; WAYS]; SETS].into_boxed_slice(),
            last_signal: None,
            episode: 0,
            recent: Counts::default(),
            stats: GuardStats::default(),
        }
    }
}

impl AccessGuard {
    fn set(&mut self, addr: IpAddr) -> &mut [Option<Peer>; WAYS] {
        &mut self.peers[self.hash.hash_one(addr) as usize & (SETS - 1)]
    }

    /// Check before consuming baseline credit. Limit the same failing peer on
    /// the same endpoint. Preserve periodic upstream probes for recovery.
    pub fn reject(&mut self, addr: IpAddr, now: u64) -> bool {
        let active = now < self.stats.until_ms;
        let Some(peer) = self.set(addr).iter_mut().flatten().find(|p| p.addr == addr) else {
            return false;
        };
        if now.saturating_sub(peer.last) > WINDOW || peer.failures < 2 {
            return false;
        }
        let baseline = peer.failures >= 4 && now < peer.probe_ms.saturating_add(SAMPLE_MS);
        if !baseline && (!active || now >= peer.probe_ms.saturating_add(FRESH)) {
            // Reserve a recovery probe before releasing the admission lock.
            // Parallel requests cannot all slip through while the first is in flight.
            if active || peer.failures >= 4 {
                peer.probe_ms = now;
            }
            return false;
        }
        if baseline {
            self.stats.reflex_rejected += 1;
        } else {
            self.stats.policy_rejected += 1;
        }
        if let Some(totals) = self.stats.totals(now) {
            if baseline {
                totals.reflex_rejected += 1;
            } else {
                totals.policy_rejected += 1;
            }
        }
        self.recent.rejected = self.recent.rejected.saturating_add(1);
        true
    }

    /// Update exclusively from a completed response from the fixed upstream.
    pub fn observe(
        &mut self,
        route: u8,
        addr: IpAddr,
        code: u16,
        confirmed: bool,
        now: u64,
    ) -> Option<AccessWindow> {
        if let Some(totals) = self.stats.totals(now) {
            match code {
                200..=299 => totals.upstream_success += 1,
                401 | 403 => totals.upstream_denied += 1,
                _ => {}
            }
        }
        if (200..400).contains(&code) {
            if let Some(slot) = self
                .set(addr)
                .iter_mut()
                .find(|s| s.is_some_and(|p| p.addr == addr))
            {
                *slot = None;
                self.stats.recovered += 1;
                self.recent.recovered = self.recent.recovered.saturating_add(1);
                if self.evidence(now).is_none() {
                    self.last_signal = None;
                }
            }
            return None;
        }
        if !matches!(code, 401 | 403) {
            return None;
        }
        self.stats.upstream_denied += 1;
        let set = self.set(addr);
        let index = set
            .iter()
            .position(|s| s.is_some_and(|p| p.addr == addr))
            .or_else(|| {
                set.iter()
                    .position(|s| s.is_none_or(|p| now.saturating_sub(p.last) > WINDOW))
            });
        let Some(index) = index else {
            self.stats.untracked += 1;
            return None;
        };
        let slot = &mut set[index];
        if slot.is_none_or(|p| now.saturating_sub(p.last) > WINDOW) {
            *slot = Some(Peer {
                addr,
                first: now,
                last: now,
                probe_ms: now,
                failures: 0,
                confirmed,
            });
        }
        let p = slot.as_mut()?;
        p.failures = p.failures.saturating_add(1);
        p.last = now;
        p.probe_ms = now;
        let repeated = p.failures >= 2;
        if self
            .last_signal
            .is_some_and(|t| now.saturating_sub(t) > FRESH)
        {
            self.last_signal = None;
            self.recent = Counts::default();
        }
        let total = if code == 401 {
            &mut self.recent.unauthorized
        } else {
            &mut self.recent.forbidden
        };
        *total = total.saturating_add(1);
        if !repeated
            || self
                .last_signal
                .is_some_and(|t| now.saturating_sub(t) < SAMPLE_MS)
        {
            return None;
        }
        let (repeat_peers, persistent_peers, confirmed_peers, _) = self.evidence(now)?;
        if self.last_signal.is_none() {
            self.episode += 1;
        }
        self.last_signal = Some(now);
        let counts = std::mem::take(&mut self.recent);
        Some(AccessWindow {
            route,
            episode: self.episode,
            repeat_peers,
            persistent_peers,
            confirmed_peers,
            unauthorized: counts.unauthorized,
            forbidden: counts.forbidden,
            recovered: counts.recovered,
            reflex_rejected: counts.rejected,
        })
    }

    fn evidence(&self, now: u64) -> Option<(u16, u16, u16, u64)> {
        let (mut repeat, mut persistent, mut confirmed, mut latest) = (0, 0, 0, 0);
        for peer in self.peers.iter().flatten().flatten() {
            if peer.failures < 2 || now.saturating_sub(peer.last) > FRESH {
                continue;
            }
            repeat += 1;
            latest = latest.max(peer.last);
            persistent +=
                u16::from(peer.failures >= 4 && peer.last.saturating_sub(peer.first) >= SAMPLE_MS);
            confirmed += u16::from(peer.confirmed);
        }
        (repeat >= 2 || persistent > 0 || confirmed > 0)
            .then_some((repeat, persistent, confirmed, latest))
    }

    pub fn revoke(&mut self, now: u64) {
        if let Some(effect) = self.stats.last_effect.as_mut()
            && now < effect.after_end_ms
        {
            effect.revoked = true;
        }
        self.last_signal = None;
        self.recent = Counts::default();
        self.stats.until_ms = 0;
    }

    pub fn install(
        &mut self,
        plan: blackwall_policy::GuardPlan,
        trigger: u64,
        now: u64,
    ) -> Install {
        let original = plan.source();
        if self.stats.until_ms > now {
            return Install::Active;
        }
        let Some((repeat, persistent, confirmed, observed_ms)) = self.evidence(now) else {
            return Install::Stale;
        };
        if self.last_signal.is_none()
            || self.episode != original.episode
            || observed_ms < trigger
            || observed_ms > now
            || !plan.basis().matches(repeat, persistent, confirmed)
        {
            return Install::Stale;
        }
        self.stats.until_ms = now.saturating_add(plan.duration_ms());
        self.stats.installed += 1;
        self.stats.last_effect = Some(Effect {
            episode: self.episode,
            start_ms: now,
            end_ms: self.stats.until_ms,
            after_end_ms: self.stats.until_ms.saturating_add(plan.duration_ms()),
            revoked: false,
            during: Totals::default(),
            after: Totals::default(),
        });
        Install::Applied {
            until_ms: self.stats.until_ms,
            observed_ms,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_policy::{AgentLimit, Basis, Budget, Mode, Policy, Rules};

    fn ip(x: u8) -> IpAddr {
        [192, 0, 2, x].into()
    }
    fn policy() -> Policy {
        let budget = Budget {
            per_second: 20,
            burst: 30,
        };
        Policy::compile(
            Rules {
                mode: Mode::Enforce,
                per_peer: budget,
                overflow: budget,
                agent_limit: Some(AgentLimit {
                    budget: Budget {
                        per_second: 5,
                        burst: 2,
                    },
                    duration_ms: 3000,
                }),
            },
            false,
        )
        .unwrap()
    }

    fn pair(guard: &mut AccessGuard, now: u64) -> AccessWindow {
        for i in [1, 2] {
            for _ in 0..2 {
                if let Some(w) = guard.observe(0, ip(i), 403, false, now) {
                    return w;
                }
            }
        }
        panic!("expected correlated signal")
    }

    #[test]
    fn one_recovery_probe_in_a_parallel_wave_and_success_clears_history() {
        let mut guard = AccessGuard::default();
        for _ in 0..4 {
            assert!(guard.observe(0, ip(1), 401, false, 0).is_none());
        }
        assert!(guard.reject(ip(1), 999));
        assert!(!guard.reject(ip(1), 1000));
        for _ in 0..1000 {
            assert!(guard.reject(ip(1), 1000));
        }
        assert!(!guard.reject(ip(2), 1000));
        guard.observe(0, ip(1), 200, false, 1001);
        assert!(!guard.reject(ip(1), 1002));
        assert_eq!(guard.stats.recovered, 1);
    }

    #[test]
    fn unsupported_basis_and_stale_or_replaced_incident_never_install() {
        let mut guard = AccessGuard::default();
        let first = pair(&mut guard, 0);
        for basis in [Basis::Persistent, Basis::Uncertain, Basis::Confirmed] {
            assert!(policy().guard_plan(first, basis).is_none());
        }
        let plan = policy().guard_plan(first, Basis::MultiSource).unwrap();
        assert!(matches!(guard.install(plan, 0, 2001), Install::Stale));
        guard.observe(0, ip(1), 200, false, 3000);
        guard.observe(0, ip(2), 200, false, 3000);
        let next = pair(&mut guard, 4000);
        assert_ne!(first.episode, next.episode);
        assert!(matches!(guard.install(plan, 0, 4001), Install::Stale));
        assert_eq!(guard.stats.installed, 0);
    }

    #[test]
    fn never_substitute_a_different_kind_of_fresh_evidence() {
        let mut guard = AccessGuard::default();
        let pair = pair(&mut guard, 0);
        let plan = policy().guard_plan(pair, Basis::MultiSource).unwrap();
        guard.observe(0, ip(1), 401, false, 1000);
        guard.observe(0, ip(1), 401, false, 1001);
        guard.observe(0, ip(2), 200, false, 1002);
        assert!(matches!(guard.install(plan, 0, 1003), Install::Stale));
    }

    #[test]
    fn bounded_policy_does_not_renew_itself_or_count_local_denials_as_evidence() {
        let mut guard = AccessGuard::default();
        let window = pair(&mut guard, 0);
        let plan = policy().guard_plan(window, Basis::MultiSource).unwrap();
        assert!(matches!(
            guard.install(plan, 0, 10),
            Install::Applied { until_ms: 3010, .. }
        ));
        assert!(matches!(guard.install(plan, 0, 11), Install::Active));
        assert!(guard.reject(ip(1), 100));
        assert!(!guard.reject(ip(1), 2000));
        guard.observe(0, ip(1), 401, false, 2001);
        assert!(guard.reject(ip(1), 3009));
        assert!(!guard.reject(ip(1), 3010));
        guard.observe(0, ip(1), 200, false, 3011);
        let effect = guard.stats.last_effect.unwrap();
        assert_eq!(effect.during.policy_rejected, 2);
        assert_eq!(effect.during.upstream_denied, 1);
        assert_eq!(effect.after.upstream_success, 1);
        assert!(matches!(guard.install(plan, 0, 3012), Install::Stale));
    }

    #[test]
    fn operator_confirmation_still_requires_actual_denials() {
        let mut guard = AccessGuard::default();
        assert!(guard.observe(0, ip(1), 429, true, 1).is_none());
        assert!(guard.observe(0, ip(1), 403, true, 2).is_none());
        let window = guard.observe(0, ip(1), 403, true, 3).unwrap();
        assert_eq!(window.confirmed_peers, 1);
        let plan = policy().guard_plan(window, Basis::Confirmed).unwrap();
        guard.revoke(4);
        assert!(matches!(guard.install(plan, 3, 5), Install::Stale));
    }
}
