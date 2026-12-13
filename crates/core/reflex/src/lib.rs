#![forbid(unsafe_code)]

mod access;
mod security;
pub mod sequence;
pub mod workflow;
pub use security::RouteSecurity;
mod agent;
pub use access::{AccessGuard, GuardStats, Install};
mod parallel;

pub use agent::{Agent, CorrelationAgent};
use blackwall_graph::{EventKind, PRESSURE_MS, Rationale, Recommendation, StateGraph};
pub use parallel::{AgentFinding, AgentRole, AgentStatus, ParallelAgent};

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;

use blackwall_event::{Pressure, TrafficWindow};
use blackwall_policy::{Action, Budget, Decision, Policy};
use serde::Serialize;

const WAYS: usize = 4;
const SAMPLE_MS: u64 = 1_000;
const MAX_PROPOSAL_AGE_MS: u64 = 2_000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    pub rejected: bool,
    pub held: bool,
    /// A pacing hint only. This has no authority to change admission.
    pub suspected_automation: bool,
    pub signal: Option<Pressure>,
    /// During a model lease, the baseline-only result for the same request.
    pub model_baseline_rejected: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseResult {
    Applied { until_ms: u64 },
    Revalidated { until_ms: u64, observed_ms: u64 },
    PolicyDenied,
    StaleEvidence,
    UntrackedPeer,
    AlreadyActive,
}

/// One tracker per accepted transport connection. It has no admission credit.
/// Requests spaced at <= half the peer rate can claim priority after two gaps.
/// Three consecutive gaps above the peer rate mark a competing fast flow.
#[derive(Default)]
pub struct Flow {
    last_ms: Option<u64>,
    paced: u8,
    fast: u8,
    fast_pressure_ms: Option<u64>,
    suspected_until_ms: u64,
}

#[derive(Default, Clone, Copy)]
enum Pace {
    #[default]
    Unknown,
    Paced,
    Fast,
}

impl Flow {
    fn observe(&mut self, now: u64, budget: Budget) -> Pace {
        let Some(last) = self.last_ms.replace(now) else {
            return Pace::Unknown;
        };
        let units = now
            .saturating_sub(last)
            .saturating_mul(u64::from(budget.per_second));
        self.paced = if units >= 2_000 {
            self.paced.saturating_add(1)
        } else {
            0
        };
        self.fast = if units < 1_000 {
            self.fast.saturating_add(1)
        } else {
            0
        };
        if self.paced >= 2 {
            Pace::Paced
        } else if self.fast >= 3 {
            Pace::Fast
        } else {
            Pace::Unknown
        }
    }
}

pub struct Reflex {
    policy: Policy,
    sets: Box<[[Option<Peer>; WAYS]]>,
    overflow: Peer,
    hash: RandomState,
    idle_ms: u64,
}

impl Reflex {
    pub fn new(policy: Policy, sets: usize) -> Result<Self, &'static str> {
        if !sets.is_power_of_two() || sets > 16_384 {
            return Err("peer_sets must be a power of two between 1 and 16384");
        }
        let budget = policy.rules().per_peer;
        // Evict only after the old peer would have had a full baseline bucket.
        let refill_ms = (u64::from(budget.burst) * 1_000).div_ceil(u64::from(budget.per_second));
        Ok(Self {
            policy,
            sets: vec![[None; WAYS]; sets].into_boxed_slice(),
            overflow: Peer::new(None, policy.rules().overflow, 0),
            hash: RandomState::new(),
            idle_ms: refill_ms.max(60_000),
        })
    }

    pub fn admit(&mut self, addr: IpAddr, now_ms: u64) -> Admission {
        self.admit_with_pace(addr, now_ms, Pace::Unknown)
    }

    pub fn admit_flow(&mut self, addr: IpAddr, now_ms: u64, flow: &mut Flow) -> Admission {
        let pace = flow.observe(now_ms, self.policy.rules().per_peer);
        let mut admission = self.admit_with_pace(addr, now_ms, pace);
        // Require two separately sampled, raw overages on this connection.
        // Never label a slower neighbour just because it uses the same NAT.
        if matches!(pace, Pace::Fast) {
            if admission.signal.is_some_and(|p| p.peer.is_some()) {
                if flow.fast_pressure_ms.is_some_and(|last| {
                    (SAMPLE_MS..=PRESSURE_MS).contains(&now_ms.saturating_sub(last))
                }) {
                    flow.suspected_until_ms = now_ms.saturating_add(MAX_PROPOSAL_AGE_MS);
                }
                flow.fast_pressure_ms = Some(now_ms);
            }
            admission.suspected_automation = now_ms < flow.suspected_until_ms;
        }
        admission
    }

    fn admit_with_pace(&mut self, addr: IpAddr, now_ms: u64, pace: Pace) -> Admission {
        let addr = addr.to_canonical();
        let rules = self.policy.rules();
        let set = self.hash.hash_one(addr) as usize & (self.sets.len() - 1);
        let entries = &mut self.sets[set];
        let peer = if let Some(entry) = entries.iter_mut().flatten().find(|p| p.addr == Some(addr))
        {
            entry
        } else if let Some(slot) = entries.iter_mut().find(|slot| {
            slot.is_none_or(|p| {
                now_ms.saturating_sub(p.bucket.updated_ms) >= self.idle_ms
                    && p.lease.is_none_or(|lease| lease.until_ms <= now_ms)
            })
        }) {
            slot.insert(Peer::new(Some(addr), rules.per_peer, now_ms))
        } else {
            return self.overflow.admit(
                rules.overflow,
                self.policy.reject_excess(),
                now_ms,
                Pace::Unknown,
            );
        };
        peer.admit(rules.per_peer, self.policy.reject_excess(), now_ms, pace)
    }

    pub fn tighten(&mut self, addr: IpAddr, evidence_ms: u64, now_ms: u64) -> LeaseResult {
        self.apply(addr, Evidence::Rule(evidence_ms), now_ms)
    }

    /// Verify the original peer against locally recorded pressure under the
    /// same exclusive borrow as lease installation. The model supplies no time.
    pub fn revalidate_and_tighten(
        &mut self,
        addr: IpAddr,
        trigger_ms: u64,
        now_ms: u64,
    ) -> LeaseResult {
        self.apply(addr, Evidence::Model(trigger_ms), now_ms)
    }

    fn apply(&mut self, addr: IpAddr, evidence: Evidence, now_ms: u64) -> LeaseResult {
        let addr = addr.to_canonical();
        if self.policy.decide(Action::RateLimit, true) != Decision::Allow {
            return LeaseResult::PolicyDenied;
        }
        let (Evidence::Rule(trigger) | Evidence::Model(trigger)) = evidence;
        if trigger > now_ms
            || matches!(evidence, Evidence::Rule(_)) && now_ms - trigger > MAX_PROPOSAL_AGE_MS
        {
            return LeaseResult::StaleEvidence;
        }
        let set = self.hash.hash_one(addr) as usize & (self.sets.len() - 1);
        let Some(peer) = self.sets[set]
            .iter_mut()
            .flatten()
            .find(|p| p.addr == Some(addr))
        else {
            return LeaseResult::UntrackedPeer;
        };
        if peer.created_ms > trigger || peer.bucket.updated_ms < trigger {
            return LeaseResult::UntrackedPeer;
        }
        if peer.lease.is_some_and(|lease| lease.until_ms > now_ms) {
            return LeaseResult::AlreadyActive;
        }
        let Some(limit) = self.policy.rules().agent_limit else {
            return LeaseResult::PolicyDenied;
        };
        let until_ms = now_ms.saturating_add(limit.duration_ms);
        let result = match evidence {
            Evidence::Rule(_) => LeaseResult::Applied { until_ms },
            Evidence::Model(_) => {
                let [Some(previous), Some(observed_ms)] = peer.excess else {
                    return LeaseResult::StaleEvidence;
                };
                if observed_ms < trigger
                    || observed_ms > now_ms
                    || now_ms - observed_ms > MAX_PROPOSAL_AGE_MS
                    || now_ms - previous > PRESSURE_MS
                {
                    return LeaseResult::StaleEvidence;
                }
                LeaseResult::Revalidated {
                    until_ms,
                    observed_ms,
                }
            }
        };
        peer.lease = Some(Lease {
            until_ms,
            budget: limit.budget,
            bucket: Bucket::new(limit.budget, now_ms),
            baseline: peer.bucket,
            model: matches!(evidence, Evidence::Model(_)),
        });
        result
    }
}

#[derive(Clone, Copy)]
enum Evidence {
    Rule(u64),
    Model(u64),
}

#[derive(Clone, Copy)]
struct Peer {
    addr: Option<IpAddr>,
    created_ms: u64,
    excess: [Option<u64>; 2],
    bucket: Bucket,
    offered: Bucket,
    paced_until_ms: u64,
    window_start_ms: u64,
    requests: u32,
    over_budget: u32,
    sample_after_ms: u64,
    lease: Option<Lease>,
}

impl Peer {
    fn new(addr: Option<IpAddr>, budget: Budget, now_ms: u64) -> Self {
        Self {
            addr,
            created_ms: now_ms,
            excess: [None; 2],
            bucket: Bucket::new(budget, now_ms),
            offered: Bucket::new(budget, now_ms),
            paced_until_ms: 0,
            window_start_ms: now_ms,
            requests: 0,
            over_budget: 0,
            sample_after_ms: now_ms,
            lease: None,
        }
    }

    fn admit(&mut self, baseline: Budget, enforce: bool, now_ms: u64, pace: Pace) -> Admission {
        if matches!(pace, Pace::Paced) {
            self.paced_until_ms = now_ms.saturating_add(SAMPLE_MS);
        }
        let paced_flow_recent = self.paced_until_ms > now_ms;
        let reserve = paced_flow_recent && matches!(pace, Pace::Fast);
        // Measure the raw IP quota independently of both priority and leases.
        // Neither control can manufacture evidence for its own renewal.
        if now_ms.saturating_sub(self.window_start_ms) > PRESSURE_MS {
            self.window_start_ms = now_ms;
            self.requests = 0;
            self.over_budget = 0;
        }
        self.requests = self.requests.saturating_add(1);
        let excess = !self.offered.available(baseline, now_ms, false);
        if excess {
            self.over_budget = self.over_budget.saturating_add(1);
        } else {
            self.offered.spend();
        }
        let baseline_ok = self.bucket.available(baseline, now_ms, reserve);
        let mut active = self.lease.as_mut().filter(|lease| lease.until_ms > now_ms);
        // Compare model decisions with the same fair scheduler without a lease.
        let mut model_baseline_rejected = None;
        if let Some(lease) = active.as_deref_mut().filter(|lease| lease.model) {
            let available = lease.baseline.available(baseline, now_ms, reserve);
            if available {
                lease.baseline.spend();
            }
            model_baseline_rejected = Some(!available);
        }
        if excess && self.excess[1].is_none_or(|last| now_ms.saturating_sub(last) >= SAMPLE_MS) {
            self.excess = [self.excess[1], Some(now_ms)];
        }
        let lease_ok = match active {
            Some(lease) => {
                if baseline_ok && lease.bucket.available(lease.budget, now_ms, reserve) {
                    lease.bucket.spend();
                    true
                } else {
                    false
                }
            }
            None => true,
        };
        if baseline_ok && lease_ok {
            self.bucket.spend();
            return Admission {
                model_baseline_rejected,
                ..Admission::default()
            };
        }

        let rejected = enforce;
        let signal = (excess && now_ms >= self.sample_after_ms).then(|| {
            self.sample_after_ms = now_ms.saturating_add(SAMPLE_MS);
            let traffic = TrafficWindow {
                elapsed_ms: now_ms.saturating_sub(self.window_start_ms),
                requests: self.requests,
                over_budget: self.over_budget,
                budget_per_second: baseline.per_second,
                burst: baseline.burst,
                paced_flow_recent,
            };
            self.window_start_ms = now_ms;
            self.requests = 0;
            self.over_budget = 0;
            Pressure {
                peer: self.addr,
                rejected,
                traffic: self.addr.map(|_| traffic),
            }
        });
        Admission {
            rejected,
            signal,
            model_baseline_rejected,
            ..Admission::default()
        }
    }
}

#[derive(Clone, Copy)]
struct Lease {
    until_ms: u64,
    budget: Budget,
    bucket: Bucket,
    baseline: Bucket,
    model: bool,
}

#[derive(Clone, Copy)]
struct Bucket {
    /// A request costs 1000 units so fractional tokens survive millisecond refills.
    credit: u64,
    updated_ms: u64,
}

impl Bucket {
    fn new(budget: Budget, now_ms: u64) -> Self {
        Self {
            credit: u64::from(budget.burst) * 1_000,
            updated_ms: now_ms,
        }
    }

    fn available(&mut self, budget: Budget, now_ms: u64, reserve: bool) -> bool {
        let elapsed = now_ms.saturating_sub(self.updated_ms);
        self.updated_ms = self.updated_ms.max(now_ms);
        self.credit = self
            .credit
            .saturating_add(elapsed.saturating_mul(u64::from(budget.per_second)))
            .min(u64::from(budget.burst) * 1_000);
        // Protect one existing token, never issue a second IP allowance.
        self.credit
            >= if reserve && budget.burst > 1 {
                2_000
            } else {
                1_000
            }
    }

    fn spend(&mut self) {
        self.credit -= 1_000;
    }
}
