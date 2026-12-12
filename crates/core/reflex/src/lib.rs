#![forbid(unsafe_code)]

mod agent;
mod parallel;

pub use agent::{Agent, CorrelationAgent};
use blackwall_graph::{EventKind, PRESSURE_MS, Rationale, Recommendation, StateGraph};
pub use parallel::{AgentFinding, AgentRole, AgentStatus, ParallelAgent};

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;

use blackwall_event::Pressure;
use blackwall_policy::{Action, Budget, Decision, Policy};
use serde::Serialize;

const WAYS: usize = 4;
const SAMPLE_MS: u64 = 1_000;
const MAX_PROPOSAL_AGE_MS: u64 = 2_000;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    pub rejected: bool,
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
            return self
                .overflow
                .admit(rules.overflow, self.policy.reject_excess(), now_ms);
        };
        peer.admit(rules.per_peer, self.policy.reject_excess(), now_ms)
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
            sample_after_ms: now_ms,
            lease: None,
        }
    }

    fn admit(&mut self, baseline: Budget, enforce: bool, now_ms: u64) -> Admission {
        let baseline_ok = self.bucket.available(baseline, now_ms);
        let mut active = self.lease.as_mut().filter(|lease| lease.until_ms > now_ms);
        // The live bucket spends only on admission. Replay the original budget
        // through a lease so its own rejections cannot create fresh evidence.
        let mut model_baseline_rejected = None;
        let excess = if let Some(lease) = active.as_deref_mut() {
            let available = lease.baseline.available(baseline, now_ms);
            if available {
                lease.baseline.spend();
            }
            model_baseline_rejected = lease.model.then_some(!available);
            !available
        } else {
            !baseline_ok
        };
        if excess && self.excess[1].is_none_or(|last| now_ms.saturating_sub(last) >= SAMPLE_MS) {
            self.excess = [self.excess[1], Some(now_ms)];
        }
        let lease_ok = match active {
            Some(lease) => {
                if baseline_ok && lease.bucket.available(lease.budget, now_ms) {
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
        let signal = (now_ms >= self.sample_after_ms).then(|| {
            self.sample_after_ms = now_ms.saturating_add(SAMPLE_MS);
            Pressure {
                peer: self.addr,
                rejected,
            }
        });
        Admission {
            rejected,
            signal,
            model_baseline_rejected,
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

    fn available(&mut self, budget: Budget, now_ms: u64) -> bool {
        let elapsed = now_ms.saturating_sub(self.updated_ms);
        self.updated_ms = self.updated_ms.max(now_ms);
        self.credit = self
            .credit
            .saturating_add(elapsed.saturating_mul(u64::from(budget.per_second)))
            .min(u64::from(budget.burst) * 1_000);
        self.credit >= 1_000
    }

    fn spend(&mut self) {
        self.credit -= 1_000;
    }
}
