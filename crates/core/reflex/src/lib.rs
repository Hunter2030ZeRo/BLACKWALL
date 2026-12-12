#![forbid(unsafe_code)]

mod agent;
mod parallel;

pub use agent::{Agent, CorrelationAgent};
use blackwall_graph::{EventKind, Rationale, Recommendation, StateGraph};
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseResult {
    Applied { until_ms: u64 },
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
        let addr = addr.to_canonical();
        if self.policy.decide(Action::RateLimit, true) != Decision::Allow {
            return LeaseResult::PolicyDenied;
        }
        if evidence_ms > now_ms || now_ms - evidence_ms > MAX_PROPOSAL_AGE_MS {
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
        if peer.bucket.updated_ms < evidence_ms {
            return LeaseResult::UntrackedPeer;
        }
        if peer.lease.is_some_and(|lease| lease.until_ms > now_ms) {
            return LeaseResult::AlreadyActive;
        }
        let Some(limit) = self.policy.rules().agent_limit else {
            return LeaseResult::PolicyDenied;
        };
        let until_ms = now_ms.saturating_add(limit.duration_ms);
        peer.lease = Some(Lease {
            until_ms,
            budget: limit.budget,
            bucket: Bucket::new(limit.budget, now_ms),
        });
        LeaseResult::Applied { until_ms }
    }
}

#[derive(Clone, Copy)]
struct Peer {
    addr: Option<IpAddr>,
    bucket: Bucket,
    sample_after_ms: u64,
    lease: Option<Lease>,
}

impl Peer {
    fn new(addr: Option<IpAddr>, budget: Budget, now_ms: u64) -> Self {
        Self {
            addr,
            bucket: Bucket::new(budget, now_ms),
            sample_after_ms: now_ms,
            lease: None,
        }
    }

    fn admit(&mut self, baseline: Budget, enforce: bool, now_ms: u64) -> Admission {
        let baseline_ok = self.bucket.available(baseline, now_ms);
        let active = self.lease.as_mut().filter(|lease| lease.until_ms > now_ms);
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
            return Admission::default();
        }

        let rejected = enforce;
        let signal = (now_ms >= self.sample_after_ms).then(|| {
            self.sample_after_ms = now_ms.saturating_add(SAMPLE_MS);
            Pressure {
                peer: self.addr,
                rejected,
            }
        });
        Admission { rejected, signal }
    }
}

#[derive(Clone, Copy)]
struct Lease {
    until_ms: u64,
    budget: Budget,
    bucket: Bucket,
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
