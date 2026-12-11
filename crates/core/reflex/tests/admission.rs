use std::net::{IpAddr, Ipv4Addr};

use blackwall_policy::{AgentLimit, Budget, Mode, Policy, Rules};
use blackwall_reflex::{LeaseResult, Reflex};

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const LIMIT: AgentLimit = AgentLimit {
    budget: Budget {
        per_second: 1,
        burst: 1,
    },
    duration_ms: 2_000,
};

fn rules(mode: Mode, agent_limit: Option<AgentLimit>) -> Rules {
    Rules {
        mode,
        per_peer: Budget {
            per_second: 4,
            burst: 2,
        },
        overflow: Budget {
            per_second: 1,
            burst: 1,
        },
        agent_limit,
    }
}

#[test]
fn observes_or_rejects_the_same_pressure_and_refills_tokens() {
    for mode in [Mode::Observe, Mode::Enforce] {
        let mut reflex =
            Reflex::new(Policy::compile(rules(mode, None), false).unwrap(), 16).unwrap();
        assert!(!reflex.admit(PEER, 0).rejected);
        assert!(!reflex.admit(PEER, 0).rejected);
        let excess = reflex.admit(PEER, 0);
        assert_eq!(excess.rejected, mode == Mode::Enforce);
        assert_eq!(excess.signal.unwrap().peer, Some(PEER));
        assert_eq!(reflex.admit(PEER, 249).signal, None);
        assert!(!reflex.admit(PEER, 250).rejected);
    }
}

#[test]
fn full_set_uses_shared_budget_and_reclaims_idle_entries() {
    let mut reflex = Reflex::new(
        Policy::compile(rules(Mode::Enforce, None), false).unwrap(),
        1,
    )
    .unwrap();
    let addr = |last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
    for last in 1..=5 {
        assert!(!reflex.admit(addr(last), 0).rejected);
    }
    let overflow = reflex.admit(addr(6), 0);
    assert!(overflow.rejected);
    assert_eq!(overflow.signal.unwrap().peer, None);
    assert!(!reflex.admit(addr(1), 0).rejected);
    assert!(reflex.admit(addr(1), 0).rejected);
    assert!(!reflex.admit(addr(6), 61_000).rejected);
    assert!(!reflex.admit(addr(6), 61_000).rejected);
    assert!(reflex.admit(addr(6), 61_000).rejected);
}

#[test]
fn agent_lease_is_scoped_expires_and_cannot_be_extended_while_active() {
    let mut reflex = Reflex::new(
        Policy::compile(rules(Mode::Enforce, Some(LIMIT)), false).unwrap(),
        16,
    )
    .unwrap();
    let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    assert_eq!(reflex.tighten(PEER, 0, 0), LeaseResult::UntrackedPeer);
    assert!(!reflex.admit(PEER, 0).rejected);
    assert_eq!(reflex.tighten(mapped, 0, 3_000), LeaseResult::StaleEvidence);
    assert_eq!(
        reflex.tighten(mapped, 0, 0),
        LeaseResult::Applied { until_ms: 2_000 }
    );
    assert_eq!(reflex.tighten(PEER, 0, 1_000), LeaseResult::AlreadyActive);
    assert!(!reflex.admit(PEER, 500).rejected);
    assert!(reflex.admit(mapped, 500).rejected);
    assert!(!reflex.admit(PEER, 2_000).rejected);
    assert!(!reflex.admit(PEER, 2_000).rejected);
}

#[test]
fn policy_rejects_critical_enforcement_and_unscoped_or_unsafe_leases() {
    assert!(Policy::compile(rules(Mode::Enforce, None), true).is_err());
    assert!(Policy::compile(rules(Mode::Observe, Some(LIMIT)), false).is_err());
    let invalid = AgentLimit {
        duration_ms: 90_000,
        ..LIMIT
    };
    assert!(Policy::compile(rules(Mode::Enforce, Some(invalid)), false).is_err());
    let policy = Policy::compile(rules(Mode::Enforce, Some(LIMIT)), false).unwrap();
    use blackwall_policy::{Action, Decision};
    assert_eq!(policy.decide(Action::RateLimit, false), Decision::Deny);
    assert_eq!(
        policy.decide(Action::Isolate, true),
        Decision::RequireApproval
    );
}
