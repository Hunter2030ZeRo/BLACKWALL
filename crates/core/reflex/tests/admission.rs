use std::net::{IpAddr, Ipv4Addr};

use blackwall_policy::{AgentLimit, Budget, Mode, Policy, Rules};
use blackwall_reflex::{Flow, LeaseResult, Reflex};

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

fn enforcing() -> Reflex {
    Reflex::new(
        Policy::compile(rules(Mode::Enforce, Some(LIMIT)), false).unwrap(),
        1,
    )
    .unwrap()
}

#[test]
fn paced_flow_keeps_a_share_during_pressure_and_both_kinds_of_lease() {
    for model in [false, true] {
        let mut policy = rules(
            Mode::Enforce,
            Some(AgentLimit {
                budget: Budget {
                    per_second: 5,
                    burst: 5,
                },
                duration_ms: 8_000,
            }),
        );
        policy.per_peer = Budget {
            per_second: 20,
            burst: 30,
        };
        let mut reflex = Reflex::new(Policy::compile(policy, false).unwrap(), 1).unwrap();
        let mut fast = Flow::default();
        let mut paced = Flow::default();
        let mut allowed = 0;
        let mut during = 0;
        let mut protected = 0;
        let mut compared = 0;
        let mut trigger = None;
        for step in 0..720 {
            let now = step * 1_000 / 60;
            if now == 3000 {
                if model {
                    assert!(matches!(
                        reflex.revalidate_and_tighten(PEER, trigger.unwrap(), now),
                        LeaseResult::Revalidated { .. }
                    ));
                } else {
                    assert!(matches!(
                        reflex.tighten(PEER, trigger.unwrap(), now),
                        LeaseResult::Applied { .. }
                    ));
                }
            }
            let result = reflex.admit_flow(PEER, now, &mut fast);
            if result.rejected && result.model_baseline_rejected == Some(false) {
                compared += 1;
            }
            if let Some(pressure) = result.signal {
                trigger = Some(now);
                let window = pressure.traffic.unwrap();
                assert!(window.over_budget > 0 && window.over_budget <= window.requests);
                assert!(window.paced_flow_recent);
            }
            let mut admitted = u64::from(!result.rejected);
            if step % 15 == 0 {
                let result = reflex.admit_flow(PEER, now, &mut paced);
                assert_ne!(result.model_baseline_rejected, Some(true));
                if !result.rejected {
                    protected += 1;
                    admitted += 1;
                }
            }
            allowed += admitted;
            assert!(allowed <= 30 + now * 20 / 1000);
            if (3000..11000).contains(&now) {
                during += admitted;
                assert!(during <= 5 + (now - 3000) * 5 / 1000);
            }
        }
        assert_eq!(protected, 48);
        assert_eq!(compared > 0, model);
    }
}

#[test]
fn automation_hint_requires_two_fast_samples_on_one_connection_and_expires() {
    let mut reflex = enforcing();
    let mut fast = Flow::default();
    let mut neighbour = Flow::default();
    // First rejection after three fast gaps. No identity or automation verdict yet.
    for now in [0, 100, 250, 260] {
        assert!(!reflex.admit_flow(PEER, now, &mut fast).suspected_automation);
    }
    for now in (270..=1300).step_by(10) {
        reflex.admit_flow(PEER, now, &mut fast);
    }
    let denied = reflex.admit_flow(PEER, 1301, &mut fast);
    assert!(denied.rejected && denied.suspected_automation);
    let same_ip = reflex.admit_flow(PEER, 1302, &mut neighbour);
    assert!(same_ip.rejected && !same_ip.suspected_automation);
    assert!(
        !reflex
            .admit_flow(PEER, 12000, &mut fast)
            .suspected_automation
    );
    for now in 12001..12010 {
        assert!(!reflex.admit_flow(PEER, now, &mut fast).suspected_automation);
    }
}

#[test]
fn new_connections_do_not_mint_tokens_or_split_the_ip_budget() {
    let mut reflex = enforcing();
    for now in [0, 1000] {
        let mut accepted = 0;
        for _ in 0..64 {
            let admission = reflex.admit_flow(PEER, now, &mut Flow::default());
            accepted += usize::from(!admission.rejected);
        }
        assert_eq!(accepted, 2);
    }
}

fn burst(reflex: &mut Reflex, peer: IpAddr, at: u64) {
    for _ in 0..2 {
        assert!(!reflex.admit(peer, at).rejected);
    }
    assert!(reflex.admit(peer, at).rejected);
}

#[test]
fn delayed_model_needs_new_repeated_pressure_for_that_same_peer() {
    let mut reflex = enforcing();
    burst(&mut reflex, PEER, 0);
    burst(&mut reflex, PEER, 1000);
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    burst(&mut reflex, other, 20_000);
    burst(&mut reflex, other, 21_000);
    assert!(!reflex.admit(PEER, 21_000).rejected);
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 1000, 21_000),
        LeaseResult::StaleEvidence
    );
    burst(&mut reflex, PEER, 22_000);
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 1000, 22_000),
        LeaseResult::StaleEvidence
    );
    burst(&mut reflex, PEER, 23_000);
    assert_eq!(
        reflex.tighten(PEER, 1000, 23_010),
        LeaseResult::StaleEvidence
    );
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 1000, 23_010),
        LeaseResult::Revalidated {
            until_ms: 25_010,
            observed_ms: 23_000
        }
    );
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 1000, 23_011),
        LeaseResult::AlreadyActive
    );
    assert!(!reflex.admit(PEER, 23_500).rejected);
    let blocked = reflex.admit(PEER, 23_500);
    assert!(blocked.rejected);
    assert_eq!(blocked.model_baseline_rejected, Some(false));
    assert_eq!(
        reflex.admit(PEER, 23_500).model_baseline_rejected,
        Some(true)
    );
}

#[test]
fn lease_only_rejections_do_not_refresh_pressure() {
    let mut reflex = enforcing();
    burst(&mut reflex, PEER, 0);
    burst(&mut reflex, PEER, 1000);
    assert!(matches!(
        reflex.tighten(PEER, 1000, 1000),
        LeaseResult::Applied { .. }
    ));
    assert!(!reflex.admit(PEER, 2000).rejected);
    assert!(reflex.admit(PEER, 2000).rejected);
    assert!(reflex.admit(PEER, 2750).rejected);
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 1000, 3001),
        LeaseResult::StaleEvidence
    );
}

#[test]
fn cannot_rebind_delayed_review_to_recycled_peer_or_future_signal() {
    let mut reflex = enforcing();
    burst(&mut reflex, PEER, 0);
    for i in 2..=5 {
        reflex.admit(IpAddr::V4(Ipv4Addr::new(127, 0, 0, i)), 60_001);
    }
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 0, 60_001),
        LeaseResult::UntrackedPeer
    );
    burst(&mut reflex, PEER, 121_000);
    burst(&mut reflex, PEER, 122_000);
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 0, 122_000),
        LeaseResult::UntrackedPeer
    );
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 122_001, 122_000),
        LeaseResult::StaleEvidence
    );
    assert_eq!(
        reflex.revalidate_and_tighten(PEER, 121_000, 124_001),
        LeaseResult::StaleEvidence
    );
    assert!(matches!(
        reflex.revalidate_and_tighten(PEER, 121_000, 124_000),
        LeaseResult::Revalidated { .. }
    ));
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
