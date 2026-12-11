use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use blackwall_policy::{Budget, Mode, Policy, Rules};
use blackwall_reflex::Reflex;

fn main() {
    let budget = Budget {
        per_second: 100_000,
        burst: 500,
    };
    let mut reflex = Reflex::new(
        Policy::compile(
            Rules {
                mode: Mode::Enforce,
                per_peer: budget,
                overflow: budget,
                agent_limit: None,
            },
            false,
        )
        .unwrap(),
        1024,
    )
    .unwrap();
    let peers: Vec<_> = (1..=64)
        .map(|octet| IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)))
        .collect();
    let mut samples = Vec::with_capacity(2_000);
    const BATCH: usize = 512;
    for round in 0..2_100 {
        let start = Instant::now();
        for index in 0..BATCH {
            black_box(reflex.admit(
                black_box(peers[index % peers.len()]),
                black_box(round as u64),
            ));
        }
        if round >= 100 {
            samples.push(start.elapsed().as_nanos() as f64 / BATCH as f64);
        }
    }
    samples.sort_unstable_by(f64::total_cmp);
    println!(
        "Reflex time per decision from 2000 batches of {BATCH}: p50 {:.1} ns, p99 {:.1} ns",
        samples[1000], samples[1980]
    );
}
