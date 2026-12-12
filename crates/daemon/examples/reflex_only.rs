//! Control for the loopback soak test. Keep event recording but disable proposals.
use std::path::Path;

use blackwall_event::Signal;
use blackwall_graph::{Recommendation, StateGraph};
use blackwall_reflex::Agent;

struct NoProposals;

impl Agent for NoProposals {
    fn assess(&mut self, _: &StateGraph, _: Signal) -> Option<Recommendation> {
        None
    }
}

fn main() -> blackwall_daemon::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [config, socket] = args.as_slice() else {
        return Err("expected config and control socket".into());
    };
    blackwall_daemon::serve_with_agent(Path::new(config), Path::new(socket), NoProposals)
}
