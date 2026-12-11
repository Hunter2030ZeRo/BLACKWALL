#![forbid(unsafe_code)]

mod agent;
mod graph;
mod parallel;

pub use agent::{Agent, CorrelationAgent, Rationale, Recommendation};
pub use graph::{
    AssetGraph, AssetState, EventId, EventKind, EventRecord, Execution, Snapshot, StateGraph,
};
pub use parallel::{AgentFinding, AgentRole, AgentStatus, ParallelAgent};
