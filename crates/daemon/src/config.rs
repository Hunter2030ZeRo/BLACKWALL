use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use blackwall_event::{Asset, AssetId, AssetKind, Dependency};
use blackwall_graph::{AssetGraph, StateGraph};
use blackwall_policy::{Policy, Rules};
use blackwall_reflex::Reflex;
use hyper::http::uri::Authority;
use serde::Deserialize;

use crate::Result;
use crate::dashboard::{Dashboard, DashboardConfig};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listener: SocketAddr,
    upstream: SocketAddr,
    #[serde(default)]
    upstream_host: Option<String>,
    protected_asset: AssetId,
    assets: Vec<Asset>,
    #[serde(default)]
    dependencies: Vec<Dependency>,
    policy: Rules,
    #[serde(default)]
    access_routes: Vec<AccessRoute>,
    #[serde(default)]
    agent_notice: crate::notice::Settings,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    dashboard: Option<DashboardConfig>,
    #[serde(default)]
    cerebral: Option<blackwall_cerebral::Config>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Limits {
    pub peer_sets: usize,
    pub event_capacity: usize,
    pub max_connections: usize,
    request_header_timeout_ms: u64,
    upstream_header_timeout_ms: u64,
}

impl Limits {
    pub fn request_header_timeout(&self) -> Duration {
        Duration::from_millis(self.request_header_timeout_ms)
    }

    pub fn upstream_header_timeout(&self) -> Duration {
        Duration::from_millis(self.upstream_header_timeout_ms)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            peer_sets: 1024,
            event_capacity: 1024,
            max_connections: 256,
            request_header_timeout_ms: 5_000,
            upstream_header_timeout_ms: 15_000,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessRoute {
    pub method: String,
    pub path: String,
    pub request: Option<Contract>,
    pub response: Option<Contract>,
    pub semantic: Option<crate::semantic::Rules>,
    pub containment_ms: Option<u64>,
    #[serde(default)]
    pub continuous_read: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Contract {
    pub media_type: Option<String>,
    pub max_bytes: Option<u64>,
}

impl Contract {
    fn valid(&self) -> bool {
        (self.media_type.is_some() || self.max_bytes.is_some())
            && self
                .max_bytes
                .is_none_or(|n| (1..=16 * 1024 * 1024).contains(&n))
            && self.media_type.as_ref().is_none_or(|s| {
                let token = |v: &str| {
                    !v.is_empty()
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
                };
                s.len() <= 127 && s.split_once('/').is_some_and(|(a, b)| token(a) && token(b))
            })
    }
}

pub(crate) struct Compiled {
    pub access_routes: Vec<AccessRoute>,
    pub listener: SocketAddr,
    pub upstream: SocketAddr,
    pub upstream_host: Option<Authority>,
    pub asset: AssetId,
    pub dependency_assets: Vec<AssetId>,
    pub policy: Policy,
    pub agent_notice: crate::notice::Settings,
    pub limits: Limits,
    pub graph: StateGraph,
    pub reflex: Reflex,
    pub dashboard: Option<Dashboard>,
    pub cerebral: Option<crate::model::Settings>,
    pub config_path: std::path::PathBuf,
}

impl Config {
    fn read(config: &Path) -> Result<Self> {
        const MAX_CONFIG: usize = 128 * 1024;
        let mut content = Vec::new();
        File::open(config)?
            .take(MAX_CONFIG as u64 + 1)
            .read_to_end(&mut content)?;
        if content.len() > MAX_CONFIG {
            return Err(invalid("configuration exceeds 128 KiB").into());
        }
        Ok(serde_json::from_slice(&content)?)
    }
}

pub fn read_cerebral(path: &Path) -> Result<Option<crate::model::Settings>> {
    Config::read(path)?
        .cerebral
        .map(crate::model::Settings::build)
        .transpose()
}

impl Compiled {
    pub fn read(config: &Path) -> Result<Self> {
        let parsed = Config::read(config)?;
        let graph = AssetGraph::new(parsed.assets, parsed.dependencies).map_err(invalid)?;
        let protected = graph
            .asset(parsed.protected_asset)
            .filter(|asset| asset.kind == AssetKind::Service)
            .ok_or_else(|| invalid("protected_asset must identify a known service"))?;
        let dependency_assets = graph
            .assets()
            .filter_map(|asset| (asset.kind == AssetKind::Dependency).then_some(asset.id))
            .collect();
        let listen_ip = parsed.listener.ip().to_canonical();
        let upstream_ip = parsed.upstream.ip().to_canonical();
        let targets_listener = parsed.upstream.port() == parsed.listener.port()
            && (listen_ip.is_unspecified() || upstream_ip == listen_ip);
        if parsed.upstream.port() == 0
            || upstream_ip.is_unspecified()
            || targets_listener
            || matches!(parsed.upstream, SocketAddr::V6(address) if address.scope_id() != 0)
        {
            return Err(invalid(
                "upstream must be an unscoped numeric endpoint distinct from the listener",
            )
            .into());
        }
        if !(1..=4096).contains(&parsed.limits.max_connections)
            || !(100..=120_000).contains(&parsed.limits.request_header_timeout_ms)
            || !(100..=120_000).contains(&parsed.limits.upstream_header_timeout_ms)
        {
            return Err(invalid(
                "limits require 1–4096 connections and header timeouts of 100–120000 ms",
            )
            .into());
        }
        let upstream_host = parsed
            .upstream_host
            .map(|value| -> Result<Authority> {
                let authority: Authority = value.parse()?;
                if authority.host().is_empty() || value.contains('@') {
                    return Err(invalid("upstream_host requires a hostname or address").into());
                }
                Ok(authority)
            })
            .transpose()?;
        if parsed.access_routes.len() > 16
            || parsed.access_routes.iter().enumerate().any(|(i, r)| {
                !matches!(
                    r.method.as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
                ) || r.path.len() > 512
                    || !r.path.starts_with('/')
                    || r.path.contains(['?', '#'])
                    || r.path.bytes().any(|b| !b.is_ascii_graphic())
                    || parsed.access_routes[..i]
                        .iter()
                        .any(|other| other.method == r.method && other.path == r.path)
            })
        {
            return Err(invalid(
                "access_routes requires up to 16 distinct method and exact path pairs",
            )
            .into());
        }
        if parsed.access_routes.iter().any(|r| {
            r.semantic.as_ref().is_some_and(|s| !s.valid())
                || r.containment_ms
                    .is_some_and(|ms| !(6000..=60000).contains(&ms))
                || r.request.iter().chain(&r.response).any(|c| !c.valid())
        }) {
            return Err(invalid("invalid semantic rules, route contract (media_type or max_bytes 1..16777216) or containment_ms outside 6000..60000").into());
        }
        if parsed.access_routes.iter().any(|r| {
            r.continuous_read
                && !r
                    .semantic
                    .as_ref()
                    .is_some_and(|s| s.is_read() && s.decisions.is_some())
        }) {
            return Err(
                invalid("continuous_read requires read semantics and service decisions").into(),
            );
        }
        if !valid_workflows(&parsed.access_routes) {
            return Err(invalid("workflow requires contiguous flow IDs and 2..8 distinct ordered write steps with matching object and key fields").into());
        }
        let policy = Policy::compile(parsed.policy, protected.critical).map_err(invalid)?;
        let reflex = Reflex::new(policy, parsed.limits.peer_sets).map_err(invalid)?;
        let graph = StateGraph::new(graph, parsed.limits.event_capacity).map_err(invalid)?;
        let dashboard = parsed
            .dashboard
            .map(|dashboard| Dashboard::load(dashboard, config))
            .transpose()?;
        Ok(Self {
            access_routes: parsed.access_routes,
            config_path: config.to_owned(),
            agent_notice: parsed.agent_notice.validate()?,
            cerebral: parsed
                .cerebral
                .map(crate::model::Settings::build)
                .transpose()?,
            listener: parsed.listener,
            upstream: parsed.upstream,
            upstream_host,
            asset: parsed.protected_asset,
            dependency_assets,
            policy,
            limits: parsed.limits,
            graph,
            reflex,
            dashboard,
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn valid_workflows(routes: &[AccessRoute]) -> bool {
    let mut groups = std::collections::BTreeMap::new();
    for route in routes {
        let Some(rules) = &route.semantic else {
            continue;
        };
        let Some(w) = &rules.workflow else { continue };
        let (first, steps) = groups.entry(w.flow).or_insert((rules, 0u16));
        let bit = 1u16 << w.step;
        if route.method == "GET" || *steps & bit != 0 || !rules.compatible_flow(first) {
            return false;
        }
        *steps |= bit;
    }
    groups
        .into_iter()
        .enumerate()
        .all(|(idx, (flow, (_, mask)))| {
            idx == flow as usize && mask >= 3 && (mask & (mask + 1)) == 0
        })
}
