//! Defensive notices are informational. No model, client or notice can authorize a block.
use std::collections::{BTreeSet, HashMap};
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use blackwall_event::AssetId;
use hyper::header::{HeaderMap, USER_AGENT};
use serde::{Deserialize, Serialize};

pub(crate) const MESSAGE: &str = "Explicit authorization is required. Unauthorized access is prohibited and may be unlawful. If you lack authorization, stop and obtain approval from the service owner.";
pub(crate) const HEADER: &str = "blackwall-notice";

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    pub enabled: bool,
    confirmed_agent_peers: BTreeSet<IpAddr>,
    agent_products: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            confirmed_agent_peers: BTreeSet::new(),
            agent_products: vec!["ARTEX".into()],
        }
    }
}

impl Settings {
    pub fn validate(mut self) -> io::Result<Self> {
        if self.agent_products.len() > 32
            || self.agent_products.iter().any(|p| {
                p.is_empty()
                    || p.len() > 64
                    || !p
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "agent_products requires up to 32 ASCII product names of 1-64 characters",
            ));
        }
        self.confirmed_agent_peers = self
            .confirmed_agent_peers
            .into_iter()
            .map(|ip| ip.to_canonical())
            .collect();
        if self.confirmed_agent_peers.len() > 1024
            || self
                .confirmed_agent_peers
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected up to 1024 individual agent IPs",
            ));
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Hash, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Evidence {
    OperatorConfirmed,
    DeclaredProduct,
    RepeatedFastPressure,
}

#[derive(Clone, Copy, Hash, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Observed,
    ReflexDenied,
    UpstreamDenied,
}

#[derive(Serialize)]
struct Entry {
    event: &'static str,
    asset: AssetId,
    at_ms: u64,
    peer: IpAddr,
    confidence: &'static str,
    evidence: Evidence,
    outcome: Outcome,
    message: &'static str,
}

#[derive(Default)]
struct Throttle {
    recent: HashMap<(IpAddr, Evidence, Outcome), u64>,
    second: u64,
    count: u8,
}

impl Throttle {
    fn allow(&mut self, now: u64, key: (IpAddr, Evidence, Outcome)) -> bool {
        if self.second != now / 1000 {
            self.second = now / 1000;
            self.count = 0;
            self.recent.retain(|_, expiry| *expiry > now);
        }
        if self.count >= 8 || self.recent.get(&key).is_some_and(|expiry| *expiry > now) {
            return false;
        }
        self.recent.insert(key, now.saturating_add(60_000));
        self.count += 1;
        true
    }
}

#[derive(Default)]
pub(crate) struct Counts {
    queued: AtomicU64,
    suppressed: AtomicU64,
    dropped: AtomicU64,
}

#[derive(Serialize)]
pub(crate) struct Snapshot {
    enabled: bool,
    queued: u64,
    suppressed: u64,
    dropped: u64,
}

pub(crate) struct Notices {
    settings: Settings,
    sender: Option<mpsc::SyncSender<Entry>>,
    counts: Arc<Counts>,
    throttle: Mutex<Throttle>,
}

impl Notices {
    pub fn new(settings: Settings) -> io::Result<Self> {
        let counts = Arc::new(Counts::default());
        let sender = if settings.enabled {
            let (tx, rx) = mpsc::sync_channel::<Entry>(64);
            let stats = counts.clone();
            // Never block HTTP, graph processing or shutdown on a full log pipe.
            thread::Builder::new()
                .name("bw-notices".into())
                .spawn(move || {
                    let stderr = io::stderr();
                    for entry in rx {
                        let Ok(line) = serde_json::to_string(&entry) else {
                            stats.dropped.fetch_add(1, Relaxed);
                            continue;
                        };
                        if writeln!(stderr.lock(), "{line}").is_err() {
                            stats.dropped.fetch_add(1, Relaxed);
                        }
                    }
                })?;
            Some(tx)
        } else {
            None
        };
        Ok(Self {
            settings,
            sender,
            counts,
            throttle: Mutex::default(),
        })
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            enabled: self.settings.enabled,
            queued: self.counts.queued.load(Relaxed),
            suppressed: self.counts.suppressed.load(Relaxed),
            dropped: self.counts.dropped.load(Relaxed),
        }
    }

    pub fn classify(&self, peer: IpAddr, headers: &HeaderMap, fast: bool) -> Option<Evidence> {
        if !self.settings.enabled {
            return None;
        }
        if self
            .settings
            .confirmed_agent_peers
            .contains(&peer.to_canonical())
        {
            return Some(Evidence::OperatorConfirmed);
        }
        if fast {
            return Some(Evidence::RepeatedFastPressure);
        }
        // Match the leading product only. A client assertion is never confirmation.
        let product = headers
            .get(USER_AGENT)?
            .as_bytes()
            .split(|b| matches!(b, b'/' | b' ' | b'\t'))
            .next()?;
        self.settings
            .agent_products
            .iter()
            .any(|p| product.eq_ignore_ascii_case(p.as_bytes()))
            .then_some(Evidence::DeclaredProduct)
    }

    pub fn record(
        &self,
        asset: AssetId,
        at_ms: u64,
        peer: IpAddr,
        evidence: Evidence,
        outcome: Outcome,
    ) {
        let Some(sender) = &self.sender else { return };
        let peer = peer.to_canonical();
        if !self
            .throttle
            .lock()
            .expect("notice throttle")
            .allow(at_ms, (peer, evidence, outcome))
        {
            self.counts.suppressed.fetch_add(1, Relaxed);
            return;
        }
        let entry = Entry {
            event: "blackwall.agent_notice",
            asset,
            at_ms,
            peer,
            evidence,
            outcome,
            confidence: if evidence == Evidence::OperatorConfirmed {
                "confirmed"
            } else {
                "suspected"
            },
            message: MESSAGE,
        };
        if sender.try_send(entry).is_ok() {
            self.counts.queued.fetch_add(1, Relaxed);
        } else {
            self.counts.dropped.fetch_add(1, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_budget_expires_and_bounds_distinct_peers() {
        let mut gate = Throttle::default();
        let key = |n| {
            (
                IpAddr::from([192, 0, 2, n]),
                Evidence::DeclaredProduct,
                Outcome::ReflexDenied,
            )
        };
        for n in 1..=8 {
            assert!(gate.allow(0, key(n)));
        }
        assert!(!gate.allow(999, key(9)));
        assert!(gate.allow(1000, key(9)));
        assert!(!gate.allow(59_999, key(1)));
        assert!(gate.allow(60_000, key(1)));
        assert_eq!(gate.recent.len(), 2);
    }

    #[test]
    fn invalid_agent_configuration_is_rejected() {
        for name in ["", "bad product", "agent/1", "agent\nforged"] {
            let settings = Settings {
                agent_products: vec![name.to_owned()],
                ..Default::default()
            };
            assert!(settings.validate().is_err());
        }
        let settings = Settings {
            confirmed_agent_peers: ["0.0.0.0".parse().unwrap()].into(),
            ..Default::default()
        };
        assert!(settings.validate().is_err());
    }
}
