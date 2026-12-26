use alloc::vec;
use alloc::vec::Vec;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::string::{String, ToString};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::jls::JlsUser;

use crate::log::trace;

const REPLAY_GENERATION_CAPACITY: usize = 32_768;
const REPLAY_WINDOW: Duration = Duration::from_secs(7200);

#[derive(Debug)]
struct ReplayGeneration {
    seen: HashSet<[u8; 32]>,
    rotated_at: Instant,
}

impl ReplayGeneration {
    fn new(now: Instant) -> Self {
        Self {
            seen: HashSet::new(),
            rotated_at: now,
        }
    }
}

/// Bounded two-generation anti-replay filter for authenticated JLS `ClientHello.random` values.
#[derive(Debug)]
pub(crate) struct JlsReplayFilter {
    current: ReplayGeneration,
    previous: ReplayGeneration,
}

impl Default for JlsReplayFilter {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            current: ReplayGeneration::new(now),
            previous: ReplayGeneration::new(now),
        }
    }
}

impl JlsReplayFilter {
    pub(crate) fn check_and_insert(&mut self, random: &[u8; 32]) -> bool {
        let now = Instant::now();
        if now.saturating_duration_since(self.previous.rotated_at) > REPLAY_WINDOW {
            self.previous.seen.clear();
        }
        if now.saturating_duration_since(self.current.rotated_at) > REPLAY_WINDOW {
            self.previous = core::mem::replace(&mut self.current, ReplayGeneration::new(now));
        }
        if self.current.seen.contains(random) || self.previous.seen.contains(random) {
            return false;
        }
        if self.current.seen.len() >= REPLAY_GENERATION_CAPACITY {
            self.previous = core::mem::replace(&mut self.current, ReplayGeneration::new(now));
        }
        self.current.seen.insert(*random);
        true
    }
}

/// Jls Server Configuration
#[derive(Clone, Debug, Default)]
pub struct JlsServerConfig {
    /// enable JLS or a fall back to normal TLS
    pub enable: bool,
    /// Jls password and iv
    pub users: Vec<JlsUser>,
    /// upstream address, for example, example.com:443
    /// If empty, forwarding will be disabled
    pub upstream_addr: Option<String>,
    /// server name for upstream, if empty, server name check will be skipped
    pub upstream_sni: Option<String>,
    /// Limit the rate of JLS forwarding
    /// This is not done in rustls but in quinn or tokio-rustls
    pub rate_limit: u64,
    pub(crate) replay_filter: Arc<Mutex<JlsReplayFilter>>,
}

impl JlsServerConfig {
    /// Create a new jls server configuration
    pub fn new(
        pwd: String,
        iv: String,
        upstream_addr: Option<String>,
        mut upstream_sni: Option<String>,
    ) -> Self {
        match upstream_addr.clone() {
            Some(addr) => {
                if let Err(_) = addr.parse::<SocketAddr>() {
                    if upstream_sni.is_none() {
                        upstream_sni = addr
                            .split(":")
                            .next()
                            .map(|s| s.to_string());
                    }
                }
            }
            None => {
                upstream_sni = None;
            }
        }
        JlsServerConfig {
            enable: true,
            users: vec![JlsUser::new(&pwd, &iv)],
            upstream_addr: upstream_addr,
            upstream_sni: upstream_sni,
            rate_limit: u64::MAX,
            replay_filter: Arc::new(Mutex::new(JlsReplayFilter::default())),
        }
    }

    /// Record an authenticated `ClientHello.random` and return `false` if it was replayed.
    pub(crate) fn record_non_replay(&self, random: &[u8; 32]) -> bool {
        match self.replay_filter.lock() {
            Ok(mut guard) => guard.check_and_insert(random),
            Err(poisoned) => poisoned.into_inner().check_and_insert(random),
        }
    }

    /// Share the anti-replay filter from an existing configuration across hot reloads.
    pub fn share_replay_filter_from(mut self, previous: &Self) -> Self {
        self.replay_filter = previous.replay_filter.clone();
        self
    }

    /// Verify whether client server name match upstream domain name
    pub(crate) fn check_server_name(&self, server_name: Option<&str>) -> bool {
        if let Some(upstream) = &self.upstream_sni {
            let ret = server_name == Some(upstream);
            trace!("[jls] server name mateches:{}", ret);
            return ret;
        } else {
            trace!("[jls] upstream sni not found");
            return true;
        }
    }
    /// Adding JLS config for a new user
    pub fn add_user(mut self, pwd: String, iv: String) -> Self {
        self.users.push(JlsUser::new(&pwd, &iv));
        self
    }
    /// setting upstream address and get default server name if viable
    pub fn with_upstream_addr(mut self, addr: String) -> Self {
        self.upstream_addr = Some(addr.clone());
        // If string is an ip address, we use this as the upstream sni
        if addr.parse::<SocketAddr>().is_err() && self.upstream_sni.is_none() {
            self.upstream_sni = addr
                .split(":")
                .next()
                .map(|s| s.to_string());
        }
        self
    }
    /// setting server name authentication check
    pub fn with_server_name(mut self, server_name: String) -> Self {
        self.upstream_sni = Some(server_name);
        self
    }
    /// setting rate limit for JLS forwarding
    pub fn with_rate_limit(mut self, rate_limit: u64) -> Self {
        self.rate_limit = rate_limit;
        self
    }
    /// Enable JLS
    pub fn enable(mut self, enable: bool) -> Self {
        self.enable = enable;
        self
    }
}
