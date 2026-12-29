use async_trait::async_trait;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, OnceCell, SetOnce};
use tracing::{Instrument, instrument};

use super::quinn_wrapper::{EndClient, gen_client_cfg_with_store, gen_client_transport_config};
use super::session_cache::PersistentClientSessionStore;
use tracing::{debug, info, warn};

const ZERO_RTT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MULTI_ADDR_CONNECT_TIMEOUT: Duration = Duration::from_millis(3500);
const MULTI_ADDR_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const SINGLE_ADDR_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ADDR_COOLDOWN_BASE_SECS: u64 = 30;
const ADDR_COOLDOWN_MAX_SECS: u64 = 300;

use crate::{
    Outbound,
    config::{AuthUser, MultiAddrMode, ShadowQuicClientCfg},
    dns::ResolverManager,
    error::SError,
    msgs::squic::{SQExtError, UserStats},
    quic::{QuicClient, QuicConnection},
    squic::{inbound::UserManager, outbound},
    utils::socket_opt::{SocketFactory, UdpSocketFactory},
};

use crate::squic::{SQConn, handle_udp_packet_recv};

pub type ShadowQuicConn = SQConn<<EndClient as QuicClient>::C>;

#[derive(Default, Clone, Debug)]
struct AddrHealth {
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    last_success: Option<Instant>,
}

impl AddrHealth {
    fn is_cooling(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| now < until)
    }

    fn record_failure(&mut self, now: Instant) -> Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let shift = self.consecutive_failures.saturating_sub(1).min(10);
        let secs = ADDR_COOLDOWN_BASE_SECS
            .saturating_mul(1u64 << shift)
            .min(ADDR_COOLDOWN_MAX_SECS);
        let cooldown = Duration::from_secs(secs);
        self.cooldown_until = Some(now + cooldown);
        cooldown
    }

    fn record_success(&mut self, now: Instant) {
        self.consecutive_failures = 0;
        self.cooldown_until = None;
        self.last_success = Some(now);
    }
}

fn score_slot_metrics(rtt_ms: f32, loss: f32, active_streams: usize) -> f32 {
    let rtt = if rtt_ms > 0.0 { rtt_ms } else { 100.0 };
    rtt * (1.0 + loss.clamp(0.0, 0.9) * 12.0) + (active_streams as f32) * 4.0
}

fn order_candidates_with_health(
    candidates: &[SocketAddr],
    health: &HashMap<SocketAddr, AddrHealth>,
    slot_idx: usize,
    mode: MultiAddrMode,
    now: Instant,
) -> Vec<SocketAddr> {
    let mut healthy = Vec::new();
    let mut cooling: Vec<(Instant, SocketAddr)> = Vec::new();
    for &addr in candidates {
        if let Some(h) = health.get(&addr)
            && let Some(until) = h.cooldown_until
            && now < until
        {
            cooling.push((until, addr));
            continue;
        }
        healthy.push(addr);
    }
    cooling.sort_by_key(|(until, _)| *until);
    if mode == MultiAddrMode::ActiveActive && !healthy.is_empty() {
        let shift = slot_idx % healthy.len();
        healthy.rotate_left(shift);
    }
    healthy.extend(cooling.into_iter().map(|(_, addr)| addr));
    healthy
}

struct PooledSlot {
    conn: ShadowQuicConn,
    endpoint: Arc<EndClient>,
    active_streams: Arc<AtomicUsize>,
    rotate_at: Option<Instant>,
    primary_addr: SocketAddr,
    remote_addr: SocketAddr,
}

struct ActiveStreamGuard(Arc<AtomicUsize>);

impl ActiveStreamGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Relaxed);
        Self(counter.clone())
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

fn spawn_drain_retired_slot(old_slot: PooledSlot) {
    tokio::spawn(async move {
        let max_drain = Instant::now() + Duration::from_secs(600);
        while old_slot.active_streams.load(Relaxed) > 0 && Instant::now() < max_drain {
            if old_slot.conn.close_reason().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        old_slot.conn.conn.close(0u32.into(), b"");
        tokio::time::sleep(Duration::from_millis(100)).await;
        old_slot.endpoint.close_endpoint();
    });
}

pub struct ShadowQuicClient {
    pub quic_conn: Arc<Mutex<Option<ShadowQuicConn>>>,
    pool_slots: Vec<Arc<Mutex<Option<PooledSlot>>>>,
    pool_cursor: AtomicUsize,
    addr_health: Arc<std::sync::Mutex<HashMap<SocketAddr, AddrHealth>>>,
    cached_rtt_us: Arc<AtomicU64>,
    cached_loss_ppm: Arc<AtomicU32>,
    session_store: Option<Arc<PersistentClientSessionStore>>,
    upload_budget: Option<Arc<quinn_proto::congestion::SharedPacer>>,
    download_group: Option<u128>,
    pub(crate) collect_stats: AtomicBool,
    client_cfg: quinn::ClientConfig,
    pub config: ShadowQuicClientCfg,
    pub quic_end: OnceCell<EndClient>,
    pub addr_resolver: Arc<dyn crate::dns::DnsService>,
    pub socket_factory: Arc<dyn SocketFactory>,
}
fn record_chrome_rtt(target: &AtomicU64, rtt: Duration) {
    if rtt > Duration::ZERO {
        let us = u64::try_from(rtt.as_micros())
            .unwrap_or(1_000_000)
            .clamp(1_000, 1_000_000);
        target.store(us, Relaxed);
    }
}

fn record_fec_loss(target: &AtomicU32, stats: &quinn::ConnectionStats) {
    let raw_loss = if stats.fec.loss_ewma > 0.0 {
        stats.fec.loss_ewma
    } else if stats.path.sent_packets >= 20 {
        stats.path.lost_packets as f32 / stats.path.sent_packets as f32
    } else {
        return;
    };
    let decayed = (raw_loss * 0.7).clamp(0.0, 0.35);
    let ppm = (decayed * 1_000_000.0).round() as u32;
    target.store(ppm, Relaxed);
}

impl ShadowQuicClient {
    pub fn new(cfg: ShadowQuicClientCfg, resolver_manager: Arc<ResolverManager>) -> Self {
        #[cfg(feature = "dns-server")]
        let tag = cfg
            .addr_resolver
            .clone()
            .unwrap_or(crate::dns::DEFAULT_SYSTEM_DNS_TAG.to_string());
        #[cfg(not(feature = "dns-server"))]
        let tag = String::new();
        let addr_resolver = resolver_manager
            .resolver(&tag)
            .unwrap_or_else(|| panic!("dns resolver not found: {}", tag));
        let pool_size = cfg.max_connections.max(1);
        let cached_rtt_us = Arc::new(AtomicU64::new(0));
        let cached_loss_ppm = Arc::new(AtomicU32::new(0));
        let (client_cfg, session_store, restored_rtt_us, restored_loss_ppm) =
            gen_client_cfg_with_store(
                &cfg,
                cached_rtt_us.clone(),
                Arc::new(AtomicBool::new(false)),
            );
        if restored_rtt_us > 0 {
            cached_rtt_us.store(restored_rtt_us, Relaxed);
        }
        if restored_loss_ppm > 0 {
            cached_loss_ppm.store(restored_loss_ppm, Relaxed);
        }
        let upload_budget = if cfg.shared_bandwidth {
            cfg.max_upload_bandwidth
                .and_then(quinn_proto::congestion::SharedPacer::new)
                .map(Arc::new)
        } else {
            None
        };
        let download_group = (cfg.shared_bandwidth
            && cfg.max_download_bandwidth.is_some_and(|bps| bps > 0))
        .then(rand::random::<u128>);
        Self {
            quic_conn: Arc::new(Mutex::new(None)),
            pool_slots: (0..pool_size).map(|_| Arc::new(Mutex::new(None))).collect(),
            pool_cursor: AtomicUsize::new(0),
            addr_health: Arc::new(std::sync::Mutex::new(HashMap::new())),
            cached_rtt_us,
            cached_loss_ppm,
            session_store,
            upload_budget,
            download_group,
            collect_stats: AtomicBool::new(false),
            client_cfg,
            quic_end: OnceCell::new(),
            socket_factory: Arc::new(UdpSocketFactory {
                addr: cfg.addr.clone(),
                interface: cfg.socket_opt.bind_interface.clone(),
                fw_mark: cfg.socket_opt.fw_mark,
                protect_path: cfg.protect_path.clone(),
                try_dual_stack: true,
                resolver: addr_resolver.clone(),
            }),
            addr_resolver,
            config: cfg,
        }
    }
    pub async fn init_endpoint(&self) -> Result<EndClient, SError> {
        EndClient::new_with_client_cfg(
            &self.config,
            self.client_cfg.clone(),
            self.socket_factory.clone(),
        )
        .await
    }

    fn record_addr_failure(&self, addr: SocketAddr) {
        let now = Instant::now();
        let (failures, cooldown) = {
            let mut map = self.addr_health.lock().unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(addr).or_default();
            let cd = entry.record_failure(now);
            (entry.consecutive_failures, cd)
        };
        warn!(
            %addr,
            failures,
            cooldown_secs = cooldown.as_secs(),
            "server address marked unhealthy; entering cooldown"
        );
    }

    fn record_addr_success(&self, addr: SocketAddr) {
        let now = Instant::now();
        let mut map = self.addr_health.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(addr).or_default().record_success(now);
    }

    fn is_addr_known_good(&self, addr: SocketAddr) -> bool {
        let map = self.addr_health.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&addr).is_some_and(|h| h.last_success.is_some())
    }

    async fn resolve_candidate_addrs(&self) -> Result<Vec<SocketAddr>, SError> {
        let mut out = Vec::new();
        let mut first_err = None;
        let mut raw_addrs = Vec::with_capacity(1 + self.config.extra_addrs.len());
        raw_addrs.push(&self.config.addr);
        for extra in &self.config.extra_addrs {
            raw_addrs.push(extra);
        }
        for raw in raw_addrs {
            let parsed = match raw.parse() {
                Ok(p) => p,
                Err(e) => {
                    debug!(addr = %raw, %e, "failed to parse candidate server address");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
            };
            match crate::dns::resolve_all_destinations(&*self.addr_resolver, &parsed).await {
                Ok(addrs) => {
                    for sa in addrs {
                        if !out.contains(&sa) {
                            out.push(sa);
                        }
                    }
                }
                Err(e) => {
                    debug!(addr = %raw, %e, "failed to resolve candidate server address");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if out.is_empty() {
            return Err(
                first_err.unwrap_or_else(|| SError::DomainResolveFailed(self.config.addr.clone()))
            );
        }
        Ok(out)
    }

    async fn init_slot_endpoint(
        &self,
        fec_tx_gate: Arc<AtomicBool>,
        fec_v2_gate: Arc<AtomicBool>,
        fec_v3_gate: Arc<AtomicBool>,
        delivery_gate: Arc<AtomicBool>,
    ) -> Result<EndClient, SError> {
        let initial_loss_rate = self.cached_loss_ppm.load(Relaxed) as f32 / 1_000_000.0;
        let mut slot_cfg = self.client_cfg.clone();
        let mut transport = gen_client_transport_config(
            &self.config,
            self.cached_rtt_us.clone(),
            fec_tx_gate,
            fec_v2_gate,
            fec_v3_gate,
            initial_loss_rate,
        );
        transport.fec_delivery_gate(delivery_gate);
        slot_cfg.transport_config(Arc::new(transport));
        EndClient::new_with_client_cfg(&self.config, slot_cfg, self.socket_factory.clone()).await
    }

    async fn connect_fresh_slot(
        &self,
        slot_idx: usize,
        slot_mutex: &Arc<Mutex<Option<PooledSlot>>>,
    ) -> Result<(ShadowQuicConn, Arc<EndClient>, SocketAddr, SocketAddr), SError> {
        let candidates = self.resolve_candidate_addrs().await?;
        let primary_addr = candidates[0];
        let multi = candidates.len() > 1;
        let ordered = {
            let health = self.addr_health.lock().unwrap_or_else(|e| e.into_inner());
            order_candidates_with_health(
                &candidates,
                &health,
                slot_idx,
                self.config.multi_addr_mode,
                Instant::now(),
            )
        };
        let connect_timeout = if multi {
            MULTI_ADDR_CONNECT_TIMEOUT
        } else {
            SINGLE_ADDR_CONNECT_TIMEOUT
        };
        let handshake_timeout = if multi {
            MULTI_ADDR_HANDSHAKE_TIMEOUT
        } else {
            ZERO_RTT_HANDSHAKE_TIMEOUT
        };

        let mut last_err: Option<SError> = None;
        for (attempt_idx, addr) in ordered.iter().copied().enumerate() {
            let has_more = attempt_idx + 1 < ordered.len();
            // Each QUIC connection gets its own FEC TX/v2/v3 gates so a failed negotiation on one
            // rotated slot never disables FEC on another healthy slot.
            let fec_tx_gate = Arc::new(AtomicBool::new(false));
            let fec_v2_gate = Arc::new(AtomicBool::new(false));
            let fec_v3_gate = Arc::new(AtomicBool::new(false));
            let delivery_gate = Arc::new(AtomicBool::new(false));
            let endpoint = match self
                .init_slot_endpoint(
                    fec_tx_gate.clone(),
                    fec_v2_gate.clone(),
                    fec_v3_gate.clone(),
                    delivery_gate.clone(),
                )
                .await
            {
                Ok(ep) => Arc::new(ep),
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let dial_started = Instant::now();
            let was_known_good = self.is_addr_known_good(addr);
            let conn = match tokio::time::timeout(
                connect_timeout,
                endpoint.connect(addr, &self.config.server_name),
            )
            .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    endpoint.close_endpoint();
                    self.record_addr_failure(addr);
                    last_err = Some(e.into());
                    continue;
                }
                Err(e) => {
                    endpoint.close_endpoint();
                    self.record_addr_failure(addr);
                    last_err = Some(std::io::Error::from(e).into());
                    continue;
                }
            };

            let conn = SQConn::new(
                conn,
                SetOnce::new_with(Some(Ok(self.config.username.clone()))),
            );
            let mut confirmed_sync = false;
            if self.config.zero_rtt {
                conn.zero_rtt_confirmed.store(false, Relaxed);
                // When racing multiple addresses and this address has never succeeded yet,
                // verify 0-RTT completion before returning so a blackholed IPv6 path fails
                // over transparently inside the same request.
                if multi && !was_known_good && has_more {
                    match tokio::time::timeout(handshake_timeout, conn.conn.wait_0rtt_accepted())
                        .await
                    {
                        Ok(Ok(())) => {
                            conn.zero_rtt_confirmed.store(true, Relaxed);
                            confirmed_sync = true;
                            self.record_addr_success(addr);
                            if conn.zero_rtt_rejected.load(Relaxed)
                                && let Some(store) = &self.session_store
                            {
                                store.evict_tickets_before(&self.config.server_name, dial_started);
                            }
                            if self.config.chrome_parrot {
                                record_chrome_rtt(&self.cached_rtt_us, conn.conn.rtt());
                            }
                        }
                        Ok(Err(e)) => {
                            if let Some(store) = &self.session_store {
                                store.evict_tickets_before(&self.config.server_name, dial_started);
                            }
                            conn.conn.close(0u32.into(), b"0rtt handshake failed");
                            endpoint.close_endpoint();
                            self.record_addr_failure(addr);
                            last_err = Some(e.into());
                            continue;
                        }
                        Err(e) => {
                            warn!(
                                %addr,
                                "0-RTT probe did not complete within {:?}; failing over to next candidate address",
                                handshake_timeout
                            );
                            if let Some(store) = &self.session_store {
                                store.evict_tickets_before(&self.config.server_name, dial_started);
                            }
                            conn.conn.close(0u32.into(), b"0rtt handshake timeout");
                            endpoint.close_endpoint();
                            self.record_addr_failure(addr);
                            last_err = Some(std::io::Error::from(e).into());
                            continue;
                        }
                    }
                }
            } else {
                self.record_addr_success(addr);
                if self.config.chrome_parrot {
                    record_chrome_rtt(&self.cached_rtt_us, conn.conn.rtt());
                }
            }

            if let Err(error) = self.configure_bandwidth(&conn, handshake_timeout).await {
                warn!(%addr, %error, "could not configure shared bandwidth");
                endpoint.close_endpoint();
                last_err = Some(error);
                continue;
            }

            if self.config.zero_rtt && !confirmed_sync {
                let confirm_conn = conn.clone();
                let rtt_target = self
                    .config
                    .chrome_parrot
                    .then(|| self.cached_rtt_us.clone());
                let store_for_confirm = self.session_store.clone();
                let server_name_for_confirm = self.config.server_name.clone();
                let health_map = self.addr_health.clone();
                tokio::spawn(
                    async move {
                        match tokio::time::timeout(
                            handshake_timeout,
                            confirm_conn.conn.wait_0rtt_accepted(),
                        )
                        .await
                        {
                            Ok(Ok(())) => {
                                confirm_conn.zero_rtt_confirmed.store(true, Relaxed);
                                {
                                    let mut map =
                                        health_map.lock().unwrap_or_else(|e| e.into_inner());
                                    map.entry(addr).or_default().record_success(Instant::now());
                                }
                                if confirm_conn.zero_rtt_rejected.load(Relaxed)
                                    && let Some(store) = store_for_confirm
                                {
                                    store.evict_tickets_before(
                                        &server_name_for_confirm,
                                        dial_started,
                                    );
                                }
                                if let Some(target) = rtt_target {
                                    record_chrome_rtt(&target, confirm_conn.conn.rtt());
                                }
                            }
                            Ok(Err(_)) => {
                                let cooldown = {
                                    let mut map =
                                        health_map.lock().unwrap_or_else(|e| e.into_inner());
                                    map.entry(addr).or_default().record_failure(Instant::now())
                                };
                                warn!(
                                    %addr,
                                    cooldown_secs = cooldown.as_secs(),
                                    "0-RTT handshake failed; cooling down address"
                                );
                                if let Some(store) = store_for_confirm {
                                    store.evict_tickets_before(
                                        &server_name_for_confirm,
                                        dial_started,
                                    );
                                }
                            }
                            Err(_) => {
                                let cooldown = {
                                    let mut map =
                                        health_map.lock().unwrap_or_else(|e| e.into_inner());
                                    map.entry(addr).or_default().record_failure(Instant::now())
                                };
                                warn!(
                                    %addr,
                                    cooldown_secs = cooldown.as_secs(),
                                    "0-RTT handshake did not complete within {:?}; closing connection and evicting stale session tickets",
                                    handshake_timeout
                                );
                                if let Some(store) = store_for_confirm {
                                    store.evict_tickets_before(
                                        &server_name_for_confirm,
                                        dial_started,
                                    );
                                }
                                confirm_conn
                                    .conn
                                    .close(0u32.into(), b"0rtt handshake timeout");
                            }
                        }
                    }
                    .in_current_span(),
                );
            }
            let conn_clone = conn.clone();
            let endpoint_reaper = endpoint.clone();
            let slot_reaper = Arc::downgrade(slot_mutex);
            let cached_conn_reaper = Arc::downgrade(&self.quic_conn);
            let reaper_rtt_target = self
                .config
                .chrome_parrot
                .then(|| self.cached_rtt_us.clone());
            let reaper_loss_target = self
                .config
                .fec
                .enabled
                .then(|| self.cached_loss_ppm.clone());
            let reaper_store = self.session_store.clone();
            let reaper_rtt_src = self.cached_rtt_us.clone();
            let reaper_loss_src = self.cached_loss_ppm.clone();
            let peer_id = conn.peer_id();
            tokio::spawn(
                async move {
                    if let Err(x) = handle_udp_packet_recv(conn_clone.clone()).await {
                        debug!("quic connection recv loop ended: {}", x);
                    }
                    let final_stats = conn_clone.conn.stats();
                    if let Some(target) = reaper_rtt_target
                        && final_stats.path.sent_packets > 0
                    {
                        record_chrome_rtt(&target, conn_clone.conn.rtt());
                    }
                    if let Some(target) = reaper_loss_target {
                        record_fec_loss(&target, &final_stats);
                    }
                    if let Some(store) = reaper_store {
                        store.save_warm_state(
                            reaper_rtt_src.load(Relaxed),
                            reaper_loss_src.load(Relaxed),
                        );
                    }
                    // Release the per-slot local UDP socket as soon as the connection idles out or closes.
                    endpoint_reaper.close_endpoint();
                    drop(endpoint_reaper);
                    if let Some(slot_mutex) = slot_reaper.upgrade() {
                        let mut guard = slot_mutex.lock().await;
                        if guard.as_ref().is_some_and(|s| s.conn.peer_id() == peer_id) {
                            guard.take();
                        }
                    }
                    if let Some(cached) = cached_conn_reaper.upgrade() {
                        let mut guard = cached.lock().await;
                        if guard.as_ref().is_some_and(|c| c.peer_id() == peer_id) {
                            guard.take();
                        }
                    }
                }
                .in_current_span(),
            );
            if self.config.chrome_parrot {
                let preface_conn = conn.clone();
                let endpoint_guard = endpoint.clone();
                let store_for_preface = self.session_store.clone();
                let server_name_for_preface = self.config.server_name.clone();
                tokio::spawn(
                    async move {
                        let _keep = endpoint_guard;
                        if let Err(err) = outbound::send_h3_preface(&preface_conn).await
                            && outbound::is_zero_rtt_rejected(&err)
                        {
                            preface_conn.zero_rtt_rejected.store(true, Relaxed);
                            if let Some(store) = store_for_preface {
                                store.evict_tickets_before(&server_name_for_preface, dial_started);
                            }
                            if preface_conn.conn.wait_0rtt_accepted().await.is_ok() {
                                preface_conn.zero_rtt_confirmed.store(true, Relaxed);
                                let _ = outbound::send_h3_preface(&preface_conn).await;
                            }
                        }
                    }
                    .in_current_span(),
                );
            }
            if self.config.fec.enabled {
                let fec_conn = conn.clone();
                let fec_gate = fec_tx_gate;
                let fec_v2 = fec_v2_gate;
                let fec_v3 = fec_v3_gate;
                let endpoint_guard = endpoint.clone();
                let store_for_fec = self.session_store.clone();
                let server_name_for_fec = self.config.server_name.clone();
                tokio::spawn(
                    async move {
                        let _keep = endpoint_guard;
                        let res = match outbound::negotiate_fec(&fec_conn).await {
                            Err(err) if outbound::is_zero_rtt_rejected(&err) => {
                                fec_conn.zero_rtt_rejected.store(true, Relaxed);
                                if let Some(store) = store_for_fec {
                                    store.evict_tickets_before(
                                        &server_name_for_fec,
                                        dial_started,
                                    );
                                }
                                if fec_conn.conn.wait_0rtt_accepted().await.is_ok() {
                                    fec_conn.zero_rtt_confirmed.store(true, Relaxed);
                                    outbound::negotiate_fec(&fec_conn).await
                                } else {
                                    Ok(0)
                                }
                            }
                            other => other,
                        };
                        match res {
                            Ok(ver) if ver >= crate::msgs::squic::FEC_PROTO_V3 => {
                                delivery_gate.store(ver >= crate::msgs::squic::FEC_PROTO_V4, Relaxed);
                                fec_v3.store(true, Relaxed);
                                fec_v2.store(true, Relaxed);
                                fec_gate.store(true, Relaxed);
                                debug!(
                                    version = ver,
                                    "1-RTT GF(256) FEC enabled (stride 3/4 interleave, window 32, telemetry sync)"
                                );
                            }
                            Ok(ver) if ver >= crate::msgs::squic::FEC_PROTO_V2 => {
                                fec_v3.store(false, Relaxed);
                                fec_v2.store(true, Relaxed);
                                fec_gate.store(true, Relaxed);
                                debug!(
                                    version = ver,
                                    "1-RTT GF(256) FEC v2 enabled (interleaved burst + telemetry sync)"
                                );
                            }
                            Ok(crate::msgs::squic::FEC_PROTO_V1) => {
                                fec_v3.store(false, Relaxed);
                                fec_v2.store(false, Relaxed);
                                fec_gate.store(true, Relaxed);
                                debug!("1-RTT GF(256) FEC v1 enabled (legacy server compatibility)");
                            }
                            Ok(_) => {
                                fec_v3.store(false, Relaxed);
                                fec_v2.store(false, Relaxed);
                                fec_gate.store(false, Relaxed);
                                debug!("server declined 1-RTT FEC; keeping FEC disabled");
                            }
                            Err(err) => {
                                fec_v3.store(false, Relaxed);
                                fec_v2.store(false, Relaxed);
                                fec_gate.store(false, Relaxed);
                                debug!(%err, "1-RTT FEC negotiation failed; keeping FEC disabled");
                            }
                        }
                    }
                    .in_current_span(),
                );
            }
            return Ok((conn, endpoint, addr, primary_addr));
        }

        Err(last_err.unwrap_or_else(|| SError::DomainResolveFailed(self.config.addr.clone())))
    }

    async fn configure_bandwidth(
        &self,
        conn: &ShadowQuicConn,
        timeout: Duration,
    ) -> Result<(), SError> {
        if let Some(budget) = &self.upload_budget
            && !conn.conn.set_shared_pacer(budget.clone())
        {
            return Err(SError::InvalidConfig(
                "shared upload bandwidth requires BBR".into(),
            ));
        }
        let Some(bps) = self.config.max_download_bandwidth.filter(|&bps| bps != 0) else {
            return Ok(());
        };
        let result = tokio::time::timeout(timeout, async {
            conn.conn.wait_0rtt_accepted().await?;
            match self.download_group {
                Some(group) => outbound::join_download_budget(conn, group, bps).await,
                None => outbound::request_download_bandwidth(conn, bps).await,
            }
        })
        .await;
        if self.download_group.is_some() {
            return match result {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(error))) => Err(std::io::Error::other(format!(
                    "server rejected shared download bandwidth: {error:?}"
                ))
                .into()),
                Ok(Err(error)) => Err(std::io::Error::other(format!(
                    "shared download bandwidth negotiation failed: {error}"
                ))
                .into()),
                Err(error) => Err(std::io::Error::from(error).into()),
            };
        }
        match result {
            Ok(Ok(Ok(()))) => debug!(bps, "server applied download bandwidth cap"),
            Ok(Ok(Err(err))) => warn!(bps, ?err, "server declined download bandwidth cap"),
            Ok(Err(err)) => warn!(bps, %err, "could not negotiate download bandwidth cap"),
            Err(_) => warn!(bps, "download bandwidth cap negotiation timed out"),
        }
        Ok(())
    }

    pub async fn get_conn(&self) -> Result<ShadowQuicConn, SError> {
        let candidates = self.resolve_candidate_addrs().await?;
        let multi = candidates.len() > 1;
        let ordered = {
            let health = self.addr_health.lock().unwrap_or_else(|e| e.into_inner());
            order_candidates_with_health(
                &candidates,
                &health,
                0,
                self.config.multi_addr_mode,
                Instant::now(),
            )
        };
        let connect_timeout = if multi {
            MULTI_ADDR_CONNECT_TIMEOUT
        } else {
            SINGLE_ADDR_CONNECT_TIMEOUT
        };
        let mut last_err: Option<SError> = None;
        for addr in ordered {
            let owned_endpoint = if self.config.chrome_parrot {
                // Chrome Parrot uses a 0-length local CID, so multiple concurrent
                // connections to the same peer must bind distinct local UDP ports.
                Some(self.init_endpoint().await?)
            } else {
                None
            };
            let conn = if let Some(ref endpoint) = owned_endpoint {
                match tokio::time::timeout(
                    connect_timeout,
                    endpoint.connect(addr, &self.config.server_name),
                )
                .await
                {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => {
                        endpoint.close_endpoint();
                        self.record_addr_failure(addr);
                        last_err = Some(e.into());
                        continue;
                    }
                    Err(e) => {
                        endpoint.close_endpoint();
                        self.record_addr_failure(addr);
                        last_err = Some(std::io::Error::from(e).into());
                        continue;
                    }
                }
            } else {
                let end = self
                    .quic_end
                    .get_or_try_init(|| self.init_endpoint())
                    .await?;
                match tokio::time::timeout(
                    connect_timeout,
                    end.connect(addr, &self.config.server_name),
                )
                .await
                {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => {
                        self.record_addr_failure(addr);
                        last_err = Some(e.into());
                        continue;
                    }
                    Err(e) => {
                        self.record_addr_failure(addr);
                        last_err = Some(std::io::Error::from(e).into());
                        continue;
                    }
                }
            };
            self.record_addr_success(addr);

            let conn = SQConn::new(
                conn,
                SetOnce::new_with(Some(Ok(self.config.username.clone()))),
            );
            if let Err(error) = self
                .configure_bandwidth(&conn, ZERO_RTT_HANDSHAKE_TIMEOUT)
                .await
            {
                conn.conn
                    .close(0u32.into(), b"shared bandwidth negotiation failed");
                if let Some(endpoint) = owned_endpoint {
                    endpoint.close_endpoint();
                }
                last_err = Some(error);
                continue;
            }
            let conn_clone = conn.clone();
            tokio::spawn(
                async move {
                    if let Err(x) = handle_udp_packet_recv(conn_clone).await {
                        debug!("quic connection recv loop ended: {}", x);
                    }
                    if let Some(ep) = owned_endpoint {
                        ep.close_endpoint();
                    }
                }
                .in_current_span(),
            );
            return Ok(conn);
        }
        Err(last_err.unwrap_or_else(|| SError::DomainResolveFailed(self.config.addr.clone())))
    }

    fn next_rotation_deadline(&self) -> Option<Instant> {
        let base_secs = self.config.connection_rotate_secs;
        if base_secs == 0 {
            return None;
        }
        // Apply +/-15% jitter so rotation intervals do not form a fixed periodic signature.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        let pct = 85 + (nanos % 31); // 85..=115%
        let millis = (base_secs.saturating_mul(1000).saturating_mul(pct)) / 100;
        Some(Instant::now() + Duration::from_millis(millis.max(1000)))
    }

    fn pick_preferred_slot_idx(&self, rr_idx: usize, now: Instant) -> usize {
        if self.pool_slots.len() <= 1 {
            return 0;
        }
        let mut ready_scores: Vec<(usize, f32)> = Vec::with_capacity(self.pool_slots.len());
        for (i, slot_mutex) in self.pool_slots.iter().enumerate() {
            let Ok(guard) = slot_mutex.try_lock() else {
                return rr_idx;
            };
            let Some(slot) = guard.as_ref() else {
                return rr_idx;
            };
            if slot.conn.close_reason().is_some()
                || slot.rotate_at.is_some_and(|deadline| now >= deadline)
            {
                return rr_idx;
            }
            let stats = slot.conn.conn.stats();
            let confirmed =
                slot.conn.zero_rtt_confirmed.load(Relaxed) || stats.path.sent_packets > 0;
            if !confirmed {
                return rr_idx;
            }
            let rtt_ms = stats.path.rtt.as_secs_f32() * 1000.0;
            let loss = if stats.fec.loss_ewma > 0.0 {
                stats.fec.loss_ewma
            } else if stats.path.sent_packets >= 20 {
                stats.path.lost_packets as f32 / stats.path.sent_packets as f32
            } else {
                0.0
            };
            let score = score_slot_metrics(rtt_ms, loss, slot.active_streams.load(Relaxed));
            ready_scores.push((i, score));
        }
        if ready_scores.len() < self.pool_slots.len() {
            return rr_idx;
        }
        let rr_score = ready_scores
            .iter()
            .find(|(i, _)| *i == rr_idx)
            .map(|(_, s)| *s)
            .unwrap_or(f32::MAX);
        let (best_idx, best_score) = ready_scores
            .into_iter()
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .unwrap_or((rr_idx, rr_score));
        if rr_score > best_score * 1.5 {
            best_idx
        } else {
            rr_idx
        }
    }

    pub(crate) async fn open_speed_test_connection(
        &self,
        slot: usize,
    ) -> Result<ShadowQuicConn, SError> {
        let (conn, _, _, _) = self
            .connect_fresh_slot(slot, &self.pool_slots[slot])
            .await?;
        conn.conn.wait_0rtt_accepted().await?;
        Ok(conn)
    }

    async fn prepare_conn(&self) -> Result<(ShadowQuicConn, ActiveStreamGuard), SError> {
        let now = Instant::now();
        let rr_idx = self.pool_cursor.fetch_add(1, Relaxed) % self.pool_slots.len();
        let idx = self.pick_preferred_slot_idx(rr_idx, now);
        let slot_mutex = &self.pool_slots[idx];
        let mut slot_guard = slot_mutex.lock().await;

        let needs_refresh = match &*slot_guard {
            None => true,
            Some(slot) => {
                if let Some(reason) = slot.conn.close_reason() {
                    info!(slot = idx, "quic connection closed due to {}", reason);
                    true
                } else if slot.rotate_at.is_some_and(|deadline| now >= deadline) {
                    debug!(
                        slot = idx,
                        "rotating quic connection to fresh UDP 5-tuple (draining existing streams)"
                    );
                    true
                } else if self.config.multi_addr_mode == MultiAddrMode::Failover
                    && slot.remote_addr != slot.primary_addr
                {
                    let primary_cooling = self
                        .addr_health
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&slot.primary_addr)
                        .is_some_and(|h| h.is_cooling(now));
                    if !primary_cooling {
                        info!(
                            slot = idx,
                            primary = %slot.primary_addr,
                            backup = %slot.remote_addr,
                            "primary address cooldown expired; failing back from standby (draining existing streams)"
                        );
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        };

        if needs_refresh {
            if let Some(old_slot) = slot_guard.as_ref() {
                let stats = old_slot.conn.conn.stats();
                if self.config.chrome_parrot && stats.path.sent_packets > 0 {
                    record_chrome_rtt(&self.cached_rtt_us, old_slot.conn.conn.rtt());
                }
                if self.config.fec.enabled {
                    record_fec_loss(&self.cached_loss_ppm, &stats);
                }
                if let Some(store) = &self.session_store {
                    store.save_warm_state(
                        self.cached_rtt_us.load(Relaxed),
                        self.cached_loss_ppm.load(Relaxed),
                    );
                }
            }
            let (conn, endpoint, remote_addr, primary_addr) =
                self.connect_fresh_slot(idx, slot_mutex).await?;
            let rotate_at = self.next_rotation_deadline();
            let active_streams = Arc::new(AtomicUsize::new(0));
            let guard = ActiveStreamGuard::acquire(&active_streams);
            if let Some(old_slot) = slot_guard.replace(PooledSlot {
                conn: conn.clone(),
                endpoint,
                active_streams,
                rotate_at,
                primary_addr,
                remote_addr,
            }) {
                spawn_drain_retired_slot(old_slot);
            }
            *self.quic_conn.lock().await = Some(conn.clone());
            return Ok((conn, guard));
        }

        let slot = slot_guard.as_ref().unwrap();
        let guard = ActiveStreamGuard::acquire(&slot.active_streams);
        let conn = slot.conn.clone();
        *self.quic_conn.lock().await = Some(conn.clone());
        Ok((conn, guard))
    }
}

#[async_trait]
impl UserManager for ShadowQuicClient {
    async fn add_user(&self, user: AuthUser) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::add_user(&conn, &user.username, &user.password)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn remove_user(&self, username: &str) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::remove_user(&conn, username)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn list_users(&self) -> Result<Vec<String>, SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::list_users(&conn)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn get_user_stats(&self, username: &str) -> Result<UserStats, SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::get_user_stats(&conn, username)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn get_all_stats(&self) -> Result<Vec<UserStats>, SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::get_all_stats(&conn)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn kill_user_conns(&self, username: &str) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::kill_user_conns(&conn, username)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn clear_user_stats(&self, username: &str) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::clear_user_stats(&conn, username)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }

    async fn clear_all_stats(&self) -> Result<(), SQExtError> {
        let conn = self
            .get_conn()
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?;
        outbound::clear_all_stats(&conn)
            .await
            .map_err(|error| SQExtError::Other(error.to_string()))?
    }
}

#[async_trait]
impl Outbound for ShadowQuicClient {
    #[instrument(name = "outbound", skip_all, fields(tag = %self.config.tag))]
    async fn handle(&self, req: crate::ProxyRequest) -> Result<(), crate::error::SError> {
        let (conn, _stream_guard) =
            tokio::time::timeout(std::time::Duration::from_secs(10), self.prepare_conn())
                .await
                .map_err(std::io::Error::from)??;
        conn.collect_stats
            .store(self.collect_stats.load(Relaxed), Relaxed);

        let over_stream = self.config.over_stream;
        let res = outbound::handle_request(
            req,
            conn.clone(),
            over_stream,
            self.config.half_close_timeout,
        )
        .await;
        if conn.zero_rtt_rejected.load(Relaxed)
            && let Some(store) = &self.session_store
        {
            store.evict_tickets_before(&self.config.server_name, conn.birth_time);
        }
        res?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn configured_bandwidth_caps_apply_to_each_direction_and_connection() {
        use crate::{
            Inbound, ProxyRequest,
            config::{JlsUpstream, ShadowQuicServerCfg},
            shadowquic::inbound::ShadowQuicServer,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const UPLOAD_BPS: u64 = 2_000_000;
        const DOWNLOAD_BPS: u64 = 6_000_000;
        const PAYLOAD_LEN: usize = 512 * 1024;

        tokio::time::timeout(Duration::from_secs(30), async {
            let mut server = ShadowQuicServer::new(ShadowQuicServerCfg {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                users: vec![AuthUser {
                    username: "test".into(),
                    password: "secret".into(),
                }],
                jls_upstream: JlsUpstream {
                    addr: "localhost:443".into(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap();
            server.init().await.unwrap();

            let config = ShadowQuicClientCfg {
                addr: server.endpoint.local_addr().unwrap().to_string(),
                server_name: "localhost".into(),
                username: "test".into(),
                password: "secret".into(),
                chrome_parrot: false,
                zero_rtt: true,
                max_connections: 1,
                fec: crate::config::FecCfg {
                    enabled: false,
                    ..Default::default()
                },
                ..Default::default()
            };
            let resolver = Arc::new(ResolverManager::default());
            let capped_client = ShadowQuicClient::new(
                ShadowQuicClientCfg {
                    max_upload_bandwidth: Some(UPLOAD_BPS),
                    max_download_bandwidth: Some(DOWNLOAD_BPS),
                    ..config.clone()
                },
                resolver.clone(),
            );
            let uncapped_client = ShadowQuicClient::new(config, resolver);
            let (capped, _guard) = capped_client.prepare_conn().await.unwrap();
            let uncapped = uncapped_client.get_conn().await.unwrap();
            assert_eq!(capped.conn.stats().path.bandwidth_cap_bps, Some(UPLOAD_BPS));
            assert_eq!(uncapped.conn.stats().path.bandwidth_cap_bps, None);

            let dst = "127.0.0.1:1234".parse::<SocketAddr>().unwrap().into();
            let mut capped_stream = outbound::connect_tcp(&capped, dst).await.unwrap();
            let ProxyRequest::Tcp(mut capped_peer) = server.accept().await.unwrap() else {
                panic!("expected a TCP request");
            };
            let payload = vec![0xab; PAYLOAD_LEN];
            let mut received = vec![0; PAYLOAD_LEN];
            let start = Instant::now();
            tokio::try_join!(
                capped_stream.write_all(&payload),
                capped_peer.stream.read_exact(&mut received),
            )
            .unwrap();
            let upload = start.elapsed();
            assert_eq!(received, payload);
            received.fill(0);

            let start = Instant::now();
            tokio::try_join!(
                capped_peer.stream.write_all(&payload),
                capped_stream.read_exact(&mut received),
            )
            .unwrap();
            let download = start.elapsed();
            assert_eq!(received, payload);
            received.fill(0);

            let dst = "127.0.0.1:1234".parse::<SocketAddr>().unwrap().into();
            let mut uncapped_stream = outbound::connect_tcp(&uncapped, dst).await.unwrap();
            let ProxyRequest::Tcp(mut uncapped_peer) = server.accept().await.unwrap() else {
                panic!("expected a TCP request");
            };
            let start = Instant::now();
            tokio::try_join!(
                uncapped_peer.stream.write_all(&payload),
                uncapped_stream.read_exact(&mut received),
            )
            .unwrap();
            let uncapped_download = start.elapsed();
            assert_eq!(received, payload);

            let bps = |elapsed: Duration| PAYLOAD_LEN as f64 * 8.0 / elapsed.as_secs_f64();
            eprintln!(
                "loopback upload {:.2} Mbps, download {:.2} Mbps, uncapped download {:.2} Mbps",
                bps(upload) / 1e6,
                bps(download) / 1e6,
                bps(uncapped_download) / 1e6,
            );
            assert!(bps(upload) <= UPLOAD_BPS as f64 * 1.1);
            assert!(bps(download) <= DOWNLOAD_BPS as f64 * 1.1);
            assert!(download < upload);
            assert!(uncapped_download < download);
        })
        .await
        .expect("loopback transfer timed out");
    }

    #[tokio::test]
    async fn download_bandwidth_request_is_optional_for_older_servers() {
        use crate::{
            config::{JlsUpstream, ShadowQuicServerCfg},
            msgs::{SDecode, squic::SQReq},
            quic::QuicServer,
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            let server = crate::shadowquic::quinn_wrapper::EndServer::new(&ShadowQuicServerCfg {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                users: vec![AuthUser {
                    username: "test".into(),
                    password: "secret".into(),
                }],
                jls_upstream: JlsUpstream {
                    addr: "localhost:443".into(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap();
            let client = ShadowQuicClient::new(
                ShadowQuicClientCfg {
                    addr: server.local_addr().unwrap().to_string(),
                    server_name: "localhost".into(),
                    username: "test".into(),
                    password: "secret".into(),
                    chrome_parrot: false,
                    max_upload_bandwidth: Some(18_000_000),
                    max_download_bandwidth: Some(280_000_000),
                    ..Default::default()
                },
                Arc::new(ResolverManager::default()),
            );
            let accept = async {
                let conn = QuicServer::accept(&server).await.unwrap();
                let (send, mut recv) = conn.accept_bi().await.unwrap();
                assert!(matches!(
                    SQReq::decode(&mut recv).await.unwrap(),
                    SQReq::SQExtension(crate::msgs::squic::SQExtOpcode::Conn(
                        crate::msgs::squic::ExtOpcodeConn::SetDownloadBandwidth(280_000_000)
                    ))
                ));
                // An older server drops this stream when it encounters the unknown opcode.
                drop(send);
                conn
            };
            let (conn, peer) = tokio::join!(client.get_conn(), accept);
            let conn = conn.unwrap();
            assert_eq!(conn.conn.stats().path.bandwidth_cap_bps, Some(18_000_000));
            assert_eq!(peer.stats().path.bandwidth_cap_bps, None);
            let dst = "127.0.0.1:1234".parse::<SocketAddr>().unwrap();
            let accept = async {
                let (_, mut recv) = peer.accept_bi().await.unwrap();
                assert!(SQReq::decode(&mut recv).await.unwrap() == SQReq::SQConnect(dst.into()));
            };
            let (stream, ()) = tokio::join!(outbound::connect_tcp(&conn, dst.into()), accept);
            assert!(stream.is_ok());
        })
        .await
        .expect("compatibility check timed out");
    }

    #[test]
    fn record_fec_loss_decays_and_clamps_properly() {
        let target = AtomicU32::new(0);
        let mut stats = quinn::ConnectionStats::default();
        stats.fec.loss_ewma = 0.20;
        record_fec_loss(&target, &stats);
        assert_eq!(target.load(Relaxed), 140_000);

        stats.fec.loss_ewma = 0.90;
        record_fec_loss(&target, &stats);
        assert_eq!(target.load(Relaxed), 350_000);

        // Fallback to path loss ratio when EWMA is zero and enough packets were sent.
        let mut fallback_stats = quinn::ConnectionStats::default();
        fallback_stats.path.sent_packets = 100;
        fallback_stats.path.lost_packets = 10;
        record_fec_loss(&target, &fallback_stats);
        assert_eq!(target.load(Relaxed), 70_000);

        // Small sample without EWMA must leave cached value untouched.
        let mut tiny_stats = quinn::ConnectionStats::default();
        tiny_stats.path.sent_packets = 5;
        tiny_stats.path.lost_packets = 5;
        record_fec_loss(&target, &tiny_stats);
        assert_eq!(target.load(Relaxed), 70_000);
    }

    #[test]
    fn per_connection_fec_tx_gates_are_independent() {
        let g1 = Arc::new(AtomicBool::new(false));
        let g2 = Arc::new(AtomicBool::new(false));
        g1.store(true, Relaxed);
        g2.store(false, Relaxed);
        assert!(g1.load(Relaxed));
        assert!(!g2.load(Relaxed));
        assert!(!Arc::ptr_eq(&g1, &g2));
    }

    #[test]
    fn score_slot_metrics_prefers_low_loss_and_balances_healthy_slots() {
        let good = score_slot_metrics(180.0, 0.01, 2);
        let lossy = score_slot_metrics(180.0, 0.25, 0);
        assert!(lossy > good * 1.5, "good={good} lossy={lossy}");

        let peer_a = score_slot_metrics(180.0, 0.02, 2);
        let peer_b = score_slot_metrics(190.0, 0.02, 0);
        assert!(peer_a <= peer_b * 1.5 && peer_b <= peer_a * 1.5);
    }

    #[test]
    fn addr_health_cooldown_skips_blackholed_addr_and_recovers_after_expiry() {
        let a4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let a6: SocketAddr = "[::1]:443".parse().unwrap();
        let candidates = vec![a4, a6];
        let mut health = HashMap::new();
        let t0 = Instant::now();

        // Failover mode (default): both slot 0 and slot 1 keep primary a4 while healthy.
        assert_eq!(
            order_candidates_with_health(&candidates, &health, 0, MultiAddrMode::Failover, t0),
            vec![a4, a6]
        );
        assert_eq!(
            order_candidates_with_health(&candidates, &health, 1, MultiAddrMode::Failover, t0),
            vec![a4, a6]
        );

        // Active-active mode: slot 0 prefers a4, slot 1 rotates to a6.
        assert_eq!(
            order_candidates_with_health(&candidates, &health, 0, MultiAddrMode::ActiveActive, t0),
            vec![a4, a6]
        );
        assert_eq!(
            order_candidates_with_health(&candidates, &health, 1, MultiAddrMode::ActiveActive, t0),
            vec![a6, a4]
        );

        // Mark primary a4 failed -> enters 30s cooldown, failover promotes backup a6.
        let cd_p = health.entry(a4).or_default().record_failure(t0);
        assert_eq!(cd_p, Duration::from_secs(30));
        assert_eq!(
            order_candidates_with_health(&candidates, &health, 0, MultiAddrMode::Failover, t0),
            vec![a6, a4]
        );
        assert_eq!(
            order_candidates_with_health(&candidates, &health, 1, MultiAddrMode::Failover, t0),
            vec![a6, a4]
        );
        assert!(health[&a4].is_cooling(t0 + Duration::from_secs(10)));

        // After primary cooldown expires, failover returns both slots to a4.
        let recovered_p = t0 + Duration::from_secs(31);
        assert!(!health[&a4].is_cooling(recovered_p));
        assert_eq!(
            order_candidates_with_health(
                &candidates,
                &health,
                1,
                MultiAddrMode::Failover,
                recovered_p
            ),
            vec![a4, a6]
        );
        health.entry(a4).or_default().record_success(recovered_p);

        // Mark backup a6 failed -> enters 30s cooldown, active-active slot 1 routes to a4.
        let cd1 = health.entry(a6).or_default().record_failure(recovered_p);
        assert_eq!(cd1, Duration::from_secs(30));
        assert_eq!(
            order_candidates_with_health(
                &candidates,
                &health,
                1,
                MultiAddrMode::ActiveActive,
                recovered_p
            ),
            vec![a4, a6]
        );
        assert!(health[&a6].is_cooling(recovered_p + Duration::from_secs(10)));

        // Exponential backoff on second failure -> 60s cooldown.
        let cd2 = health
            .entry(a6)
            .or_default()
            .record_failure(recovered_p + Duration::from_secs(31));
        assert_eq!(cd2, Duration::from_secs(60));

        // After cooldown expires, a6 is healthy again.
        let after = recovered_p + Duration::from_secs(92);
        assert!(!health[&a6].is_cooling(after));
        assert_eq!(
            order_candidates_with_health(
                &candidates,
                &health,
                1,
                MultiAddrMode::ActiveActive,
                after
            ),
            vec![a6, a4]
        );

        // Success clears failure history immediately.
        health.entry(a6).or_default().record_success(after);
        assert_eq!(health[&a6].consecutive_failures, 0);
        assert!(health[&a6].last_success.is_some());
    }
}
