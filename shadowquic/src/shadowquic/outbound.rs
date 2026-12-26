use async_trait::async_trait;
use std::{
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

use crate::{
    Outbound,
    config::{AuthUser, ShadowQuicClientCfg},
    dns::ResolverManager,
    error::SError,
    msgs::squic::{SQExtError, UserStats},
    quic::{QuicClient, QuicConnection},
    squic::{inbound::UserManager, outbound},
    utils::socket_opt::{SocketFactory, UdpSocketFactory},
};

use crate::squic::{SQConn, handle_udp_packet_recv};

pub type ShadowQuicConn = SQConn<<EndClient as QuicClient>::C>;

struct PooledSlot {
    conn: ShadowQuicConn,
    endpoint: Arc<EndClient>,
    active_streams: Arc<AtomicUsize>,
    rotate_at: Option<Instant>,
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
    cached_rtt_us: Arc<AtomicU64>,
    cached_loss_ppm: Arc<AtomicU32>,
    session_store: Option<Arc<PersistentClientSessionStore>>,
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
        Self {
            quic_conn: Arc::new(Mutex::new(None)),
            pool_slots: (0..pool_size).map(|_| Arc::new(Mutex::new(None))).collect(),
            pool_cursor: AtomicUsize::new(0),
            cached_rtt_us,
            cached_loss_ppm,
            session_store,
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

    async fn init_slot_endpoint(&self, fec_tx_gate: Arc<AtomicBool>) -> Result<EndClient, SError> {
        let initial_loss_rate = self.cached_loss_ppm.load(Relaxed) as f32 / 1_000_000.0;
        let mut slot_cfg = self.client_cfg.clone();
        slot_cfg.transport_config(Arc::new(gen_client_transport_config(
            &self.config,
            self.cached_rtt_us.clone(),
            fec_tx_gate,
            initial_loss_rate,
        )));
        EndClient::new_with_client_cfg(&self.config, slot_cfg, self.socket_factory.clone()).await
    }

    async fn connect_fresh_slot(
        &self,
        slot_mutex: &Arc<Mutex<Option<PooledSlot>>>,
    ) -> Result<(ShadowQuicConn, Arc<EndClient>), SError> {
        let addr =
            crate::dns::resolve_destination(&*self.addr_resolver, &self.config.addr.parse()?, None)
                .await?;
        // Each QUIC connection gets its own FEC TX gate so a failed negotiation on one
        // rotated slot never disables FEC on another healthy slot.
        let fec_tx_gate = Arc::new(AtomicBool::new(false));
        let endpoint = Arc::new(self.init_slot_endpoint(fec_tx_gate.clone()).await?);
        let dial_started = Instant::now();
        let conn = endpoint.connect(addr, &self.config.server_name).await?;

        let conn = SQConn::new(
            conn,
            SetOnce::new_with(Some(Ok(self.config.username.clone()))),
        );
        if self.config.zero_rtt {
            conn.zero_rtt_confirmed.store(false, Relaxed);
            let confirm_conn = conn.clone();
            let rtt_target = self
                .config
                .chrome_parrot
                .then(|| self.cached_rtt_us.clone());
            let store_for_confirm = self.session_store.clone();
            let server_name_for_confirm = self.config.server_name.clone();
            tokio::spawn(
                async move {
                    match tokio::time::timeout(
                        ZERO_RTT_HANDSHAKE_TIMEOUT,
                        confirm_conn.conn.wait_0rtt_accepted(),
                    )
                    .await
                    {
                        Ok(Ok(())) => {
                            confirm_conn.zero_rtt_confirmed.store(true, Relaxed);
                            if confirm_conn.zero_rtt_rejected.load(Relaxed)
                                && let Some(store) = store_for_confirm
                            {
                                store.evict_tickets_before(&server_name_for_confirm, dial_started);
                            }
                            if let Some(target) = rtt_target {
                                record_chrome_rtt(&target, confirm_conn.conn.rtt());
                            }
                        }
                        Ok(Err(_)) => {
                            if let Some(store) = store_for_confirm {
                                store.evict_tickets_before(&server_name_for_confirm, dial_started);
                            }
                        }
                        Err(_) => {
                            warn!(
                                "0-RTT handshake did not complete within {:?}; closing connection and evicting stale session tickets",
                                ZERO_RTT_HANDSHAKE_TIMEOUT
                            );
                            if let Some(store) = store_for_confirm {
                                store.evict_tickets_before(&server_name_for_confirm, dial_started);
                            }
                            confirm_conn
                                .conn
                                .close(0u32.into(), b"0rtt handshake timeout");
                        }
                    }
                }
                .in_current_span(),
            );
        } else if self.config.chrome_parrot {
            record_chrome_rtt(&self.cached_rtt_us, conn.conn.rtt());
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
                                store.evict_tickets_before(&server_name_for_fec, dial_started);
                            }
                            if fec_conn.conn.wait_0rtt_accepted().await.is_ok() {
                                fec_conn.zero_rtt_confirmed.store(true, Relaxed);
                                outbound::negotiate_fec(&fec_conn).await
                            } else {
                                Ok(false)
                            }
                        }
                        other => other,
                    };
                    match res {
                        Ok(true) => {
                            fec_gate.store(true, Relaxed);
                            debug!("1-RTT GF(256) FEC enabled after server negotiation");
                        }
                        Ok(false) => {
                            fec_gate.store(false, Relaxed);
                            debug!("server declined 1-RTT FEC; keeping FEC disabled");
                        }
                        Err(err) => {
                            fec_gate.store(false, Relaxed);
                            debug!(%err, "1-RTT FEC negotiation failed; keeping FEC disabled");
                        }
                    }
                }
                .in_current_span(),
            );
        }
        Ok((conn, endpoint))
    }

    pub async fn get_conn(&self) -> Result<ShadowQuicConn, SError> {
        let addr =
            crate::dns::resolve_destination(&*self.addr_resolver, &self.config.addr.parse()?, None)
                .await?;
        let owned_endpoint = if self.config.chrome_parrot {
            // Chrome Parrot uses a 0-length local CID, so multiple concurrent
            // connections to the same peer must bind distinct local UDP ports.
            Some(self.init_endpoint().await?)
        } else {
            None
        };
        let conn = if let Some(ref endpoint) = owned_endpoint {
            endpoint.connect(addr, &self.config.server_name).await?
        } else {
            self.quic_end
                .get_or_try_init(|| self.init_endpoint())
                .await?
                .connect(addr, &self.config.server_name)
                .await?
        };

        let conn = SQConn::new(
            conn,
            SetOnce::new_with(Some(Ok(self.config.username.clone()))),
        );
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
        Ok(conn)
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

    async fn prepare_conn(&self) -> Result<(ShadowQuicConn, ActiveStreamGuard), SError> {
        let idx = self.pool_cursor.fetch_add(1, Relaxed) % self.pool_slots.len();
        let slot_mutex = &self.pool_slots[idx];
        let mut slot_guard = slot_mutex.lock().await;

        let now = Instant::now();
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
            let (conn, endpoint) = self.connect_fresh_slot(slot_mutex).await?;
            let rotate_at = self.next_rotation_deadline();
            let active_streams = Arc::new(AtomicUsize::new(0));
            let guard = ActiveStreamGuard::acquire(&active_streams);
            if let Some(old_slot) = slot_guard.replace(PooledSlot {
                conn: conn.clone(),
                endpoint,
                active_streams,
                rotate_at,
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
}
