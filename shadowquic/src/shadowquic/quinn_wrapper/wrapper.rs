use std::{
    io,
    net::{SocketAddr, UdpSocket},
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed, Ordering::Release},
    },
    time::Duration,
};
use tracing::Instrument;

use super::brutal::BrutalConfig;
use async_trait::async_trait;
use bytes::Bytes;
use quinn::rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use quinn::{
    ClientConfig, MtuDiscoveryConfig, SendDatagramError, TransportConfig, VarInt,
    congestion::{BbrConfig, CubicConfig, NewRenoConfig},
};
use socket2::{Domain, Protocol, Socket, Type};
use tracing::{debug, error, info, trace, warn};

use quinn::rustls::ServerConfig as RustlsServerConfig;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};

use super::upstream_mimic;

#[cfg(feature = "aws-lc-rs")]
use quinn::rustls::crypto::aws_lc_rs as crypto_provider;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use quinn::rustls::crypto::ring as crypto_provider;

use crate::{
    config::{
        CipherSuitePreference, CongestionControl, ShadowQuicClientCfg, ShadowQuicServerCfg,
        maybe_warn_cipher_suite_on_weak_arch, normalize_cipher_suite_preference,
    },
    error::SResult,
    msgs::squic::ConnStats,
    quic::{
        AuthedConn, MAX_DATAGRAM_WINDOW, QuicClient, QuicConnection, QuicErrorRepr, QuicServer,
    },
    utils::socket_opt::{SocketFactory, UdpSocketFactory},
};

pub type Connection = quinn::Connection;

struct ServerCryptoState {
    cfg: ShadowQuicServerCfg,
    crypto: RustlsServerConfig,
}

const ACCEPT_QUEUE_CAPACITY: usize = 256;

#[derive(Clone)]
pub struct EndServer {
    inner: quinn::Endpoint,
    state: Arc<std::sync::Mutex<ServerCryptoState>>,
    zero_rtt: Arc<AtomicBool>,
    upstream_start_pn: Arc<AtomicU64>,
    upstream_tp_mimic: Arc<std::sync::Mutex<Option<quinn_proto::UpstreamServerTpMimic>>>,
    #[cfg_attr(not(test), allow(dead_code))]
    upstream_scid_len: Arc<AtomicUsize>,
    _bg_tasks: Arc<tokio::task::JoinSet<()>>,
    conn_recv:
        Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<Connection, QuicErrorRepr>>>>,
}

#[derive(Clone)]
pub struct EndClient {
    inner: quinn::Endpoint,
    zero_rtt: bool,
}

impl Deref for EndServer {
    type Target = quinn::Endpoint;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[async_trait]
impl QuicConnection for Connection {
    type RecvStream = quinn::RecvStream;
    type SendStream = quinn::SendStream;
    async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
        let (send, recv) = self.open_bi().await?;

        let id = send.id().index();
        Ok((send, recv, id))
    }

    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr> {
        let (send, recv) = self.accept_bi().await?;

        let stats = self.stats();
        let rate: f32 = (stats.path.lost_packets as f32) / ((stats.path.sent_packets + 1) as f32);

        if stats.fec.tx_active || stats.frame_rx.fec_src > 0 {
            info!(
                packet_loss_rate=%format!("{:.2}%", rate*100.0),
                rtt = %format!("{:.1}ms", self.rtt().as_secs_f32()*1000.0),
                mtu = stats.path.current_mtu,
                fec_src_tx = stats.frame_tx.fec_src,
                fec_repair_tx = stats.frame_tx.fec_repair,
                fec_recovered = stats.fec.recovered_packets,
                fec_harq_cancel = stats.fec.harq_cancelled_streams,
                fec_redundancy = %format!("{:.1}%", stats.fec.target_redundancy * 100.0),
                "uplink stats",
            );
        } else {
            info!(
                packet_loss_rate=%format!("{:.2}%", rate*100.0),
                rtt = %format!("{:.1}ms", self.rtt().as_secs_f32()*1000.0),
                mtu = stats.path.current_mtu,
                "uplink stats",
            );
        }
        let id = send.id().index();
        Ok((send, recv, id))
    }

    async fn open_uni(&self) -> Result<(Self::SendStream, u64), QuicErrorRepr> {
        let send = self.open_uni().await?;
        let id = send.id().index();
        Ok((send, id))
    }

    async fn accept_uni(&self) -> Result<(Self::RecvStream, u64), QuicErrorRepr> {
        let recv = self.accept_uni().await?;
        let id = recv.id().index();
        Ok((recv, id))
    }

    async fn read_datagram(&self) -> Result<Bytes, QuicErrorRepr> {
        let bytes = self.read_datagram().await?;
        Ok(bytes)
    }

    async fn send_datagram(&self, bytes: Bytes) -> Result<(), QuicErrorRepr> {
        let len = bytes.len();
        match self.send_datagram_wait(bytes).await {
            Ok(_) => (),
            Err(SendDatagramError::TooLarge) => debug!(
                "datagram too large:{}>{}",
                len,
                self.max_datagram_size().unwrap_or(0)
            ),
            e => e?,
        }
        Ok(())
    }

    fn close_reason(&self) -> Option<QuicErrorRepr> {
        self.close_reason().map(|x| x.into())
    }
    fn remote_address(&self) -> SocketAddr {
        self.remote_address()
    }
    fn peer_id(&self) -> u64 {
        self.stable_id() as u64
    }
    fn close(&self, error_code: u64, reason: &[u8]) {
        self.close(VarInt::from_u64(error_code).unwrap(), reason);
    }
    fn get_conn_stats(&self) -> Option<ConnStats> {
        let stats = self.stats();
        Some(ConnStats {
            lost_packets: stats.path.lost_packets,
            sent_packets: stats.path.sent_packets,
            rtt: self.rtt().as_secs_f64() * 1000.0,
            current_mtu: stats.path.current_mtu,
        })
    }
    fn set_outgoing_bandwidth_cap(&self, bps: u64) -> bool {
        let controller = self.congestion_state().into_any();
        let Ok(bbr) = controller.downcast::<quinn_proto::congestion::Bbr>() else {
            return false;
        };
        bbr.set_soft_cap_bps(Some(bps));
        true
    }
    fn set_shared_pacer(&self, pacer: Arc<quinn_proto::congestion::SharedPacer>) -> bool {
        self.congestion_state()
            .into_any()
            .downcast::<quinn_proto::congestion::Bbr>()
            .is_ok_and(|bbr| bbr.set_shared_pacer(pacer))
    }
    fn bandwidth_wait_us(&self) -> u64 {
        self.stats()
            .path
            .bandwidth_limited
            .as_micros()
            .min(u128::from(u64::MAX)) as u64
    }
    fn trace_stream_send(
        &self,
        stream: &quinn::SendStream,
    ) -> Option<Arc<quinn_proto::congestion::SendTiming>> {
        self.congestion_state()
            .into_any()
            .downcast::<quinn_proto::congestion::Bbr>()
            .ok()?
            .trace_stream_send(stream.id())
    }
    fn register_fec_observer(&self) -> Option<crate::observe::fec::FecConnGuard> {
        Some(crate::observe::fec::register_connection(self.clone()))
    }
    fn set_send_priority(&self, stream: &quinn::SendStream, priority: i32) {
        let _ = stream.set_priority(priority);
    }
    async fn wait_0rtt_accepted(&self) -> Result<(), QuicErrorRepr> {
        self.authenticated().await?;
        Ok(())
    }
}

impl AuthedConn for Connection {
    fn authed_user(&self) -> Option<String> {
        self.jls_chosen_user()
    }
}

#[async_trait]
impl QuicClient for EndClient {
    type SC = ShadowQuicClientCfg;
    async fn new(cfg: &Self::SC) -> SResult<Self> {
        #[cfg(not(feature = "dns-server"))]
        let resolver = Arc::new(crate::dns::Resolver {});
        #[cfg(feature = "dns-server")]
        let resolver = Arc::new(crate::dns::Resolver {
            bypass_cache: false,
            tag: "".to_string(),
            backend: crate::dns::Backend::System,
            requests: tokio::sync::mpsc::channel(1).0,
            fake_ip: None,
            cache: Arc::new(crate::dns::DnsCache::default()),
        });
        Self::new_with_socket_factory(
            cfg,
            Arc::new(UdpSocketFactory {
                addr: cfg.addr.clone(),
                interface: cfg.socket_opt.bind_interface.clone(),
                fw_mark: cfg.socket_opt.fw_mark,
                protect_path: cfg.protect_path.clone(),
                try_dual_stack: true,
                resolver,
            }),
        )
        .await
    }
    async fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Self::C, QuicErrorRepr> {
        let conn = self.inner.connect(addr, server_name)?;
        let conn = if self.zero_rtt {
            match conn.into_0rtt() {
                Ok(x) => {
                    let conn_clone = x.clone();
                    tokio::spawn(
                        async move {
                            if let Err(error) = conn_clone.authenticated().await {
                                debug!(%error, "0-RTT handshake failed");
                                return;
                            }
                            debug!("0-RTT handshake completed");
                            if conn_clone.is_jls() == Some(false) {
                                error!("JLS hijacked or wrong pwd/iv");
                                conn_clone.close(0u8.into(), b"");
                            }
                        }
                        .in_current_span(),
                    );
                    trace!("trying 0-rtt quic connection");
                    x
                }
                Err(e) => {
                    let x = e.await?;
                    debug!("1-rtt quic connection established");
                    x
                }
            }
        } else {
            let x = conn.await?;
            debug!("1-rtt quic connection established");
            x
        };
        if conn.is_jls() == Some(false) {
            error!("JLS hijacked or wrong pwd/iv");
            conn.close(0u8.into(), b"");
            return Err(QuicErrorRepr::JlsAuthFailed);
        }
        Ok(conn)
    }

    async fn new_with_socket_factory(
        cfg: &Self::SC,
        socket_factory: Arc<dyn SocketFactory>,
    ) -> SResult<Self> {
        Self::new_with_client_cfg(cfg, gen_client_cfg(cfg), socket_factory).await
    }

    type C = Connection;
}

impl EndClient {
    pub(crate) async fn new_with_client_cfg(
        cfg: &ShadowQuicClientCfg,
        client_cfg: quinn::ClientConfig,
        socket_factory: Arc<dyn SocketFactory>,
    ) -> SResult<Self> {
        let runtime =
            quinn::default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        let mut endpoint_config = quinn::EndpointConfig::default();
        if cfg.chrome_parrot {
            endpoint_config.cid_generator(Arc::new(|| {
                Box::new(quinn_proto::RandomConnectionIdGenerator::new(0))
            }));
            endpoint_config.grease_quic_bit(false);
        }
        let end = quinn::Endpoint::new(
            endpoint_config,
            None,
            std::net::UdpSocket::from(socket_factory.create_socket().await?),
            runtime,
        )?;
        end.set_default_client_config(client_cfg);
        Ok(EndClient {
            inner: end,
            zero_rtt: cfg.zero_rtt,
        })
    }

    pub(crate) fn close_endpoint(&self) {
        self.inner.close(0u32.into(), b"");
    }
}

fn to_quinn_cipher_suite(suite: &CipherSuitePreference) -> quinn::rustls::SupportedCipherSuite {
    match suite {
        CipherSuitePreference::Chacha20Poly1305 => {
            crypto_provider::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256
        }
        CipherSuitePreference::Aes128Gcm => crypto_provider::cipher_suite::TLS13_AES_128_GCM_SHA256,
        CipherSuitePreference::Aes256Gcm => crypto_provider::cipher_suite::TLS13_AES_256_GCM_SHA384,
    }
}

/// Clamp a configured byte count into the range a QUIC varint can carry.
fn var_int(value: u64) -> quinn::VarInt {
    quinn::VarInt::from_u64(value).unwrap_or(quinn::VarInt::MAX)
}

pub fn gen_client_cfg(cfg: &ShadowQuicClientCfg) -> quinn::ClientConfig {
    gen_client_cfg_with_rtt(cfg, Arc::new(AtomicU64::new(0)))
}

pub fn gen_client_cfg_with_rtt(
    cfg: &ShadowQuicClientCfg,
    cached_rtt_us: Arc<AtomicU64>,
) -> quinn::ClientConfig {
    gen_client_cfg_with_state(cfg, cached_rtt_us, Arc::new(AtomicBool::new(false)))
}

pub fn gen_client_transport_config(
    cfg: &ShadowQuicClientCfg,
    cached_rtt_us: Arc<AtomicU64>,
    fec_tx_gate: Arc<AtomicBool>,
    fec_v2_gate: Arc<AtomicBool>,
    fec_v3_gate: Arc<AtomicBool>,
    initial_loss_rate: f32,
) -> TransportConfig {
    let mut tp_cfg = TransportConfig::default();

    let (
        initial_mtu,
        min_mtu,
        max_bidi,
        max_uni,
        stream_win,
        recv_win,
        idle_timeout,
        datagram_size,
    ) = if cfg.chrome_parrot {
        (
            crate::config::CHROME_PARROT_INITIAL_MTU,
            crate::config::CHROME_PARROT_MIN_MTU,
            crate::config::CHROME_PARROT_MAX_CONCURRENT_BIDI_STREAMS,
            crate::config::CHROME_PARROT_MAX_CONCURRENT_UNI_STREAMS,
            crate::config::CHROME_PARROT_STREAM_RECEIVE_WINDOW,
            Some(crate::config::CHROME_PARROT_RECEIVE_WINDOW),
            Some(Duration::from_millis(
                crate::config::CHROME_PARROT_MAX_IDLE_TIMEOUT_MS as u64,
            )),
            Some(crate::config::CHROME_PARROT_MAX_DATAGRAM_FRAME_SIZE),
        )
    } else {
        (
            cfg.initial_mtu,
            cfg.min_mtu,
            cfg.max_concurrent_bidi_streams,
            cfg.max_concurrent_uni_streams,
            cfg.stream_receive_window,
            cfg.receive_window,
            None,
            Some(MAX_DATAGRAM_WINDOW as usize),
        )
    };

    let mtudis = if cfg.mtu_discovery {
        let mut mtudis = MtuDiscoveryConfig::default();
        mtudis.black_hole_cooldown(Duration::from_secs(120));
        mtudis.interval(Duration::from_secs(90));
        mtudis.blackhole_reset_mtu(cfg.blackhole_detection);
        mtudis.black_hole_threshold(cfg.blackhole_threshold);
        if let Some(upper) = cfg.max_mtu.or_else(|| {
            if cfg.initial_mtu >= 1250 && cfg.initial_mtu != crate::config::default_initial_mtu() {
                Some(cfg.initial_mtu)
            } else {
                None
            }
        }) {
            mtudis.upper_bound(upper);
        }
        Some(mtudis)
    } else {
        None
    };

    tp_cfg
        .max_concurrent_bidi_streams(max_bidi.into())
        .max_concurrent_uni_streams(max_uni.into())
        .mtu_discovery_config(mtudis)
        .min_mtu(min_mtu)
        .initial_mtu(initial_mtu)
        .enable_segmentation_offload(cfg.gso);

    if !cfg.gso {
        tracing::warn!("disabling QUIC segmentation offload (GSO)");
    }

    // Only increase receive window to maximize download speed
    tp_cfg.stream_receive_window(var_int(stream_win));
    if let Some(window) = recv_win {
        tp_cfg.receive_window(var_int(window));
    }
    if let Some(window) = cfg.send_window {
        tp_cfg.send_window(window);
    }
    tp_cfg.datagram_receive_buffer_size(datagram_size);
    tp_cfg.chrome_parrot(cfg.chrome_parrot);
    if cfg.chrome_parrot {
        tp_cfg.chrome_initial_rtt_us(cached_rtt_us);
    }
    tp_cfg.fec_config(cfg.fec.to_quinn_fec_config_with_gates(
        Some(fec_tx_gate),
        Some(fec_v2_gate),
        Some(fec_v3_gate),
        initial_loss_rate,
    ));

    if let Some(idle) = idle_timeout {
        tp_cfg.max_idle_timeout(quinn::IdleTimeout::try_from(idle).ok());
    }

    tp_cfg.keep_alive_interval(if cfg.keep_alive_interval > 0 {
        Some(Duration::from_millis(cfg.keep_alive_interval as u64))
    } else {
        None
    });

    match cfg.congestion_control {
        CongestionControl::Cubic => {
            tp_cfg.congestion_controller_factory(Arc::new(CubicConfig::default()))
        }
        CongestionControl::NewReno => {
            tp_cfg.congestion_controller_factory(Arc::new(NewRenoConfig::default()))
        }
        CongestionControl::Bbr | CongestionControl::Bbr3 => {
            if matches!(cfg.congestion_control, CongestionControl::Bbr3) {
                warn!("BBR3 is not implemented yet in client, fallback to BBR");
            }
            let mut bbr = BbrConfig::default();
            if !cfg.shared_bandwidth {
                bbr.soft_cap_bps(cfg.max_upload_bandwidth);
            }
            tp_cfg.congestion_controller_factory(Arc::new(bbr))
        }
        CongestionControl::Brutal(ref brutal) => {
            tracing::info!(?brutal, "using brutal congestion control");
            let brutal_config = BrutalConfig::new(
                brutal.bandwidth,
                brutal.min_window,
                brutal.cwnd_gain,
                brutal.min_ack_rate,
                brutal.min_sample_count,
                brutal.ack_compensate,
            );
            tp_cfg.congestion_controller_factory(Arc::new(brutal_config))
        }
    };
    tp_cfg
}

pub fn gen_client_cfg_with_state(
    cfg: &ShadowQuicClientCfg,
    cached_rtt_us: Arc<AtomicU64>,
    fec_tx_gate: Arc<AtomicBool>,
) -> quinn::ClientConfig {
    gen_client_cfg_with_store(cfg, cached_rtt_us, fec_tx_gate).0
}

pub fn gen_client_cfg_with_store(
    cfg: &ShadowQuicClientCfg,
    cached_rtt_us: Arc<AtomicU64>,
    fec_tx_gate: Arc<AtomicBool>,
) -> (
    quinn::ClientConfig,
    Option<Arc<crate::shadowquic::session_cache::PersistentClientSessionStore>>,
    u64,
    u32,
) {
    maybe_warn_cipher_suite_on_weak_arch(cfg);
    for msg in crate::config::chrome_parrot_config_warnings(cfg) {
        warn!("{msg}");
    }

    let root_store = Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    });

    let mut provider = crypto_provider::default_provider();
    if let Some(cipher_suite_preference) = &cfg.cipher_suite_preference {
        let normalized = normalize_cipher_suite_preference(cipher_suite_preference);
        provider.cipher_suites = normalized.iter().map(to_quinn_cipher_suite).collect();
        if cfg.chrome_parrot {
            provider.kx_groups = vec![
                crypto_provider::kx_group::X25519MLKEM768,
                crypto_provider::kx_group::X25519,
                crypto_provider::kx_group::SECP256R1,
                crypto_provider::kx_group::SECP384R1,
            ];
        }
    } else if cfg.chrome_parrot {
        provider.cipher_suites = vec![
            to_quinn_cipher_suite(&CipherSuitePreference::Aes128Gcm),
            to_quinn_cipher_suite(&CipherSuitePreference::Aes256Gcm),
            to_quinn_cipher_suite(&CipherSuitePreference::Chacha20Poly1305),
        ];
        provider.kx_groups = vec![
            crypto_provider::kx_group::X25519MLKEM768,
            crypto_provider::kx_group::X25519,
            crypto_provider::kx_group::SECP256R1,
            crypto_provider::kx_group::SECP384R1,
        ];
    }
    let provider_arc = Arc::new(provider);
    let verifier: Arc<dyn quinn::rustls::client::danger::ServerCertVerifier> =
        quinn::rustls::client::WebPkiServerVerifier::builder_with_provider(
            root_store,
            provider_arc.clone(),
        )
        .build()
        .expect("failed to build WebPKI server verifier");
    let client_creds: Arc<dyn quinn::rustls::client::ResolvesClientCert> =
        Arc::new(NoClientCertResolver);

    let mut crypto = quinn::rustls::ClientConfig::builder_with_provider(provider_arc.clone())
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_client_cert_resolver(client_creds.clone());

    let (session_store, restored_rtt_us, restored_loss_ppm) =
        if let Some(cache_path) = &cfg.session_cache {
            let (store, rtt_us, loss_ppm) =
                crate::shadowquic::session_cache::PersistentClientSessionStore::load_or_new(
                    cache_path.clone(),
                    &cfg.username,
                    &cfg.password,
                    &cfg.server_name,
                    &provider_arc,
                    &verifier,
                    &client_creds,
                );
            crypto.resumption = quinn::rustls::client::Resumption::store(store.clone());
            (Some(store), rtt_us, loss_ppm)
        } else {
            (None, 0, 0)
        };

    crypto.alpn_protocols = cfg.alpn.iter().map(|x| x.to_owned().into_bytes()).collect();
    crypto.enable_early_data = cfg.zero_rtt;
    crypto.jls_config = quinn::rustls::jls::JlsClientConfig::new(&cfg.password, &cfg.username);
    crypto.chrome_parrot = cfg.chrome_parrot;
    crypto.cert_decompressors = if cfg.chrome_parrot {
        vec![quinn::rustls::compress::BROTLI_DECOMPRESSOR]
    } else {
        Vec::new()
    };
    let tp_cfg = gen_client_transport_config(
        cfg,
        cached_rtt_us,
        fec_tx_gate,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        restored_loss_ppm as f32 / 1_000_000.0,
    );
    let mut config = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).expect("rustls config can't created"),
    ));

    config.transport_config(Arc::new(tp_cfg));
    if cfg.chrome_parrot {
        config.initial_dst_cid_provider(Arc::new(|| {
            use quinn_proto::ConnectionIdGenerator;
            quinn_proto::RandomConnectionIdGenerator::new(8).generate_cid()
        }));
    }
    (config, session_store, restored_rtt_us, restored_loss_ppm)
}

#[derive(Debug)]
struct NoClientCertResolver;

impl quinn::rustls::client::ResolvesClientCert for NoClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[quinn::rustls::SignatureScheme],
    ) -> Option<Arc<quinn::rustls::sign::CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

fn bind_server_udp_socket(bind_addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() {
        let _ = socket
            .set_only_v6(false)
            .map_err(|e| warn!("failed to enable dual-stack UDP socket: {}", e));
    }
    socket.bind(&bind_addr.into())?;
    crate::utils::socket_opt::tune_udp_socket_buffers(&socket);
    Ok(socket.into())
}

fn build_rustls_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    priv_key: PrivateKeyDer<'static>,
) -> RustlsServerConfig {
    RustlsServerConfig::builder_with_provider(Arc::new(crypto_provider::default_provider()))
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_chain, priv_key)
        .expect("invalid cert or key when create shadowquic server")
}

fn apply_upstream_fingerprint(
    fp: upstream_mimic::UpstreamFingerprint,
    endpoint: &quinn::Endpoint,
    state: &std::sync::Mutex<ServerCryptoState>,
    upstream_start_pn: &Arc<AtomicU64>,
    upstream_scid_len: &Arc<AtomicUsize>,
    upstream_tp_mimic: &Arc<std::sync::Mutex<Option<quinn_proto::UpstreamServerTpMimic>>>,
) {
    if let Some(pn) = fp.start_pn {
        upstream_start_pn.store(pn, Relaxed);
    }
    if let Some(len) = fp.scid_len {
        upstream_scid_len.store(len.clamp(1, upstream_mimic::QUIC_MAX_CID_LEN), Release);
    }
    let learned_tp = fp.transport_params;
    if learned_tp.is_some() {
        *upstream_tp_mimic.lock().unwrap_or_else(|e| e.into_inner()) = learned_tp;
    }
    if fp.cert_chain.is_empty() {
        if learned_tp.is_some() {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            let state_ref = &mut *guard;
            let quinn_cfg = gen_server_config(
                &state_ref.cfg,
                &mut state_ref.crypto,
                upstream_start_pn.clone(),
                learned_tp,
            );
            endpoint.set_server_config(Some(quinn_cfg));
        }
        debug!(
            start_pn = ?fp.start_pn,
            scid_len = ?fp.scid_len,
            transport_params = ?learned_tp,
            "applied partial upstream QUIC fingerprint without certificate chain"
        );
        return;
    }

    let (effective_name, upstream_addr) = {
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        (
            upstream_mimic::effective_cert_server_name(
                guard.cfg.server_name.as_deref(),
                &guard.cfg.jls_upstream.addr,
            ),
            guard.cfg.jls_upstream.addr.clone(),
        )
    };

    let target_brotli_len = upstream_mimic::encoded_tls13_cert_brotli_len(&fp.cert_chain);
    let cert_count = fp.cert_chain.len();
    let (calibrated_chain, priv_key) =
        upstream_mimic::build_calibrated_cert_chain(&effective_name, &fp.cert_chain);
    let calibrated_brotli_len = upstream_mimic::encoded_tls13_cert_brotli_len(&calibrated_chain);

    let tp_mimic = *upstream_tp_mimic.lock().unwrap_or_else(|e| e.into_inner());
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    let mut new_crypto = build_rustls_server_config(calibrated_chain, priv_key);
    new_crypto.ticketer = guard.crypto.ticketer.clone();
    new_crypto.jls_config = guard.crypto.jls_config.clone();
    let quinn_cfg = gen_server_config(
        &guard.cfg,
        &mut new_crypto,
        upstream_start_pn.clone(),
        tp_mimic,
    );
    endpoint.set_server_config(Some(quinn_cfg));
    guard.crypto = new_crypto;

    info!(
        upstream = %upstream_addr,
        start_pn = ?fp.start_pn,
        scid_len = ?fp.scid_len,
        transport_params = ?tp_mimic,
        cert_count,
        target_brotli_len,
        calibrated_brotli_len,
        "aligned server certificate chain and handshake fingerprint with jls-upstream"
    );
}

#[async_trait]
impl QuicServer for EndServer {
    type C = Connection;
    type SC = ShadowQuicServerCfg;
    async fn new(cfg: &Self::SC) -> SResult<Self> {
        let initial_server_name = upstream_mimic::effective_cert_server_name(
            cfg.server_name.as_deref(),
            &cfg.jls_upstream.addr,
        );
        let (cert_chain, priv_key) =
            upstream_mimic::build_fallback_cert_chain(&initial_server_name);
        let mut crypto = build_rustls_server_config(cert_chain, priv_key);

        let upstream_start_pn = Arc::new(AtomicU64::new(0));
        let upstream_tp_mimic = Arc::new(std::sync::Mutex::new(None));
        let upstream_scid_len = Arc::new(AtomicUsize::new(upstream_mimic::DEFAULT_SERVER_CID_LEN));
        let config = gen_server_config(cfg, &mut crypto, upstream_start_pn.clone(), None);
        let socket = bind_server_udp_socket(cfg.bind_addr)?;
        socket.set_nonblocking(true)?;
        let mut endpoint_cfg = quinn::EndpointConfig::default();
        endpoint_cfg.grease_quic_bit(false);
        let scid_len_for_gen = upstream_scid_len.clone();
        endpoint_cfg.cid_generator(Arc::new(
            move || -> Box<dyn quinn_proto::ConnectionIdGenerator> {
                Box::new(upstream_mimic::DynamicInitialCidGenerator::new(
                    scid_len_for_gen.clone(),
                ))
            },
        ));
        let endpoint = quinn::Endpoint::new(
            endpoint_cfg,
            Some(config.clone()),
            socket,
            quinn::default_runtime().expect("no runtime found for quinn"),
        )?;

        let state = Arc::new(std::sync::Mutex::new(ServerCryptoState {
            cfg: cfg.clone(),
            crypto,
        }));

        if !cfg.jls_upstream.addr.is_empty() {
            let upstream_addr = cfg.jls_upstream.addr.clone();
            let server_name = cfg.server_name.clone();
            let alpn = cfg.alpn.clone();
            let endpoint_clone = endpoint.clone();
            let state_weak = Arc::downgrade(&state);
            let pn_target = upstream_start_pn.clone();
            let scid_target = upstream_scid_len.clone();
            let tp_target = upstream_tp_mimic.clone();
            tokio::spawn(async move {
                upstream_mimic::probe_upstream_with_retry(
                    upstream_addr,
                    server_name,
                    alpn,
                    false,
                    Duration::from_secs(3),
                    &[Duration::from_secs(2), Duration::from_secs(4)],
                    move |fp| {
                        let Some(state_arc) = state_weak.upgrade() else {
                            return false;
                        };
                        apply_upstream_fingerprint(
                            fp,
                            &endpoint_clone,
                            &state_arc,
                            &pn_target,
                            &scid_target,
                            &tp_target,
                        );
                        true
                    },
                )
                .await;
            });
        }

        let zero_rtt = Arc::new(AtomicBool::new(cfg.zero_rtt));
        let (sd, rv) = tokio::sync::mpsc::channel(ACCEPT_QUEUE_CAPACITY);
        let mut bg_tasks = tokio::task::JoinSet::new();
        let ep_clone = endpoint.clone();
        let zero_rtt_clone = zero_rtt.clone();
        bg_tasks.spawn(
            async move {
                let mut tasks = tokio::task::JoinSet::new();
                while let Some(conn) = ep_clone.accept().await
                    && let Ok(permit) = sd.clone().reserve_owned().await
                {
                    let zero_rtt = zero_rtt_clone.load(Relaxed);
                    while tasks.try_join_next().is_some() {}
                    tasks.spawn(
                        async move {
                            let conn = accept_handshaked(conn, zero_rtt).await;
                            permit.send(conn);
                        }
                        .in_current_span(),
                    );
                }
            }
            .in_current_span(),
        );

        Ok(EndServer {
            inner: endpoint,
            state,
            zero_rtt,
            upstream_start_pn,
            upstream_tp_mimic,
            upstream_scid_len,
            _bg_tasks: Arc::new(bg_tasks),
            conn_recv: Arc::new(tokio::sync::Mutex::new(rv)),
        })
    }
    async fn update_config(&self, cfg: &Self::SC) -> SResult<()> {
        let tp_mimic = *self
            .upstream_tp_mimic
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut *guard;
        state.cfg = cfg.clone();
        let config = gen_server_config(
            &state.cfg,
            &mut state.crypto,
            self.upstream_start_pn.clone(),
            tp_mimic,
        );
        self.inner.set_server_config(Some(config));
        self.zero_rtt.store(cfg.zero_rtt, Relaxed);
        Ok(())
    }
    async fn accept(&self) -> Result<Self::C, QuicErrorRepr> {
        self.conn_recv
            .lock()
            .await
            .recv()
            .await
            .ok_or(QuicErrorRepr::QuicEndpointClosed)
            .and_then(|x| x)
    }
}

async fn accept_handshaked(
    conn: quinn::Incoming,
    zero_rtt: bool,
) -> Result<Connection, QuicErrorRepr> {
    let mut conn = conn.accept()?;
    let connection = if zero_rtt {
        let _ = conn.handshake_data().await?;
        match conn.into_0rtt() {
            Ok(conn) => {
                if conn.is_jls().is_none() {
                    conn.authenticated().await?;
                }
                let conn_clone = conn.clone();
                tokio::spawn(
                    async move {
                        if let Err(error) = conn_clone.authenticated().await {
                            debug!(%error, "0-RTT handshake failed");
                            return;
                        }
                        debug!("0-RTT handshake completed");
                        if conn_clone.is_jls() == Some(false) {
                            error!("JLS hijacked or wrong pwd/iv");
                            conn_clone.close(0u8.into(), b"");
                        }
                    }
                    .in_current_span(),
                );
                conn
            }
            Err(conn) => conn.await?,
        }
    } else {
        conn.await?
    };
    if connection.is_jls() == Some(false) {
        error!("JLS hijacked or wrong pwd/iv");
        connection.close(0u8.into(), b"");
        return Err(QuicErrorRepr::JlsAuthFailed);
    }
    Ok(connection)
}

fn gen_server_config(
    cfg: &ShadowQuicServerCfg,
    crypto: &mut RustlsServerConfig,
    upstream_start_pn: Arc<AtomicU64>,
    upstream_tp_mimic: Option<quinn_proto::UpstreamServerTpMimic>,
) -> quinn::ServerConfig {
    crypto.alpn_protocols = cfg
        .alpn
        .iter()
        .cloned()
        .map(|alpn| alpn.into_bytes())
        .collect();
    crypto.max_early_data_size = if cfg.zero_rtt { u32::MAX } else { 0 };
    crypto.send_half_rtt_data = cfg.zero_rtt;

    let mut jls_config =
        quinn::rustls::jls::JlsServerConfig::default().share_replay_filter_from(&crypto.jls_config);
    for user in &cfg.users {
        jls_config = jls_config.add_user(user.password.clone(), user.username.clone());
    }
    if let Some(sni) = &cfg.server_name {
        jls_config = jls_config.with_server_name(sni.clone());
    }
    jls_config = jls_config
        .with_rate_limit(cfg.jls_upstream.rate_limit)
        .with_upstream_addr(cfg.jls_upstream.addr.clone())
        .enable(true);
    crypto.jls_config = jls_config.into();

    let mut tp_cfg = TransportConfig::default();

    let mtudis = if cfg.mtu_discovery {
        let mut mtudis = MtuDiscoveryConfig::default();
        mtudis.black_hole_cooldown(Duration::from_secs(120));
        mtudis.interval(Duration::from_secs(90));
        mtudis.blackhole_reset_mtu(cfg.blackhole_detection);
        mtudis.black_hole_threshold(cfg.blackhole_threshold);
        Some(mtudis)
    } else {
        None
    };

    tp_cfg
        .max_concurrent_bidi_streams(cfg.max_concurrent_bidi_streams.into())
        .max_concurrent_uni_streams(cfg.max_concurrent_uni_streams.into())
        .mtu_discovery_config(mtudis)
        .min_mtu(cfg.min_mtu)
        .initial_mtu(cfg.initial_mtu)
        .realistic_server_initial(true)
        .early_data_jitter(true)
        .server_initial_start_pn(upstream_start_pn)
        .upstream_server_tp_mimic(upstream_tp_mimic)
        .enable_segmentation_offload(cfg.gso);

    if !cfg.gso {
        tracing::warn!("disabling QUIC segmentation offload (GSO)");
    }

    match cfg.congestion_control {
        CongestionControl::Brutal(ref brutal) => {
            tracing::info!(?brutal, "using brutal congestion control");
            let brutal_config = BrutalConfig::new(
                brutal.bandwidth,
                brutal.min_window,
                brutal.cwnd_gain,
                brutal.min_ack_rate,
                brutal.min_sample_count,
                brutal.ack_compensate,
            );
            tp_cfg.congestion_controller_factory(Arc::new(brutal_config))
        }
        CongestionControl::Bbr => {
            tp_cfg.congestion_controller_factory(Arc::new(BbrConfig::default()))
        }
        CongestionControl::Bbr3 => {
            warn!("BBR3 is not implemented yet in client, fallback to BBR");
            tp_cfg.congestion_controller_factory(Arc::new(BbrConfig::default()))
        }
        CongestionControl::Cubic => {
            let cubic_config = CubicConfig::default();
            tp_cfg.congestion_controller_factory(Arc::new(cubic_config))
        }
        CongestionControl::NewReno => {
            let new_reno = NewRenoConfig::default();
            tp_cfg.congestion_controller_factory(Arc::new(new_reno))
        }
    };
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(crypto.clone()).expect("rustls config can't created"),
    ));
    if let Some(window) = cfg.send_window {
        tp_cfg.send_window(window);
    }
    tp_cfg.stream_receive_window(var_int(cfg.stream_receive_window));
    if let Some(window) = cfg.receive_window {
        tp_cfg.receive_window(var_int(window));
    }
    tp_cfg.datagram_send_buffer_size(MAX_DATAGRAM_WINDOW.try_into().unwrap());
    tp_cfg.datagram_receive_buffer_size(Some(MAX_DATAGRAM_WINDOW as usize));
    tp_cfg.fec_config(cfg.fec.to_quinn_fec_config(None));
    config.transport_config(Arc::new(tp_cfg));
    config
}

impl From<quinn::ConnectionError> for QuicErrorRepr {
    fn from(value: quinn::ConnectionError) -> Self {
        match value {
            quinn::ConnectionError::JlsAuthFailed(_) => QuicErrorRepr::JlsAuthFailed,
            other => QuicErrorRepr::QuicConnection(format!("{other}")),
        }
    }
}

impl From<quinn::ConnectError> for QuicErrorRepr {
    fn from(value: quinn::ConnectError) -> Self {
        QuicErrorRepr::QuicConnect(format!("{}", value))
    }
}

impl From<quinn::SendDatagramError> for QuicErrorRepr {
    fn from(value: quinn::SendDatagramError) -> Self {
        QuicErrorRepr::QuicSendDatagramError(format!("{}", value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::{QuicClient, QuicServer};
    use quinn_proto::ConnectionIdGenerator;
    use std::collections::{BTreeMap, HashSet};

    #[test]
    fn chrome_parrot_client_cfg_generates_valid_config() {
        let cfg = ShadowQuicClientCfg {
            chrome_parrot: true,
            ..Default::default()
        };
        let _client_cfg = gen_client_cfg(&cfg);
    }

    #[test]
    fn chrome_parrot_zero_length_cid_generator() {
        let mut cid_gen = quinn_proto::RandomConnectionIdGenerator::new(0);
        assert_eq!(cid_gen.cid_len(), 0);
        assert_eq!(cid_gen.generate_cid().len(), 0);
    }

    #[test]
    fn x25519_mlkem768_roundtrip_fallback_and_modulus_validation() {
        let group = crypto_provider::kx_group::X25519MLKEM768;
        let client_kx = group.start().expect("client keygen");
        assert_eq!(client_kx.pub_key().len(), 1216);

        let (comp_group, comp_pub) = client_kx
            .hybrid_component()
            .expect("hybrid classical share");
        assert_eq!(comp_group, quinn::rustls::NamedGroup::X25519);
        assert_eq!(comp_pub.len(), 32);

        let server_completed = group
            .start_and_complete(client_kx.pub_key())
            .expect("server encaps");
        assert_eq!(server_completed.pub_key.len(), 1120);
        assert_eq!(server_completed.secret.secret_bytes().len(), 64);

        let client_secret = client_kx
            .complete(&server_completed.pub_key)
            .expect("client decaps");
        assert_eq!(
            client_secret.secret_bytes(),
            server_completed.secret.secret_bytes()
        );

        // Classical X25519 fallback via hybrid_component
        let client_kx_fb = group.start().unwrap();
        let (_, cl_share) = client_kx_fb.hybrid_component().unwrap();
        let server_cl = crypto_provider::kx_group::X25519
            .start_and_complete(cl_share)
            .unwrap();
        let client_cl_secret = client_kx_fb
            .complete_hybrid_component(&server_cl.pub_key)
            .unwrap();
        assert_eq!(
            client_cl_secret.secret_bytes(),
            server_cl.secret.secret_bytes()
        );

        // FIPS 203 §7.2 encapsulation key modulus check (0xfff = 4095 >= 3329 must fail)
        let bad_client_share = vec![0xffu8; 1216];
        assert!(group.start_and_complete(&bad_client_share).is_err());
    }

    #[cfg(all(feature = "ring", feature = "aws-lc-rs"))]
    #[test]
    fn ring_and_aws_lc_rs_x25519_mlkem768_interoperate_both_ways() {
        let ring_group = quinn::rustls::crypto::ring::kx_group::X25519MLKEM768;
        let aws_group = quinn::rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;

        // ring client -> aws-lc-rs server
        let ring_client = ring_group.start().unwrap();
        let aws_server = aws_group.start_and_complete(ring_client.pub_key()).unwrap();
        let ring_secret = ring_client.complete(&aws_server.pub_key).unwrap();
        assert_eq!(ring_secret.secret_bytes(), aws_server.secret.secret_bytes());

        // aws-lc-rs client -> ring server
        let aws_client = aws_group.start().unwrap();
        let ring_server = ring_group.start_and_complete(aws_client.pub_key()).unwrap();
        let aws_secret = aws_client.complete(&ring_server.pub_key).unwrap();
        assert_eq!(aws_secret.secret_bytes(), ring_server.secret.secret_bytes());
    }

    fn read_varint(buf: &[u8], pos: &mut usize) -> u64 {
        let first = buf[*pos];
        let len = 1usize << (first >> 6);
        let mut val = u64::from(first & 0x3f);
        for &b in &buf[*pos + 1..*pos + len] {
            val = (val << 8) | u64::from(b);
        }
        *pos += len;
        val
    }

    fn decrypt_client_initial(datagram: &[u8]) -> (u8, usize, u64, usize, Vec<u8>) {
        let provider = crypto_provider::default_provider();
        let suite = provider
            .cipher_suites
            .iter()
            .find(|s| s.suite() == quinn::rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
            .unwrap()
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap();

        assert_eq!(datagram[0] & 0xc0, 0xc0, "fixed bit must not be greased");
        assert_eq!(&datagram[1..5], &[0, 0, 0, 1], "QUIC v1");
        let dcid_len = datagram[5] as usize;
        assert_eq!(dcid_len, 8);
        let dcid = &datagram[6..6 + dcid_len];
        let scid_len = datagram[6 + dcid_len] as usize;
        let mut pos = 7 + dcid_len + scid_len;
        let token_len = read_varint(datagram, &mut pos) as usize;
        pos += token_len;
        let pkt_len = read_varint(datagram, &mut pos) as usize;
        let pn_offset = pos;
        assert_eq!(
            pn_offset + pkt_len,
            datagram.len(),
            "Initial packet must fill entire 1250B UDP datagram without coalescing"
        );

        let keys = suite
            .keys(
                dcid,
                quinn::rustls::Side::Server,
                quinn::rustls::quic::Version::V1,
            )
            .remote;
        let sample = &datagram[pn_offset + 4..pn_offset + 20];
        let mut first = datagram[0];
        let mut pn_bytes: [u8; 4] = datagram[pn_offset..pn_offset + 4].try_into().unwrap();
        keys.header
            .decrypt_in_place(sample, &mut first, &mut pn_bytes)
            .unwrap();
        let pn_len = ((first & 0x03) + 1) as usize;
        let pn = pn_bytes[..pn_len]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));

        let mut buf = datagram.to_vec();
        buf[0] = first;
        buf[pn_offset..pn_offset + pn_len].copy_from_slice(&pn_bytes[..pn_len]);
        let (header, payload_and_tag) = buf.split_at_mut(pn_offset + pn_len);
        let plaintext = keys
            .packet
            .decrypt_in_place(pn, header, payload_and_tag)
            .unwrap()
            .to_vec();

        (first, pn_len, pn, scid_len, plaintext)
    }

    #[tokio::test]
    async fn chrome_parrot_emits_authentic_chrome_initial_flight_and_client_hello() {
        let server_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gemini.google.com".into(),
            alpn: vec!["h3".into()],
            password: "secret".into(),
            username: "admin".into(),
            chrome_parrot: true,
            gso: false,
            ..Default::default()
        };

        let client = EndClient::new(&cfg).await.unwrap();

        let connect_task = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(150),
                client.connect(server_addr, "gemini.google.com"),
            )
            .await;
        });

        let mut datagrams = Vec::new();
        for _ in 0..2 {
            let mut recv_buf = vec![0u8; 2048];
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), server_sock.recv_from(&mut recv_buf))
                    .await
                    .expect("timed out waiting for Initial datagram")
                    .unwrap();
            recv_buf.truncate(len);
            datagrams.push(recv_buf);
        }
        let _ = connect_task.await;

        assert_eq!(datagrams[0].len(), 1250);
        assert_eq!(datagrams[1].len(), 1250);

        let (first1, pn_len1, pn1, scid_len1, pt1) = decrypt_client_initial(&datagrams[0]);
        let (first2, pn_len2, pn2, scid_len2, pt2) = decrypt_client_initial(&datagrams[1]);

        assert_eq!(scid_len1, 0);
        assert_eq!(scid_len2, 0);
        assert_eq!((first1, pn_len1, pn1), (0xc0, 1, 1));
        assert_eq!((first2, pn_len2, pn2), (0xc1, 2, 2));

        let mut reassembled = BTreeMap::new();
        for (pkt_idx, pt) in [&pt1, &pt2].into_iter().enumerate() {
            let mut pos = 0usize;
            let mut crypto_offsets = Vec::new();
            let mut ping_count = 0usize;
            let mut pad_count = 0usize;
            while pos < pt.len() {
                let ty = read_varint(pt, &mut pos);
                match ty {
                    0 => pad_count += 1,
                    1 => ping_count += 1,
                    6 => {
                        let off = read_varint(pt, &mut pos) as usize;
                        let len = read_varint(pt, &mut pos) as usize;
                        crypto_offsets.push(off);
                        for (i, &b) in pt[pos..pos + len].iter().enumerate() {
                            assert!(
                                reassembled.insert(off + i, b).is_none(),
                                "overlapping CRYPTO byte at {}",
                                off + i
                            );
                        }
                        pos += len;
                    }
                    other => panic!("unexpected frame 0x{other:x} in Initial #{pkt_idx}"),
                }
            }
            assert!(
                crypto_offsets.len() >= 4,
                "Chaos protection should split CRYPTO into >= 4 frames, got {:?}",
                crypto_offsets
            );
            assert!(
                ping_count >= 2,
                "Chaos protection should inject PING frames"
            );
            assert!(pad_count > 0, "Chaos protection should include PADDING");
            if pkt_idx == 0 {
                assert!(
                    crypto_offsets.contains(&0),
                    "Initial #1 should include offset 0"
                );
            }
        }

        let ch_len = reassembled.len();
        let ch: Vec<u8> = (0..ch_len).map(|i| reassembled[&i]).collect();
        assert_eq!(ch[0], 0x01, "ClientHello handshake type");
        let body_len = ((ch[1] as usize) << 16) | ((ch[2] as usize) << 8) | (ch[3] as usize);
        assert_eq!(body_len + 4, ch.len());

        let body = &ch[4..];
        assert_eq!(&body[0..2], &[0x03, 0x03], "TLS 1.2 legacy version");
        assert_eq!(body[34], 0, "QUIC ClientHello must have empty session_id");
        assert_eq!(&body[35..37], &[0x00, 0x06], "3 cipher suites");
        assert_eq!(
            &body[37..43],
            &[0x13, 0x01, 0x13, 0x02, 0x13, 0x03],
            "Chrome cipher suite order"
        );
        assert_eq!(&body[43..45], &[0x01, 0x00], "null compression");

        let ext_total_len = u16::from_be_bytes([body[45], body[46]]) as usize;
        assert_eq!(47 + ext_total_len, body.len());

        let mut p = 47usize;
        let mut ext_map = BTreeMap::new();
        while p < body.len() {
            let et = u16::from_be_bytes([body[p], body[p + 1]]);
            let el = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            let ev = &body[p + 4..p + 4 + el];
            p += 4 + el;
            assert!(ext_map.insert(et, ev.to_vec()).is_none(), "duplicate ext");
        }

        let expected_exts: HashSet<u16> = [
            0x0000, 0x000a, 0x000d, 0x0010, 0x001b, 0x002b, 0x002d, 0x0033, 0x0039, 0x44cd, 0xca34,
            0xfe0d,
        ]
        .into_iter()
        .collect();
        let actual_exts: HashSet<u16> = ext_map.keys().copied().collect();
        assert_eq!(actual_exts, expected_exts);

        // Supported groups: X25519MLKEM768, X25519, secp256r1, secp384r1
        assert_eq!(
            ext_map[&0x000a],
            vec![0x00, 0x08, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]
        );
        // Signature algorithms: exact Chrome 155 11 algorithms (ML-DSA-44/65/87 + ECDSA/RSA-PSS/RSA-PKCS1)
        assert_eq!(
            ext_map[&0x000d],
            vec![
                0x00, 0x16, 0x09, 0x04, 0x09, 0x05, 0x09, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
                0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01
            ]
        );
        // Trust Anchors (draft-ietf-tls-trust-anchor-ids): empty list
        assert_eq!(ext_map[&0xca34], vec![0x00, 0x00]);
        // Compress certificate: Brotli (0x0002)
        assert_eq!(ext_map[&0x001b], vec![0x02, 0x00, 0x02]);
        // Supported versions: TLS 1.3 only
        assert_eq!(ext_map[&0x002b], vec![0x02, 0x03, 0x04]);
        // PSK key exchange modes: psk_dhe_ke
        assert_eq!(ext_map[&0x002d], vec![0x01, 0x01]);
        // ALPN & ALPS (application_settings_new): ["h3"]
        assert_eq!(ext_map[&0x0010], vec![0x00, 0x03, 0x02, b'h', b'3']);
        assert_eq!(ext_map[&0x44cd], vec![0x00, 0x03, 0x02, b'h', b'3']);

        // Key share: X25519MLKEM768 (1216B) + X25519 (32B) = 1258B total
        let ks = &ext_map[&0x0033];
        assert_eq!(ks.len(), 1258);
        assert_eq!(&ks[0..6], &[0x04, 0xe8, 0x11, 0xec, 0x04, 0xc0]);
        assert_eq!(&ks[1222..1226], &[0x00, 0x1d, 0x00, 0x20]);

        // GREASE ECH: Outer (0x00), HKDF_SHA256 (0x0001), AES_128_GCM (0x0001), 32B X25519 enc, 176B payload
        let ech = &ext_map[&0xfe0d];
        assert_eq!(ech.len(), 218);
        assert_eq!(&ech[0..5], &[0x00, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(&ech[6..8], &[0x00, 0x20]);
        assert_eq!(&ech[40..42], &[0x00, 0xb0]);

        // QUIC Transport Parameters
        let tp = &ext_map[&0x0039];
        let mut tp_pos = 0usize;
        let mut tps = BTreeMap::new();
        let mut reserved_count = 0usize;
        while tp_pos < tp.len() {
            let tid = read_varint(tp, &mut tp_pos);
            let tlen = read_varint(tp, &mut tp_pos) as usize;
            let tval = tp[tp_pos..tp_pos + tlen].to_vec();
            tp_pos += tlen;
            if tid >= (1 << 30) && tid % 31 == 27 {
                reserved_count += 1;
            } else {
                tps.insert(tid, tval);
            }
        }
        assert_eq!(reserved_count, 1);
        assert!(!tps.contains_key(&0x2ab2), "must not send grease_quic_bit");
        assert!(
            !tps.contains_key(&0xff04de1b),
            "must not send min_ack_delay"
        );
        assert_eq!(tps[&0x03], vec![0x45, 0xc0], "max_udp_payload_size = 1472");
        assert_eq!(
            tps[&0x20],
            vec![0x80, 0x01, 0x00, 0x00],
            "max_datagram_frame_size = 65536"
        );
        assert_eq!(tps[&0x3128], b"ORIG");
        assert_eq!(tps[&0x0f], Vec::<u8>::new());
        assert_eq!(tps[&0x11].len(), 12);
    }

    #[tokio::test]
    async fn chrome_parrot_completes_jls_handshake_and_0rtt_resumption() {
        let server_cfg = ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: "127.0.0.1:9".into(),
                ..Default::default()
            },
            server_name: Some("gemini.google.com".into()),
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };

        let server = EndServer::new(&server_cfg).await.unwrap();
        let server_addr = server.inner.local_addr().unwrap();

        let server_handle = tokio::spawn(async move {
            for _ in 0..2 {
                let conn = server.accept().await.unwrap();
                assert_eq!(conn.jls_chosen_user().as_deref(), Some("admin"));
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let mut buf = [0u8; 5];
                recv.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello");
                send.write_all(b"world").await.unwrap();
                let _ = send.finish();
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        });

        let client_cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gemini.google.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            zero_rtt: true,
            chrome_parrot: true,
            ..Default::default()
        };

        let client = EndClient::new(&client_cfg).await.unwrap();

        // 1st connection: full 1-RTT PQ + JLS + Chaos handshake
        let conn1 = client
            .connect(server_addr, "gemini.google.com")
            .await
            .unwrap();
        let (mut send1, mut recv1) = conn1.open_bi().await.unwrap();
        send1.write_all(b"hello").await.unwrap();
        let _ = send1.finish();
        let mut reply1 = [0u8; 5];
        recv1.read_exact(&mut reply1).await.unwrap();
        assert_eq!(&reply1, b"world");
        // Allow NewSessionTicket to arrive for 0-RTT cache
        tokio::time::sleep(Duration::from_millis(30)).await;
        conn1.close(0u8.into(), b"done");

        // 2nd connection: 0-RTT + PSK resumption with Chrome parrot
        let conn2 = client
            .connect(server_addr, "gemini.google.com")
            .await
            .unwrap();
        let (mut send2, mut recv2) = conn2.open_bi().await.unwrap();
        send2.write_all(b"hello").await.unwrap();
        let _ = send2.finish();
        let mut reply2 = [0u8; 5];
        recv2.read_exact(&mut reply2).await.unwrap();
        assert_eq!(&reply2, b"world");
        conn2.close(0u8.into(), b"done");

        server_handle.await.unwrap();
    }

    #[test]
    fn udp_socket_buffers_are_enlarged() {
        let std_sock = bind_server_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let sock_ref = socket2::SockRef::from(&std_sock);
        assert!(sock_ref.recv_buffer_size().unwrap() >= 1024 * 1024);
        assert!(sock_ref.send_buffer_size().unwrap() >= 1024 * 1024);
    }

    fn reencrypt_initial_with_dcid(orig_datagram: &[u8], new_dcid: &[u8; 8]) -> Vec<u8> {
        let (_first, _pn_len, pn, scid_len, plaintext) = decrypt_client_initial(orig_datagram);
        assert_eq!(scid_len, 0);

        let provider = crypto_provider::default_provider();
        let suite = provider
            .cipher_suites
            .iter()
            .find(|s| s.suite() == quinn::rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
            .unwrap()
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap();
        let keys = suite
            .keys(
                new_dcid,
                quinn::rustls::Side::Client,
                quinn::rustls::quic::Version::V1,
            )
            .local;

        let mut pkt = Vec::with_capacity(1250);
        let first_plain = 0xc1u8; // 2-byte PN
        pkt.push(first_plain);
        pkt.extend_from_slice(&[0, 0, 0, 1]);
        pkt.push(8);
        pkt.extend_from_slice(new_dcid);
        pkt.push(0); // SCID len
        pkt.push(0); // Token len

        let rem_len = 2 + plaintext.len() + 16;
        assert!(rem_len < 16384);
        let len_vi = (0x4000u16 | (rem_len as u16)).to_be_bytes();
        pkt.extend_from_slice(&len_vi);
        let pn_offset = pkt.len();
        pkt.extend_from_slice(&(pn as u16).to_be_bytes());
        let header_len = pkt.len();
        pkt.extend_from_slice(&plaintext);
        let (header, body) = pkt.split_at_mut(header_len);
        let tag = keys.packet.encrypt_in_place(pn, header, body).unwrap();
        pkt.extend_from_slice(tag.as_ref());

        let sample: [u8; 16] = pkt[pn_offset + 4..pn_offset + 20].try_into().unwrap();
        let (first_slice, rest) = pkt.split_at_mut(1);
        keys.header
            .encrypt_in_place(
                &sample,
                &mut first_slice[0],
                &mut rest[pn_offset - 1..pn_offset + 1],
            )
            .unwrap();
        pkt
    }

    #[tokio::test]
    async fn jls_replay_attack_is_detected_and_rejected_silently() {
        let server_cfg = ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: "127.0.0.1:9".into(),
                ..Default::default()
            },
            server_name: Some("gemini.google.com".into()),
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };
        let server = EndServer::new(&server_cfg).await.unwrap();
        let real_server_addr = server.inner.local_addr().unwrap();

        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();

        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let captured_clone = captured.clone();
        let relay_task = tokio::spawn(async move {
            let mut client_src = None;
            let mut buf = vec![0u8; 2048];
            for _ in 0..16 {
                let Ok(Ok((n, src))) = tokio::time::timeout(
                    Duration::from_millis(250),
                    relay_sock.recv_from(&mut buf),
                )
                .await
                else {
                    break;
                };
                if src != real_server_addr {
                    client_src = Some(src);
                    let pkt = buf[..n].to_vec();
                    if (pkt[0] & 0xf0) == 0xc0 {
                        captured_clone.lock().await.push(pkt.clone());
                    }
                    let _ = relay_sock.send_to(&pkt, real_server_addr).await;
                } else if let Some(caddr) = client_src {
                    let _ = relay_sock.send_to(&buf[..n], caddr).await;
                }
            }
        });

        let server_clone = server.clone();
        let accept1 = tokio::spawn(async move {
            let conn = server_clone.accept().await.unwrap();
            assert_eq!(conn.jls_chosen_user().as_deref(), Some("admin"));
        });

        let client_cfg = ShadowQuicClientCfg {
            addr: relay_addr.to_string(),
            server_name: "gemini.google.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            gso: false,
            ..Default::default()
        };
        let client = EndClient::new(&client_cfg).await.unwrap();
        let conn = client
            .connect(relay_addr, "gemini.google.com")
            .await
            .unwrap();
        accept1.await.unwrap();
        conn.close(0u8.into(), b"ok");
        let _ = relay_task.await;

        let initial_flight = captured.lock().await.clone();
        assert!(initial_flight.len() >= 2);

        // Attacker replays the exact authenticated ClientHello under a brand-new DCID
        let server_clone2 = server.clone();
        let accept_replay = tokio::spawn(async move { server_clone2.accept().await });

        let attacker = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let forged_dcid = [0x42, 0x19, 0x88, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        for pkt in &initial_flight[..2] {
            let replayed = reencrypt_initial_with_dcid(pkt, &forged_dcid);
            attacker.send_to(&replayed, real_server_addr).await.unwrap();
        }

        // Server must immediately reject the replayed JLS ClientHello with JlsAuthFailed
        // and send zero ServerHello/CLOSE packets back to the attacker after detection!
        let res = tokio::time::timeout(Duration::from_secs(2), accept_replay)
            .await
            .expect("replay rejection should be immediate without hanging")
            .unwrap();
        assert!(
            matches!(res, Err(QuicErrorRepr::JlsAuthFailed)),
            "expected JlsAuthFailed on replayed ClientHello, got {res:?}"
        );
    }

    #[tokio::test]
    async fn server_initial_coalesces_compactly_and_pool_rotates_ports() {
        let server_cfg = ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: "127.0.0.1:9".into(),
                ..Default::default()
            },
            server_name: Some("gemini.google.com".into()),
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };
        let server = EndServer::new(&server_cfg).await.unwrap();
        let server_addr = server.inner.local_addr().unwrap();

        let remote_ports = Arc::new(tokio::sync::Mutex::new(HashSet::new()));
        let ports_clone = remote_ports.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok(conn) = server.accept().await else {
                    break;
                };
                ports_clone
                    .lock()
                    .await
                    .insert(conn.remote_address().port());
                tokio::spawn(async move {
                    while let Ok((mut s, mut r)) = conn.accept_bi().await {
                        let mut b = vec![0u8; 64];
                        if let Ok(Some(n)) = r.read_chunk(64, true).await {
                            b.truncate(n.bytes.len());
                            let _ = s.write_all(&n.bytes).await;
                        }
                        let _ = s.finish();
                    }
                });
            }
        });

        let client_cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gemini.google.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            max_connections: 2,
            connection_rotate_secs: 1,
            ..Default::default()
        };
        let resolver_mgr = Arc::new(crate::dns::ResolverManager::default());
        let sq_client = Arc::new(crate::shadowquic::outbound::ShadowQuicClient::new(
            client_cfg,
            resolver_mgr,
        ));

        let mut first_slot_conn = None;
        for i in 0..2 {
            let (mut c_side, s_side) = tokio::io::duplex(256);
            tokio::io::AsyncWriteExt::shutdown(&mut c_side)
                .await
                .unwrap();
            let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
                stream: Box::new(s_side),
                dst: "127.0.0.1:80".parse::<SocketAddr>().unwrap().into(),
                src_addr: None,
                user_context: Default::default(),
            });
            let _ = crate::Outbound::handle(sq_client.as_ref(), req).await;
            if i == 0 {
                first_slot_conn = sq_client.quic_conn.lock().await.clone();
            }
        }
        assert_eq!(
            remote_ports.lock().await.len(),
            2,
            "max_connections=2 must open 2 distinct local UDP source ports"
        );

        // Wait past connection_rotate_secs (1s + up to 15% jitter) and verify smooth 5-tuple rotation + old slot cleanup
        tokio::time::sleep(Duration::from_millis(1250)).await;
        let (mut c_side, s_side) = tokio::io::duplex(256);
        tokio::io::AsyncWriteExt::shutdown(&mut c_side)
            .await
            .unwrap();
        let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
            stream: Box::new(s_side),
            dst: "127.0.0.1:80".parse::<SocketAddr>().unwrap().into(),
            src_addr: None,
            user_context: Default::default(),
        });
        let _ = crate::Outbound::handle(sq_client.as_ref(), req).await;
        assert_eq!(
            remote_ports.lock().await.len(),
            3,
            "expired slot must smoothly rotate onto a 3rd fresh UDP source port"
        );

        // Once active streams reach 0, the retired connection and its UDP socket must close cleanly
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(
            first_slot_conn.unwrap().close_reason().is_some(),
            "retired connection must close cleanly once active streams finish"
        );

        drop(sq_client);
        server_task.abort();
    }

    #[tokio::test]
    async fn server_initial_packet_inspection_verifies_coalescing_and_parameters() {
        let server_cfg = ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: "127.0.0.1:9".into(),
                ..Default::default()
            },
            server_name: Some("gemini.google.com".into()),
            alpn: vec!["h3".into()],
            zero_rtt: true,
            min_mtu: 1280,
            initial_mtu: 1360,
            ..Default::default()
        };
        let server = EndServer::new(&server_cfg).await.unwrap();
        let server_addr = server.inner.local_addr().unwrap();

        // Capture server outbound packets using a middlebox relay
        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();

        let client_captured = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let cc_clone = client_captured.clone();
        let server_captured = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let sc_clone = server_captured.clone();
        let relay_task = tokio::spawn(async move {
            let mut client_src = None;
            let mut buf = vec![0u8; 2048];
            for _ in 0..16 {
                let Ok(Ok((n, src))) = tokio::time::timeout(
                    Duration::from_millis(250),
                    relay_sock.recv_from(&mut buf),
                )
                .await
                else {
                    break;
                };
                if src != server_addr {
                    client_src = Some(src);
                    cc_clone.lock().await.push(buf[..n].to_vec());
                    let _ = relay_sock.send_to(&buf[..n], server_addr).await;
                } else if let Some(caddr) = client_src {
                    sc_clone.lock().await.push(buf[..n].to_vec());
                    let _ = relay_sock.send_to(&buf[..n], caddr).await;
                }
            }
        });

        let server_task = tokio::spawn(async move {
            let _ = server.accept().await;
        });

        let client_cfg = ShadowQuicClientCfg {
            addr: relay_addr.to_string(),
            server_name: "gemini.google.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            gso: false,
            ..Default::default()
        };
        let client = EndClient::new(&client_cfg).await.unwrap();
        let _ = client.connect(relay_addr, "gemini.google.com").await;
        let _ = relay_task.await;
        server_task.abort();

        let server_pkts = server_captured.lock().await.clone();
        assert!(
            !server_pkts.is_empty(),
            "server must reply with UDP datagrams"
        );

        // The very first datagram sent by the server must be a coalesced Server Initial + Handshake datagram!
        let first_datagram = &server_pkts[0];
        assert_eq!(
            first_datagram[0] & 0xf0,
            0xc0,
            "first packet must be Long Header Initial"
        );
        assert_eq!(&first_datagram[1..5], &[0, 0, 0, 1], "QUIC v1");

        let s_dcid_len = first_datagram[5] as usize;
        let s_scid_len = first_datagram[6 + s_dcid_len] as usize;
        let mut pos = 7 + s_dcid_len + s_scid_len;
        let tok_len = read_varint(first_datagram, &mut pos) as usize;
        pos += tok_len;
        let initial_payload_len = read_varint(first_datagram, &mut pos) as usize;
        let initial_end = pos + initial_payload_len;

        // Decrypt the Server Initial to verify zero PADDING frames and exact coalescing with Handshake
        let client_pkts = client_captured.lock().await.clone();
        let client_dcid = &client_pkts[0][6..6 + client_pkts[0][5] as usize];
        let provider = crypto_provider::default_provider();
        let suite = provider
            .cipher_suites
            .iter()
            .find(|s| s.suite() == quinn::rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
            .unwrap()
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap();
        let s_keys = suite
            .keys(
                client_dcid,
                quinn::rustls::Side::Client,
                quinn::rustls::quic::Version::V1,
            )
            .remote;
        let mut s_first = first_datagram[0];
        let mut s_pn_bytes: [u8; 4] = first_datagram[pos..pos + 4].try_into().unwrap();
        s_keys
            .header
            .decrypt_in_place(
                &first_datagram[pos + 4..pos + 20],
                &mut s_first,
                &mut s_pn_bytes,
            )
            .unwrap();
        let s_pn_len = ((s_first & 0x03) + 1) as usize;
        let s_pn = s_pn_bytes[..s_pn_len]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        let mut s_buf = first_datagram[..initial_end].to_vec();
        s_buf[0] = s_first;
        s_buf[pos..pos + s_pn_len].copy_from_slice(&s_pn_bytes[..s_pn_len]);
        let (s_hdr, s_body) = s_buf.split_at_mut(pos + s_pn_len);
        let s_pt = s_keys.packet.decrypt_in_place(s_pn, s_hdr, s_body).unwrap();
        assert_ne!(
            *s_pt.last().unwrap(),
            0,
            "Server Initial must not end with zero-padding"
        );

        assert!(
            first_datagram.len() > initial_end,
            "Server Initial must coalesce with Handshake in the same UDP datagram: datagram_len={}, initial_end={}",
            first_datagram.len(),
            initial_end
        );

        // Check coalesced packet header right after initial_end
        let coalesced_header_byte = first_datagram[initial_end];
        assert_eq!(
            coalesced_header_byte & 0xf0,
            0xe0,
            "coalesced packet in same datagram must be Handshake (0xe0), got 0x{coalesced_header_byte:02x}"
        );
    }

    #[tokio::test]
    async fn chrome_parrot_idles_out_without_keepalive_and_reconnects_on_demand() {
        let server_cfg = ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: "127.0.0.1:9".into(),
                ..Default::default()
            },
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };
        let server = EndServer::new(&server_cfg).await.unwrap();
        // Shorten server max_idle_timeout to 400ms so the negotiated QUIC idle timeout is fast in tests.
        {
            let mut crypto: RustlsServerConfig = server
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .crypto
                .clone();
            let mut server_quic_cfg = gen_server_config(
                &server_cfg,
                &mut crypto,
                server.upstream_start_pn.clone(),
                None,
            );
            let mut short_tp = TransportConfig::default();
            short_tp.max_idle_timeout(Some(Duration::from_millis(400).try_into().unwrap()));
            short_tp.realistic_server_initial(true);
            server_quic_cfg.transport_config(Arc::new(short_tp));
            server.inner.set_server_config(Some(server_quic_cfg));
        }
        let server_addr = server.inner.local_addr().unwrap();

        let remote_ports = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let ports_clone = remote_ports.clone();
        let server_task = tokio::spawn(async move {
            while let Ok(conn) = server.accept().await {
                ports_clone.lock().await.push(conn.remote_address().port());
                tokio::spawn(async move {
                    while let Ok((mut s, mut r)) = conn.accept_bi().await {
                        if let Ok(Some(n)) = r.read_chunk(64, true).await {
                            let _ = s.write_all(&n.bytes).await;
                        }
                        let _ = s.finish();
                    }
                });
            }
        });

        let client_cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gemini.google.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            max_connections: 1,
            connection_rotate_secs: 0,
            ..Default::default()
        };
        let resolver_mgr = Arc::new(crate::dns::ResolverManager::default());
        let sq_client = Arc::new(crate::shadowquic::outbound::ShadowQuicClient::new(
            client_cfg,
            resolver_mgr,
        ));

        // 1. Send traffic to open the connection on demand.
        let (mut c_side, s_side) = tokio::io::duplex(256);
        tokio::io::AsyncWriteExt::shutdown(&mut c_side)
            .await
            .unwrap();
        let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
            stream: Box::new(s_side),
            dst: "127.0.0.1:80".parse::<SocketAddr>().unwrap().into(),
            src_addr: None,
            user_context: Default::default(),
        });
        let _ = crate::Outbound::handle(sq_client.as_ref(), req).await;
        let first_conn = sq_client
            .quic_conn
            .lock()
            .await
            .clone()
            .expect("active conn");
        assert_eq!(remote_ports.lock().await.len(), 1);

        // 2. With no traffic and keep_alive_interval=0, the connection must idle out automatically
        //    and clear its cached slot.
        tokio::time::sleep(Duration::from_millis(850)).await;
        assert!(
            first_conn.close_reason().is_some(),
            "idle connection must automatically disconnect when there is no traffic"
        );
        assert!(
            sq_client.quic_conn.lock().await.is_none(),
            "cached slot must be cleared once the connection idles out"
        );

        // 3. New traffic reconnects seamlessly on a fresh local UDP port.
        let (mut c_side, s_side) = tokio::io::duplex(256);
        tokio::io::AsyncWriteExt::shutdown(&mut c_side)
            .await
            .unwrap();
        let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
            stream: Box::new(s_side),
            dst: "127.0.0.1:80".parse::<SocketAddr>().unwrap().into(),
            src_addr: None,
            user_context: Default::default(),
        });
        let _ = crate::Outbound::handle(sq_client.as_ref(), req).await;
        let ports = remote_ports.lock().await;
        assert_eq!(
            ports.len(),
            2,
            "subsequent traffic must reconnect cleanly after idle disconnect"
        );

        drop(sq_client);
        server_task.abort();
    }

    #[tokio::test]
    async fn zero_rtt_rejection_seamlessly_replays_first_request_and_skips_idle_stats_poll() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Start a local TCP echo target server.
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        // 2. Start a real ShadowQuicServer + DirectOut pipeline.
        let server_cfg = ShadowQuicServerCfg {
            tag: "inbound".into(),
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: "127.0.0.1:9".into(),
                ..Default::default()
            },
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };
        let sq_server = crate::shadowquic::inbound::ShadowQuicServer::new(server_cfg.clone())
            .await
            .unwrap();
        let server_endpoint = sq_server.endpoint.clone();
        let server_addr = server_endpoint.local_addr().unwrap();
        let resolver_mgr = Arc::new(crate::dns::ResolverManager::default());
        let direct_out = Arc::new(crate::direct::outbound::DirectOut::new(
            Default::default(),
            resolver_mgr.clone(),
        ));
        let server_mgr_task =
            tokio::spawn(crate::Manager::single(Box::new(sq_server), direct_out).run());

        let client_cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gemini.google.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            zero_rtt: true,
            max_connections: 1,
            connection_rotate_secs: 0,
            ..Default::default()
        };
        let sq_client = Arc::new(crate::shadowquic::outbound::ShadowQuicClient::new(
            client_cfg,
            resolver_mgr,
        ));

        // 3. First request establishes a 1-RTT connection and caches a 0-RTT session ticket.
        {
            let (mut app_side, proxy_side) = tokio::io::duplex(4096);
            let client_ref = sq_client.clone();
            let h = tokio::spawn(async move {
                let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
                    stream: Box::new(proxy_side),
                    dst: echo_addr.into(),
                    src_addr: None,
                    user_context: Default::default(),
                });
                crate::Outbound::handle(client_ref.as_ref(), req).await
            });
            app_side.write_all(b"warmup-ticket").await.unwrap();
            app_side.shutdown().await.unwrap();
            let mut reply = Vec::new();
            app_side.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"warmup-ticket");
            h.await.unwrap().unwrap();
        }
        // Give TLS NewSessionTicket a moment to arrive, then close the first connection
        // so the next request must dial a fresh QUIC connection using the cached 0-RTT ticket.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let first_conn = sq_client.quic_conn.lock().await.clone().unwrap();
        assert!(
            first_conn.stats.lock().await.is_none(),
            "without INFO logging or REST API, periodic GetConnStats must stay disabled"
        );
        first_conn.conn.close(0u32.into(), b"force reconnect");
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 4. Rotate the server's TLS session ticket key (by installing a fresh RustlsServerConfig
        //    with zero_rtt=false on the live endpoint) so the client's cached 0-RTT attempt is
        //    guaranteed to be rejected by the server (`ZeroRttRejected`) and fall back to 1-RTT.
        {
            let mut flipped_cfg = server_cfg.clone();
            flipped_cfg.zero_rtt = false;
            server_endpoint.update_config(&flipped_cfg).await.unwrap();
        }

        // 5. Send a 1200-byte initial payload immediately. Even though 0-RTT is rejected,
        //    the client must buffer and replay the payload seamlessly on 1-RTT with zero error!
        let payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
        let (mut app_side, proxy_side) = tokio::io::duplex(8192);
        let client_ref = sq_client.clone();
        let handle_fut = tokio::spawn(async move {
            let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
                stream: Box::new(proxy_side),
                dst: echo_addr.into(),
                src_addr: None,
                user_context: Default::default(),
            });
            crate::Outbound::handle(client_ref.as_ref(), req).await
        });
        app_side.write_all(&payload).await.unwrap();
        app_side.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        app_side.read_to_end(&mut echoed).await.unwrap();

        handle_fut
            .await
            .unwrap()
            .expect("rejected 0-RTT request must seamlessly retry on 1-RTT without error");
        assert_eq!(
            echoed, payload,
            "initial client payload must be replayed intact without losing a single byte"
        );

        server_mgr_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn stale_persistent_session_cache_after_server_restart_recovers_fast_and_evicts_old_tickets()
     {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let cache_path = cache_dir.path().join("session-cache.bin");

        let make_server_cfg = |bind_addr: SocketAddr| ShadowQuicServerCfg {
            tag: "inbound".into(),
            bind_addr,
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: "127.0.0.1:9".into(),
                ..Default::default()
            },
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };

        let resolver_mgr = Arc::new(crate::dns::ResolverManager::default());
        let sq_server_1 = crate::shadowquic::inbound::ShadowQuicServer::new(make_server_cfg(
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let server_addr = sq_server_1.endpoint.local_addr().unwrap();
        let server_ep_1 = sq_server_1.endpoint.clone();
        let direct_out_1 = Arc::new(crate::direct::outbound::DirectOut::new(
            Default::default(),
            resolver_mgr.clone(),
        ));
        let server_task_1 =
            tokio::spawn(crate::Manager::single(Box::new(sq_server_1), direct_out_1).run());

        let make_client_cfg = |target_addr: SocketAddr| ShadowQuicClientCfg {
            addr: target_addr.to_string(),
            server_name: "gemini.google.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            zero_rtt: true,
            max_connections: 1,
            connection_rotate_secs: 0,
            session_cache: Some(cache_path.clone()),
            ..Default::default()
        };

        // 1. Warm up Client #1 against Server #1 so tickets are persisted to cache_path.
        let client_1 = Arc::new(crate::shadowquic::outbound::ShadowQuicClient::new(
            make_client_cfg(server_addr),
            resolver_mgr.clone(),
        ));
        {
            let (mut app_side, proxy_side) = tokio::io::duplex(4096);
            let client_ref = client_1.clone();
            let h = tokio::spawn(async move {
                let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
                    stream: Box::new(proxy_side),
                    dst: echo_addr.into(),
                    src_addr: None,
                    user_context: Default::default(),
                });
                crate::Outbound::handle(client_ref.as_ref(), req).await
            });
            app_side.write_all(b"warmup-persist").await.unwrap();
            app_side.shutdown().await.unwrap();
            let mut reply = Vec::new();
            app_side.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"warmup-persist");
            h.await.unwrap().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(cache_path.exists(), "session cache file must be persisted");
        let saved_bytes = std::fs::metadata(&cache_path).unwrap().len();
        assert!(saved_bytes > 40, "expected persisted TLS 1.3 tickets");

        // 2. Shut down Client #1 and completely drop Server #1 (simulating VPS restart).
        if let Some(c) = client_1.quic_conn.lock().await.take() {
            c.conn.close(0u32.into(), b"restart");
        }
        drop(client_1);
        server_task_1.abort();
        server_ep_1.close(0u32.into(), b"restart");
        drop(server_ep_1);
        tokio::time::sleep(Duration::from_millis(80)).await;

        // 3. Start brand-new Server #2 with fresh ephemeral ticket keys (ephemeral port avoids
        //    Windows socket-release races while keeping the same SNI key in session_cache).
        let sq_server_2 = crate::shadowquic::inbound::ShadowQuicServer::new(make_server_cfg(
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let server_addr_2 = sq_server_2.endpoint.local_addr().unwrap();
        let direct_out_2 = Arc::new(crate::direct::outbound::DirectOut::new(
            Default::default(),
            resolver_mgr.clone(),
        ));
        let server_task_2 =
            tokio::spawn(crate::Manager::single(Box::new(sq_server_2), direct_out_2).run());

        // 4. Client #2 loads stale cache_path from Server #1 and sends a curl-style request
        //    (writes payload without half-closing first, reads exact echo).
        let client_2 = Arc::new(crate::shadowquic::outbound::ShadowQuicClient::new(
            make_client_cfg(server_addr_2),
            resolver_mgr,
        ));
        let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
        let first_res = tokio::time::timeout(Duration::from_secs(3), async {
            let (mut app_side, proxy_side) = tokio::io::duplex(8192);
            let client_ref = client_2.clone();
            let h = tokio::spawn(async move {
                let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
                    stream: Box::new(proxy_side),
                    dst: echo_addr.into(),
                    src_addr: None,
                    user_context: Default::default(),
                });
                crate::Outbound::handle(client_ref.as_ref(), req).await
            });
            app_side.write_all(&payload).await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            app_side.read_exact(&mut echoed).await.unwrap();
            app_side.shutdown().await.unwrap();
            h.await.unwrap().unwrap();
            echoed
        })
        .await
        .expect("first request after server restart with stale 0-RTT cache must finish within 3s");
        assert_eq!(first_res, payload);

        // Give Server #2's NewSessionTicket a moment, force reconnect, and confirm second request works cleanly.
        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Some(c) = client_2.quic_conn.lock().await.take() {
            c.conn.close(0u32.into(), b"reconnect");
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let second_res = tokio::time::timeout(Duration::from_secs(3), async {
            let (mut app_side, proxy_side) = tokio::io::duplex(8192);
            let client_ref = client_2.clone();
            let h = tokio::spawn(async move {
                let req: crate::ProxyRequest = crate::ProxyRequest::Tcp(crate::TcpSession {
                    stream: Box::new(proxy_side),
                    dst: echo_addr.into(),
                    src_addr: None,
                    user_context: Default::default(),
                });
                crate::Outbound::handle(client_ref.as_ref(), req).await
            });
            app_side.write_all(b"second-fresh").await.unwrap();
            let mut echoed = vec![0u8; 12];
            app_side.read_exact(&mut echoed).await.unwrap();
            app_side.shutdown().await.unwrap();
            h.await.unwrap().unwrap();
            echoed
        })
        .await
        .expect("second request after server restart must complete cleanly");
        assert_eq!(second_res, b"second-fresh");

        server_task_2.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn unauthenticated_chrome_pq_initial_forwards_all_datagrams_to_jls_upstream() {
        let mock_upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = mock_upstream.local_addr().unwrap();

        let server_cfg = ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: upstream_addr.to_string(),
                ..Default::default()
            },
            server_name: Some("gemini.google.com".into()),
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };
        let server = EndServer::new(&server_cfg).await.unwrap();
        let server_addr = server.inner.local_addr().unwrap();

        let accept_task = tokio::spawn(async move { server.accept().await });

        let wrong_client_cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gemini.google.com".into(),
            username: "admin".into(),
            password: "wrong-password".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            gso: false,
            ..Default::default()
        };
        let client = EndClient::new(&wrong_client_cfg).await.unwrap();
        let connect_task = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(300),
                client.connect(server_addr, "gemini.google.com"),
            )
            .await;
        });

        let mut forwarded = Vec::new();
        for _ in 0..2 {
            let mut buf = vec![0u8; 2048];
            let (n, _) = tokio::time::timeout(
                Duration::from_secs(2),
                mock_upstream.recv_from(&mut buf),
            )
            .await
            .expect(
                "mock upstream must receive every Initial datagram of multi-packet PQ ClientHello",
            )
            .unwrap();
            buf.truncate(n);
            forwarded.push(buf);
        }

        assert_eq!(forwarded.len(), 2);
        assert_eq!(forwarded[0].len(), 1250);
        assert_eq!(forwarded[1].len(), 1250);

        let accept_res = tokio::time::timeout(Duration::from_secs(2), accept_task)
            .await
            .expect("accept should return JlsAuthFailed")
            .unwrap();
        assert!(matches!(accept_res, Err(QuicErrorRepr::JlsAuthFailed)));

        let _ = connect_task.await;
    }

    #[tokio::test]
    async fn non_parrot_client_omits_chrome_155_extensions_and_google_tps() {
        let server_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gemini.google.com".into(),
            alpn: vec!["h3".into()],
            password: "secret".into(),
            username: "admin".into(),
            chrome_parrot: false,
            gso: false,
            ..Default::default()
        };

        let client = EndClient::new(&cfg).await.unwrap();
        let connect_task = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(120),
                client.connect(server_addr, "gemini.google.com"),
            )
            .await;
        });

        let mut recv_buf = vec![0u8; 2048];
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(2), server_sock.recv_from(&mut recv_buf))
                .await
                .unwrap()
                .unwrap();
        recv_buf.truncate(len);
        let _ = connect_task.await;

        let provider = crypto_provider::default_provider();
        let suite = provider
            .cipher_suites
            .iter()
            .find(|s| s.suite() == quinn::rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
            .unwrap()
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap();
        let dcid_len = recv_buf[5] as usize;
        let dcid = &recv_buf[6..6 + dcid_len];
        let scid_len = recv_buf[6 + dcid_len] as usize;
        let mut pos = 7 + dcid_len + scid_len;
        let token_len = read_varint(&recv_buf, &mut pos) as usize;
        pos += token_len;
        let _pkt_len = read_varint(&recv_buf, &mut pos);
        let pn_offset = pos;
        let keys = suite
            .keys(
                dcid,
                quinn::rustls::Side::Server,
                quinn::rustls::quic::Version::V1,
            )
            .remote;
        let sample: [u8; 16] = recv_buf[pn_offset + 4..pn_offset + 20].try_into().unwrap();
        let mut first = recv_buf[0];
        let mut pn_bytes: [u8; 4] = recv_buf[pn_offset..pn_offset + 4].try_into().unwrap();
        keys.header
            .decrypt_in_place(&sample, &mut first, &mut pn_bytes)
            .unwrap();
        let pn_len = ((first & 0x03) + 1) as usize;
        let pn = pn_bytes[..pn_len]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        recv_buf[0] = first;
        recv_buf[pn_offset..pn_offset + pn_len].copy_from_slice(&pn_bytes[..pn_len]);
        let (hdr, body) = recv_buf.split_at_mut(pn_offset + pn_len);
        let pt = keys.packet.decrypt_in_place(pn, hdr, body).unwrap();

        let mut fpos = 0usize;
        let mut ch = Vec::new();
        while fpos < pt.len() {
            let ty = read_varint(pt, &mut fpos);
            match ty {
                0 | 1 => {}
                6 => {
                    let _off = read_varint(pt, &mut fpos);
                    let clen = read_varint(pt, &mut fpos) as usize;
                    ch.extend_from_slice(&pt[fpos..fpos + clen]);
                    fpos += clen;
                }
                other => panic!("unexpected frame 0x{other:x}"),
            }
        }
        let body = &ch[4..];
        let cs_len = u16::from_be_bytes([body[35], body[36]]) as usize;
        let comp_len = body[37 + cs_len] as usize;
        let ext_start = 38 + cs_len + comp_len;
        let mut p = ext_start + 2;
        let mut ext_map = BTreeMap::new();
        while p < body.len() {
            let et = u16::from_be_bytes([body[p], body[p + 1]]);
            let el = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
            ext_map.insert(et, body[p + 4..p + 4 + el].to_vec());
            p += 4 + el;
        }
        assert!(!ext_map.contains_key(&0xca34));
        assert!(!ext_map.contains_key(&0x44cd));
        assert!(!ext_map.contains_key(&0xfe0d));
        assert!(!ext_map.contains_key(&0x001b));

        let tp = &ext_map[&0x0039];
        let mut tp_pos = 0usize;
        let mut tp_ids = HashSet::new();
        while tp_pos < tp.len() {
            let tid = read_varint(tp, &mut tp_pos);
            let tlen = read_varint(tp, &mut tp_pos) as usize;
            tp_pos += tlen;
            tp_ids.insert(tid);
        }
        assert!(!tp_ids.contains(&0x11));
        assert!(!tp_ids.contains(&0x3127));
        assert!(!tp_ids.contains(&0x3128));
    }

    fn build_synthetic_three_cert_chain() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)
    {
        use rcgen::{BasicConstraints, CertificateParams, CustomExtension, IsCa, Issuer, KeyPair};
        const OID: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2];
        let fill_octets = |len: usize| -> Vec<u8> {
            let mut raw = vec![0u8; len];
            crypto_provider::default_provider()
                .secure_random
                .fill(&mut raw)
                .unwrap();
            let mut der = Vec::with_capacity(len + 4);
            der.push(0x04);
            if len <= 0xff {
                der.push(0x81);
                der.push(len as u8);
            } else {
                der.push(0x82);
                der.extend_from_slice(&(len as u16).to_be_bytes());
            }
            der.extend_from_slice(&raw);
            der
        };

        let root_key = KeyPair::generate().unwrap();
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(OID, fill_octets(900)));
        let root_cert = root_params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::from_params(&root_params, &root_key);

        let inter_key = KeyPair::generate().unwrap();
        let mut inter_params = CertificateParams::default();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        inter_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(OID, fill_octets(900)));
        let inter_cert = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
        let inter_issuer = Issuer::from_params(&inter_params, &inter_key);

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec!["gateway.icloud.com".into()]).unwrap();
        leaf_params
            .custom_extensions
            .push(CustomExtension::from_oid_content(OID, fill_octets(1050)));
        let leaf_cert = leaf_params.signed_by(&leaf_key, &inter_issuer).unwrap();

        let priv_key = PrivateKeyDer::Pkcs8(quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(
            leaf_key.serialize_der(),
        ));
        (
            vec![
                CertificateDer::from(leaf_cert),
                CertificateDer::from(inter_cert),
                CertificateDer::from(root_cert),
            ],
            priv_key,
        )
    }

    #[tokio::test]
    async fn upstream_probe_and_hot_swap_aligns_cert_flight_scid_and_start_pn() {
        let (mock_chain, mock_key) = build_synthetic_three_cert_chain();
        let total_der: usize = mock_chain.iter().map(|c| c.as_ref().len()).sum();
        assert!(total_der >= 3200);

        let mut mock_crypto = build_rustls_server_config(mock_chain.clone(), mock_key);
        mock_crypto.alpn_protocols = vec![b"h3".to_vec()];
        let mut mock_quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(mock_crypto).unwrap(),
        ));
        let mut mock_tp = TransportConfig::default();
        mock_tp.realistic_server_initial(true);
        mock_tp.server_initial_start_pn(Arc::new(AtomicU64::new(1)));
        mock_quic_cfg.transport_config(Arc::new(mock_tp));

        let mock_sock = bind_server_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        mock_sock.set_nonblocking(true).unwrap();
        let mut mock_ep_cfg = quinn::EndpointConfig::default();
        mock_ep_cfg.cid_generator(Arc::new(|| {
            Box::new(quinn_proto::RandomConnectionIdGenerator::new(12))
        }));
        let mock_ep = quinn::Endpoint::new(
            mock_ep_cfg,
            Some(mock_quic_cfg),
            mock_sock,
            quinn::default_runtime().unwrap(),
        )
        .unwrap();
        let mock_addr = mock_ep.local_addr().unwrap();
        let mock_ep_task = {
            let ep = mock_ep.clone();
            tokio::spawn(async move {
                while let Some(inc) = ep.accept().await {
                    tokio::spawn(async move {
                        let _ = inc.await;
                    });
                }
            })
        };

        let fp = tokio::time::timeout(
            Duration::from_secs(3),
            upstream_mimic::probe_upstream_fingerprint(
                mock_addr.to_string(),
                Some("gateway.icloud.com".into()),
                vec!["h3".into()],
                true,
            ),
        )
        .await
        .expect("upstream probe timed out")
        .expect("upstream probe must yield fingerprint");

        assert_eq!(fp.start_pn, Some(1));
        assert_eq!(fp.scid_len, Some(12));
        assert_eq!(fp.cert_chain, mock_chain);
        mock_ep_task.abort();
        drop(mock_ep);

        let server_cfg = ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            server_name: Some("gateway.icloud.com".into()),
            jls_upstream: crate::config::JlsUpstream {
                addr: "127.0.0.1:9".into(),
                ..Default::default()
            },
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };
        let server = EndServer::new(&server_cfg).await.unwrap();
        apply_upstream_fingerprint(
            fp,
            &server.inner,
            &server.state,
            &server.upstream_start_pn,
            &server.upstream_scid_len,
            &server.upstream_tp_mimic,
        );
        let server_addr = server.inner.local_addr().unwrap();

        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let client_captured = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let cc_clone = client_captured.clone();
        let server_captured = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let sc_clone = server_captured.clone();
        let relay_task = tokio::spawn(async move {
            let mut client_src = None;
            let mut buf = vec![0u8; 4096];
            for _ in 0..32 {
                let Ok(Ok((n, src))) = tokio::time::timeout(
                    Duration::from_millis(250),
                    relay_sock.recv_from(&mut buf),
                )
                .await
                else {
                    break;
                };
                if src != server_addr {
                    client_src = Some(src);
                    cc_clone.lock().await.push(buf[..n].to_vec());
                    let _ = relay_sock.send_to(&buf[..n], server_addr).await;
                } else if let Some(caddr) = client_src {
                    sc_clone.lock().await.push(buf[..n].to_vec());
                    let _ = relay_sock.send_to(&buf[..n], caddr).await;
                }
            }
        });

        let server_accept = {
            let server = server.clone();
            tokio::spawn(async move {
                for _ in 0..2 {
                    let conn = server.accept().await.unwrap();
                    tokio::spawn(async move {
                        let _ = conn.authenticated().await;
                    });
                }
            })
        };

        let client_cfg = ShadowQuicClientCfg {
            addr: relay_addr.to_string(),
            server_name: "gateway.icloud.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            gso: false,
            ..Default::default()
        };
        let client = EndClient::new(&client_cfg).await.unwrap();
        let conn1 = client
            .connect(relay_addr, "gateway.icloud.com")
            .await
            .unwrap();
        assert_eq!(conn1.is_jls(), Some(true));

        let peer_certs1 = conn1
            .peer_identity()
            .expect("peer certs must be present")
            .downcast::<Vec<CertificateDer<'static>>>()
            .expect("peer identity must be Vec<CertificateDer>");
        assert_eq!(peer_certs1.len(), 3);
        assert_eq!(&peer_certs1[1..], &mock_chain[1..]);
        let target_brotli = upstream_mimic::encoded_tls13_cert_brotli_len(&mock_chain);
        let actual_brotli = upstream_mimic::encoded_tls13_cert_brotli_len(&peer_certs1);
        assert!(
            actual_brotli.abs_diff(target_brotli) <= 32,
            "actual Brotli cert size {actual_brotli} differed from upstream {target_brotli}"
        );
        conn1.close(0u8.into(), b"done");

        let _ = relay_task.await;
        let server_pkts = server_captured.lock().await.clone();
        let client_pkts = client_captured.lock().await.clone();
        assert!(!server_pkts.is_empty());
        assert!(!client_pkts.is_empty());

        let first_datagram = &server_pkts[0];
        let s_dcid_len = first_datagram[5] as usize;
        let s_scid_len = first_datagram[6 + s_dcid_len] as usize;
        assert_eq!(
            s_scid_len, 12,
            "server Initial SCID length must match upstream"
        );
        let mut pos = 7 + s_dcid_len + s_scid_len;
        let tok_len = read_varint(first_datagram, &mut pos) as usize;
        pos += tok_len;
        let _initial_len = read_varint(first_datagram, &mut pos);

        let client_dcid = &client_pkts[0][6..6 + client_pkts[0][5] as usize];
        let suite = crypto_provider::default_provider()
            .cipher_suites
            .iter()
            .find(|s| s.suite() == quinn::rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
            .unwrap()
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap();
        let s_keys = suite
            .keys(
                client_dcid,
                quinn::rustls::Side::Client,
                quinn::rustls::quic::Version::V1,
            )
            .remote;
        let mut s_first = first_datagram[0];
        let mut s_pn_bytes: [u8; 4] = first_datagram[pos..pos + 4].try_into().unwrap();
        s_keys
            .header
            .decrypt_in_place(
                &first_datagram[pos + 4..pos + 20],
                &mut s_first,
                &mut s_pn_bytes,
            )
            .unwrap();
        let s_pn_len = ((s_first & 0x03) + 1) as usize;
        let s_pn = s_pn_bytes[..s_pn_len]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        assert_eq!(s_pn, 1, "server Initial starting PN must match upstream");

        // Verify update_config retains the calibrated 3-certificate chain.
        server.update_config(&server_cfg).await.unwrap();
        let conn2 = client
            .connect(server_addr, "gateway.icloud.com")
            .await
            .unwrap();
        let peer_certs2 = conn2
            .peer_identity()
            .unwrap()
            .downcast::<Vec<CertificateDer<'static>>>()
            .unwrap();
        assert_eq!(peer_certs2.len(), 3);
        assert_eq!(&peer_certs2[1..], &mock_chain[1..]);
        conn2.close(0u8.into(), b"done");

        server_accept.abort();
    }

    #[tokio::test]
    async fn probe_upstream_with_retry_recovers_after_transient_startup_failure() {
        let (mock_chain, mock_key) = build_synthetic_three_cert_chain();
        let mut mock_crypto = build_rustls_server_config(mock_chain.clone(), mock_key);
        mock_crypto.alpn_protocols = vec![b"h3".to_vec()];
        let mut mock_quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(mock_crypto).unwrap(),
        ));
        let mut mock_tp = TransportConfig::default();
        mock_tp.realistic_server_initial(true);
        mock_tp.server_initial_start_pn(Arc::new(AtomicU64::new(1)));
        mock_quic_cfg.transport_config(Arc::new(mock_tp));

        // Reserve a local UDP port that ignores attempt 1, then swap in the mock
        // QUIC server on that exact address during backoff before attempt 2 runs.
        let silent_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reserved_addr = silent_sock.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(120)).await;
            drop(silent_sock);

            let sock = bind_server_udp_socket(reserved_addr).unwrap();
            sock.set_nonblocking(true).unwrap();
            let mut ep_cfg = quinn::EndpointConfig::default();
            ep_cfg.cid_generator(Arc::new(|| {
                Box::new(quinn_proto::RandomConnectionIdGenerator::new(12))
            }));
            let ep = quinn::Endpoint::new(
                ep_cfg,
                Some(mock_quic_cfg),
                sock,
                quinn::default_runtime().unwrap(),
            )
            .unwrap();
            if let Some(inc) = ep.accept().await {
                let _ = inc.await;
            }
        });

        let learned = Arc::new(std::sync::Mutex::new(None));
        let learned_clone = learned.clone();
        upstream_mimic::probe_upstream_with_retry(
            reserved_addr.to_string(),
            Some("gateway.icloud.com".into()),
            vec!["h3".into()],
            true,
            Duration::from_millis(80),
            &[Duration::from_millis(200), Duration::from_millis(200)],
            move |fp| {
                *learned_clone.lock().unwrap() = Some(fp);
                true
            },
        )
        .await;

        server_task.abort();
        let fp = learned
            .lock()
            .unwrap()
            .take()
            .expect("retryable probe must succeed once upstream starts listening");
        assert_eq!(fp.start_pn, Some(1));
        assert_eq!(fp.scid_len, Some(12));
        assert_eq!(fp.cert_chain, mock_chain);
    }

    #[tokio::test]
    async fn stalled_handshake_does_not_block_subsequent_connections() {
        let server_cfg = ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            users: vec![crate::config::AuthUser {
                username: "admin".into(),
                password: "secret".into(),
            }],
            jls_upstream: crate::config::JlsUpstream {
                addr: String::new(),
                rate_limit: u64::MAX,
            },
            server_name: Some("gateway.icloud.com".into()),
            alpn: vec!["h3".into()],
            zero_rtt: true,
            ..Default::default()
        };
        let server = EndServer::new(&server_cfg).await.unwrap();
        let server_addr = server.inner.local_addr().unwrap();

        // Relay that forwards only the first Initial datagram of a multi-packet
        // ClientHello so the first connection stalls waiting for the rest.
        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            if let Ok((n, _src)) = relay_sock.recv_from(&mut buf).await {
                let _ = relay_sock.send_to(&buf[..n], server_addr).await;
            }
            std::future::pending::<()>().await;
        });

        let stalled_client_cfg = ShadowQuicClientCfg {
            addr: relay_addr.to_string(),
            server_name: "gateway.icloud.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            gso: false,
            ..Default::default()
        };
        let stalled_client = EndClient::new(&stalled_client_cfg).await.unwrap();
        let stalled_task = tokio::spawn(async move {
            let _ = stalled_client
                .connect(relay_addr, "gateway.icloud.com")
                .await;
        });

        // Give the server time to receive the first fragmented Initial packet.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let healthy_client_cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gateway.icloud.com".into(),
            username: "admin".into(),
            password: "secret".into(),
            alpn: vec!["h3".into()],
            chrome_parrot: true,
            gso: false,
            ..Default::default()
        };
        let healthy_client = EndClient::new(&healthy_client_cfg).await.unwrap();
        let client_task = tokio::spawn(async move {
            healthy_client
                .connect(server_addr, "gateway.icloud.com")
                .await
                .unwrap()
        });

        let conn = tokio::time::timeout(Duration::from_secs(3), server.accept())
            .await
            .expect("healthy connection must not be blocked by a stalled handshake")
            .expect("healthy connection should be accepted");
        assert_eq!(conn.jls_chosen_user().as_deref(), Some("admin"));

        let _ = tokio::time::timeout(Duration::from_secs(3), client_task)
            .await
            .expect("healthy client connect should complete");
        stalled_task.abort();
        relay_task.abort();
    }

    #[tokio::test]
    async fn chrome_parrot_with_fec_preserves_initial_fingerprint() {
        let server_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let cfg = ShadowQuicClientCfg {
            addr: server_addr.to_string(),
            server_name: "gemini.google.com".into(),
            alpn: vec!["h3".into()],
            password: "secret".into(),
            username: "admin".into(),
            chrome_parrot: true,
            gso: false,
            fec: crate::config::FecCfg {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };

        let client = EndClient::new(&cfg).await.unwrap();
        let connect_task = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(150),
                client.connect(server_addr, "gemini.google.com"),
            )
            .await;
        });

        let mut datagrams = Vec::new();
        for _ in 0..2 {
            let mut recv_buf = vec![0u8; 2048];
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), server_sock.recv_from(&mut recv_buf))
                    .await
                    .expect("timed out waiting for Initial datagram")
                    .unwrap();
            recv_buf.truncate(len);
            datagrams.push(recv_buf);
        }
        let _ = connect_task.await;

        assert_eq!(datagrams[0].len(), 1250);
        assert_eq!(datagrams[1].len(), 1250);
        let (first1, pn_len1, pn1, scid_len1, _) = decrypt_client_initial(&datagrams[0]);
        let (first2, pn_len2, pn2, scid_len2, _) = decrypt_client_initial(&datagrams[1]);
        assert_eq!((scid_len1, scid_len2), (0, 0));
        assert_eq!((first1, pn_len1, pn1), (0xc0, 1, 1));
        assert_eq!((first2, pn_len2, pn2), (0xc1, 2, 2));
    }
}
