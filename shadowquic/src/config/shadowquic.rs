use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use super::{deserialize_bps, deserialize_option_bps};
use crate::config::{
    AuthUser, CHROME_PARROT_INITIAL_MTU, CHROME_PARROT_MIN_MTU, CipherSuitePreference,
    CongestionControl, HasCipherSuitePreference, SocketOpt, default_alpn,
    default_blackhole_detection, default_blackhole_threshold, default_brutal_ack_compensate,
    default_brutal_bandwidth, default_brutal_cwnd_gain, default_brutal_min_ack_rate,
    default_brutal_min_sample_count, default_brutal_min_window, default_chrome_parrot,
    default_congestion_control, default_gso, default_half_close_timeout,
    default_inbound_max_streams, default_initial_mtu, default_keep_alive_interval, default_min_mtu,
    default_mtu_discovery, default_outbound_max_streams, default_over_stream,
    default_store_flush_interval, default_stream_receive_window, default_zero_rtt,
    normalize_cipher_suite_preference,
};

pub fn default_rate_limit() -> u64 {
    u64::MAX
}

/// Configuration of shadowquic inbound
///
/// Example:
/// ```yaml
/// tag: proxy
/// type: shadowquic
/// bind-addr: "0.0.0.0:1443"
/// users:
///   - username: "zhangsan"
///     password: "12345678"
/// jls-upstream:
///   addr: "echo.free.beeceptor.com:443" # domain/ip + port, domain must be the same as client.
///   rate-limit: 1000000 # Limiting forwarding rate in unit of bps. optional, default is disabled
/// server-name: "echo.free.beeceptor.com" # must be the same as client
/// alpn: ["h3"]
/// congestion-control: bbr
/// zero-rtt: true
/// ```
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ShadowQuicServerCfg {
    /// Required label for this endpoint.
    pub tag: String,
    /// Outbound this inbound prefers, stamped on every accepted request as
    /// `UserContext::preferred_outbound`. A router script may honor or override
    /// it; without a router it selects the outbound, and unset falls back to the
    /// global default.
    #[serde(default)]
    pub default_outbound: Option<String>,
    /// Binding address. e.g. `0.0.0.0:443`, `[::1]:443`
    pub bind_addr: SocketAddr,
    /// Users for client authentication
    pub users: Vec<AuthUser>,
    /// Server name used to check client. Must be the same as client
    /// If empty, server name will be parsed from jls_upstream
    /// If not available, server name check will be skipped
    pub server_name: Option<String>,
    /// Jls upstream, camouflage server, must be address with port. e.g.: `codepn.io:443`,`google.com:443`,`127.0.0.1:443`
    pub jls_upstream: JlsUpstream,
    /// Alpn of tls. Default is `["h3"]`, must have common element with client
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    /// 0-RTT handshake.
    /// Set to true to enable zero rtt.
    /// Enabled by default
    #[serde(default = "default_zero_rtt")]
    pub zero_rtt: bool,
    /// Congestion control, default to "bbr", supported: "bbr", "new-reno", "cubic"
    #[serde(default = "default_congestion_control")]
    pub congestion_control: CongestionControl,
    /// Initial mtu, must be larger than min mtu, at least to be 1200.
    /// 1400 is recommended for high packet loss network. default to be 1300
    #[serde(default = "default_initial_mtu")]
    pub initial_mtu: u16,
    /// Minimum mtu, must be smaller than initial mtu, at least to be 1200.
    /// 1400 is recommended for high packet loss network. default to be 1290
    #[serde(default = "default_min_mtu")]
    pub min_mtu: u16,
    /// Enable QUIC Generic Segmentation Offload (GSO).
    /// Controls [`quinn::TransportConfig::enable_segmentation_offload`]. When supported, GSO reduces
    /// CPU usage for bulk sends; unsupported environments may see transient startup packet loss.
    /// Enabled by default
    #[serde(default = "default_gso")]
    pub gso: bool,
    /// Enable auto MTU discovery, default to true
    /// For stable udp network, it's better to disable it and set a proper initial mtu
    #[serde(default = "default_mtu_discovery")]
    pub mtu_discovery: bool,
    /// Enable MTU black-hole detection. When enabled, the current MTU is reset to `min_mtu` once
    /// a black hole is detected (standard PLPMTUD behavior). When disabled (default), the
    /// previously discovered MTU is kept after a black hole is detected.
    /// Controls quinn-jls `MtuDiscoveryConfig::blackhole_reset_mtu`.
    /// Only takes effect when `mtu_discovery` is enabled.
    ///
    /// In high packet loss network, it's better to disable black hole detection to avoid unnecessary mtu reset.
    #[serde(default = "default_blackhole_detection")]
    pub blackhole_detection: bool,
    /// Maximum suspicious packet loss bursts tolerated before detecting an MTU black hole.
    /// Defaults to 15; 0 triggers detection on the first suspicious burst.
    /// Only takes effect when `mtu_discovery` is enabled.
    #[serde(default = "default_blackhole_threshold")]
    pub blackhole_threshold: usize,
    /// Path of a YAML file persisting users and their traffic statistics.
    /// Loaded and merged with `users` at startup; written on every user
    /// change via API, periodically and on graceful shutdown.
    /// Optional, persistence is disabled when omitted.
    /// ```yaml
    /// user-store: "users.yaml"
    /// ```
    #[serde(default)]
    pub user_store: Option<std::path::PathBuf>,
    /// Interval in seconds for periodically flushing users and traffic
    /// statistics to the `user-store` file. Default is 60, set to 0 to
    /// disable periodic flushing (only API changes and shutdown persist).
    /// Only takes effect when `user-store` is set.
    #[serde(default = "default_store_flush_interval")]
    pub store_flush_interval: u64,

    /// Streams the peer may hold open concurrently. Each proxied request and
    /// each UDP association holds one for its whole lifetime, so this is also
    /// the ceiling on concurrent sessions over a single connection; a peer that
    /// reaches it waits in `open_bi` until this side frees a stream. Worst-case
    /// buffering is this multiplied by `stream-receive-window`. Default 1000.
    #[serde(default = "default_inbound_max_streams")]
    pub max_concurrent_bidi_streams: u32,

    /// Unidirectional streams the peer may hold open concurrently. With
    /// `over-stream` on, this side's UDP replies travel over these. Default 1000.
    #[serde(default = "default_inbound_max_streams")]
    pub max_concurrent_uni_streams: u32,

    /// Bytes the peer may have in flight on one stream, and therefore the most
    /// this side can be made to buffer for it. The default is a 400 Mbit/s
    /// bandwidth-delay product over a 100 ms path. Default 5000000.
    #[serde(default = "default_stream_receive_window")]
    pub stream_receive_window: u64,

    /// Bytes the peer may have in flight across every stream at once. Left out,
    /// the transport's own default is kept, which is unlimited — so the only
    /// bound on buffering is `max-concurrent-bidi-streams` multiplied by
    /// `stream-receive-window`. Setting it caps that independently of the
    /// stream count.
    #[serde(default)]
    pub receive_window: Option<u64>,

    /// Bytes this side may have in flight before it stalls waiting for
    /// acknowledgement. Default 40000000.
    #[serde(default = "crate::config::default_inbound_send_window")]
    pub send_window: Option<u64>,

    /// Optional 1-RTT GF(256) sliding-window FEC + HARQ configuration.
    #[serde(default)]
    pub fec: FecCfg,
}

/// Rate adaptation mode for 1-RTT GF(256) FEC.
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum FecModeCfg {
    /// Dynamically scale redundancy with physical loss and brake on RTT inflation.
    #[default]
    Adaptive,
    /// Transmit a fixed repair redundancy ratio capped by `max-redundancy`.
    Fixed,
}

fn default_fec_enabled() -> bool {
    true
}
fn default_fec_max_redundancy() -> f32 {
    0.35
}
fn default_fec_fixed_redundancy() -> f32 {
    0.20
}
fn default_fec_window_size() -> u8 {
    16
}
fn default_fec_tail_repair() -> bool {
    true
}
fn default_fec_harq() -> bool {
    true
}

/// Optional 1-RTT GF(256) sliding-window FEC + HARQ settings.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct FecCfg {
    /// Enable 1-RTT GF(256) FEC + HARQ (default true).
    #[serde(default = "default_fec_enabled")]
    pub enabled: bool,
    /// Redundancy scheduling mode (default `adaptive`).
    #[serde(default)]
    pub mode: FecModeCfg,
    /// Maximum proactive repair redundancy ratio (0.0..=0.50, default 0.35).
    #[serde(default = "default_fec_max_redundancy")]
    pub max_redundancy: f32,
    /// Target redundancy ratio when `mode: fixed` (0.0..=0.50, default 0.20).
    #[serde(default = "default_fec_fixed_redundancy")]
    pub fixed_redundancy: f32,
    /// Sliding encoding window size in source symbols (2..=32, default 16). Values above 24
    /// require negotiated FEC v3 and are clamped to 24 when talking to v2 peers.
    #[serde(default = "default_fec_window_size")]
    pub window_size: u8,
    /// Emit one repair symbol when an outgoing burst drains (default true).
    #[serde(default = "default_fec_tail_repair")]
    pub tail_repair: bool,
    /// Enable incremental HARQ feedback and stream retransmit cancellation (default true).
    #[serde(default = "default_fec_harq")]
    pub harq: bool,
}

impl Default for FecCfg {
    fn default() -> Self {
        Self {
            enabled: default_fec_enabled(),
            mode: FecModeCfg::Adaptive,
            max_redundancy: default_fec_max_redundancy(),
            fixed_redundancy: default_fec_fixed_redundancy(),
            window_size: default_fec_window_size(),
            tail_repair: default_fec_tail_repair(),
            harq: default_fec_harq(),
        }
    }
}

impl FecCfg {
    /// Convert to `quinn_proto::FecConfig` when enabled.
    #[cfg(feature = "shadowquic-quinn")]
    pub fn to_quinn_fec_config(
        &self,
        tx_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    ) -> Option<quinn_proto::FecConfig> {
        self.to_quinn_fec_config_with_loss(tx_gate, 0.0)
    }

    /// Convert to `quinn_proto::FecConfig` with a warm-started initial physical loss rate.
    #[cfg(feature = "shadowquic-quinn")]
    pub fn to_quinn_fec_config_with_loss(
        &self,
        tx_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        initial_loss_rate: f32,
    ) -> Option<quinn_proto::FecConfig> {
        self.to_quinn_fec_config_with_gates(tx_gate, None, None, initial_loss_rate)
    }

    /// Convert to `quinn_proto::FecConfig` with explicit v1/v2/v3 activation gates and warm loss rate.
    #[cfg(feature = "shadowquic-quinn")]
    pub fn to_quinn_fec_config_with_gates(
        &self,
        tx_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        tx_v2_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        tx_v3_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        initial_loss_rate: f32,
    ) -> Option<quinn_proto::FecConfig> {
        if !self.enabled {
            return None;
        }
        Some(quinn_proto::FecConfig {
            enabled: true,
            mode: match self.mode {
                FecModeCfg::Adaptive => quinn_proto::FecMode::Adaptive,
                FecModeCfg::Fixed => quinn_proto::FecMode::Fixed,
            },
            max_redundancy: self.max_redundancy,
            fixed_redundancy: self.fixed_redundancy,
            window_size: self.window_size,
            tail_repair: self.tail_repair,
            harq: self.harq,
            initial_loss_rate: initial_loss_rate.clamp(0.0, 0.50),
            tx_gate,
            tx_v2_gate,
            tx_v3_gate,
        })
    }
}

/// Jls upstream configuration
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "kebab-case")]
pub struct JlsUpstream {
    /// Jls upstream address, e.g. `codepn.io:443`, `google.com:443`, `127.0.0.1:443`
    pub addr: String,
    /// Maximum rate for JLS forwarding in unit of bps, default is disabled.
    #[serde(default = "default_rate_limit")]
    pub rate_limit: u64,
}

impl Default for JlsUpstream {
    fn default() -> Self {
        Self {
            addr: String::new(),
            rate_limit: u64::MAX,
        }
    }
}
impl Default for ShadowQuicServerCfg {
    fn default() -> Self {
        Self {
            tag: String::new(),
            default_outbound: None,
            bind_addr: "127.0.0.1:443".parse().unwrap(),
            users: Default::default(),
            jls_upstream: Default::default(),
            alpn: Default::default(),
            zero_rtt: Default::default(),
            congestion_control: Default::default(),
            initial_mtu: default_initial_mtu(),
            min_mtu: default_min_mtu(),
            server_name: None,
            gso: default_gso(),
            mtu_discovery: default_mtu_discovery(),
            blackhole_detection: default_blackhole_detection(),
            blackhole_threshold: default_blackhole_threshold(),
            user_store: None,
            store_flush_interval: default_store_flush_interval(),
            max_concurrent_bidi_streams: crate::config::default_inbound_max_streams(),
            max_concurrent_uni_streams: crate::config::default_inbound_max_streams(),
            stream_receive_window: crate::config::default_stream_receive_window(),
            receive_window: None,
            send_window: crate::config::default_inbound_send_window(),
            fec: FecCfg::default(),
        }
    }
}

impl Default for ShadowQuicClientCfg {
    fn default() -> Self {
        Self {
            half_close_timeout: crate::config::default_half_close_timeout(),
            max_concurrent_bidi_streams: crate::config::default_outbound_max_streams(),
            max_concurrent_uni_streams: crate::config::default_outbound_max_streams(),
            stream_receive_window: crate::config::default_stream_receive_window(),
            receive_window: None,
            send_window: None,
            #[cfg(feature = "dns-server")]
            dns: None,
            #[cfg(feature = "dns-server")]
            addr_resolver: None,
            tag: String::new(),
            password: Default::default(),
            username: Default::default(),
            addr: Default::default(),
            extra_addrs: Vec::new(),
            multi_addr_mode: MultiAddrMode::Failover,
            server_name: Default::default(),
            alpn: Default::default(),
            initial_mtu: default_initial_mtu(),
            congestion_control: Default::default(),
            zero_rtt: Default::default(),
            over_stream: Default::default(),
            min_mtu: default_min_mtu(),
            keep_alive_interval: default_keep_alive_interval(),
            gso: default_gso(),
            mtu_discovery: default_mtu_discovery(),
            blackhole_detection: default_blackhole_detection(),
            blackhole_threshold: default_blackhole_threshold(),
            chrome_parrot: default_chrome_parrot(),
            max_connections: super::default_max_connections(),
            connection_rotate_secs: super::default_connection_rotate_secs(),
            max_mtu: None,
            max_upload_bandwidth: None,
            max_download_bandwidth: None,
            shared_bandwidth: false,
            cipher_suite_preference: None,
            socket_opt: Default::default(),
            protect_path: Default::default(),
            fec: FecCfg::default(),
            session_cache: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct BrutalParams {
    #[serde(deserialize_with = "deserialize_bps")]
    pub bandwidth: u64,
    pub min_window: u64,
    pub cwnd_gain: f64,
    pub min_ack_rate: f64,
    pub min_sample_count: u64,
    pub ack_compensate: bool,
}

impl Default for BrutalParams {
    fn default() -> Self {
        Self {
            bandwidth: default_brutal_bandwidth(),
            min_window: default_brutal_min_window(),
            cwnd_gain: default_brutal_cwnd_gain(),
            min_ack_rate: default_brutal_min_ack_rate(),
            min_sample_count: default_brutal_min_sample_count(),
            ack_compensate: default_brutal_ack_compensate(),
        }
    }
}

/// Scheduling strategy when `extra-addrs` (or dual-stack DNS) yields multiple server addresses.
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum MultiAddrMode {
    /// Route all pool slots to the primary `addr` while healthy; fail over to `extra-addrs`
    /// only when the primary fails or enters cooldown, and fail back once cooldown expires.
    #[default]
    Failover,
    /// Spread pool slots across `addr` and `extra-addrs` concurrently (active-active).
    ActiveActive,
}

/// Shadowquic outbound configuration
///   
/// example:
/// ```yaml
/// tag: proxy
/// type: shadowquic
/// addr: "12.34.56.7:1089" # or "[12:ff::ff]:1089" for dualstack
/// password: "12345678"
/// username: "87654321"
/// server-name: "echo.free.beeceptor.com" # must be the same as jls_upstream in server
/// alpn: ["h3"]
/// initial-mtu: 1400
/// congestion-control: bbr
/// zero-rtt: true
/// over-stream: false  # true for udp over stream, false for udp over datagram
/// ```
#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ShadowQuicClientCfg {
    /// Required label for this endpoint.
    pub tag: String,
    /// username, must be the same as the server
    pub username: String,
    /// password, must be the same as the server
    pub password: String,
    /// Shadowquic server address. example: `127.0.0.0.1:443`, `www.server.com:443`, `[ff::f1]:4443`
    pub addr: String,
    /// Optional additional server addresses (e.g. IPv6 companion or backup endpoint)
    /// used for dual-stack racing, automatic blackhole failover, and dynamic health routing.
    #[serde(default)]
    pub extra_addrs: Vec<String>,
    /// Multi-address scheduling mode when `extra-addrs` or dual-stack DNS provides multiple targets.
    /// Defaults to `failover` (primary `addr` for all slots; `extra-addrs` as automatic hot standby).
    #[serde(default)]
    pub multi_addr_mode: MultiAddrMode,
    /// Server name, must be the same as the server jls_upstream
    /// domain name
    pub server_name: String,
    /// Alpn of tls, default is \["h3"\], must have common element with server
    #[serde(default = "default_alpn")]
    pub alpn: Vec<String>,
    /// Initial mtu, must be larger than min mtu, at least to be 1200.
    /// 1400 is recommended for high packet loss network. default to be 1300
    #[serde(default = "default_initial_mtu")]
    pub initial_mtu: u16,
    /// Congestion control, default to "bbr", supported: "bbr", "new-reno", "cubic"
    #[serde(default = "default_congestion_control")]
    pub congestion_control: CongestionControl,
    /// Set to true to enable zero rtt, default to true
    #[serde(default = "default_zero_rtt")]
    pub zero_rtt: bool,
    /// Transfer udp over stream or over datagram.
    /// If true, use quic stream to send UDP, otherwise use quic datagram
    /// extension, similar to native UDP in TUIC
    ///
    /// ### Proxy HTTP3
    /// To proxy HTTP3 traffic, recommend to disable over-stream and blackhole-detection.
    ///
    /// Over-stream will retransmit lost packets conflicting shadowquic's inner congestion controller. This is famous [*TCP in TCP*(TCP meltdown)
    /// ](https://web.archive.org/web/20230228035749/http://sites.inka.de/%7EW1011/devel/tcp-tcp.html) problem.
    ///
    /// Over-stream also breaks HTTP3's mtu discovery leading to probe wrong MTU.
    #[serde(default = "default_over_stream")]
    pub over_stream: bool,
    #[serde(default = "default_min_mtu")]
    /// Minimum mtu, must be smaller than initial mtu, at least to be 1200.
    /// 1400 is recommended for high packet loss network. default to be 1290
    pub min_mtu: u16,
    /// Keep alive interval in milliseconds
    /// 0 means disable keep alive, should be smaller than 30_000(idle time).
    /// Disabled by default.
    #[serde(default = "default_keep_alive_interval")]
    pub keep_alive_interval: u32,

    /// Enable QUIC Generic Segmentation Offload (GSO).
    /// Controls [`quinn::TransportConfig::enable_segmentation_offload`]. When supported, GSO reduces
    /// CPU usage for bulk sends; unsupported environments may see transient startup packet loss.
    /// Enabled by default
    #[serde(default = "default_gso")]
    pub gso: bool,
    /// Enable auto MTU discovery, default to true
    /// For stable udp network, it's better to disable it and set a proper initial mtu
    #[serde(default = "default_mtu_discovery")]
    pub mtu_discovery: bool,
    /// Enable MTU black-hole detection. When enabled, the current MTU is reset to `min_mtu` once
    /// a black hole is detected (standard PLPMTUD behavior). When disabled (default), the
    /// previously discovered MTU is kept after a black hole is detected.
    /// Controls quinn-jls `MtuDiscoveryConfig::blackhole_reset_mtu`.
    /// Only takes effect when `mtu_discovery` is enabled.
    ///
    /// In high packet loss network, it's better to disable black hole detection to avoid unnecessary mtu reset.
    #[serde(default = "default_blackhole_detection")]
    pub blackhole_detection: bool,
    /// Maximum suspicious packet loss bursts tolerated before detecting an MTU black hole.
    /// Defaults to 15; 0 triggers detection on the first suspicious burst.
    /// Only takes effect when `mtu_discovery` is enabled.
    #[serde(default = "default_blackhole_threshold")]
    pub blackhole_threshold: usize,

    /// Inactivity timeout after either TCP source reaches EOF, in milliseconds.
    /// Defaults to 60 seconds. Zero disables the timeout.
    #[serde(default = "default_half_close_timeout")]
    pub half_close_timeout: u64,

    /// Streams the peer may hold open concurrently. Each proxied request and
    /// each UDP association holds one for its whole lifetime, so this is also
    /// the ceiling on concurrent sessions over a single connection; a peer that
    /// reaches it waits in `open_bi` until this side frees a stream. Worst-case
    /// buffering is this multiplied by `stream-receive-window`. Default 500.
    #[serde(default = "default_outbound_max_streams")]
    pub max_concurrent_bidi_streams: u32,

    /// Unidirectional streams the peer may hold open concurrently. With
    /// `over-stream` on, the peer's UDP replies travel over these. Default 500.
    #[serde(default = "default_outbound_max_streams")]
    pub max_concurrent_uni_streams: u32,

    /// Bytes the peer may have in flight on one stream, and therefore the most
    /// this side can be made to buffer for it. The default is a 400 Mbit/s
    /// bandwidth-delay product over a 100 ms path. Default 5000000.
    #[serde(default = "default_stream_receive_window")]
    pub stream_receive_window: u64,

    /// Bytes the peer may have in flight across every stream at once. Left out,
    /// the transport's own default is kept, which is unlimited — so the only
    /// bound on buffering is `max-concurrent-bidi-streams` multiplied by
    /// `stream-receive-window`. Setting it caps that independently of the
    /// stream count.
    #[serde(default)]
    pub receive_window: Option<u64>,

    /// Bytes this side may have in flight before it stalls waiting for
    /// acknowledgement. Left out, the transport's own default is kept.
    #[serde(default)]
    pub send_window: Option<u64>,
    /// DNS service used to resolve destination domains after routing.
    #[cfg(feature = "dns-server")]
    pub dns: Option<String>,
    /// Used for server addr resolving.
    #[cfg(feature = "dns-server")]
    pub addr_resolver: Option<String>,

    /// Optional TLS 1.3 cipher suite preference.
    /// If unset, use rustls/ring default preference order.
    #[serde(default)]
    pub cipher_suite_preference: Option<Vec<CipherSuitePreference>>,

    /// Enable Chrome 155 QUIC + TLS fingerprint masquerading (Chrome Parrot).
    /// When true, matches Chrome 155 TLS extensions (ML-DSA sigalgs, trust_anchors 0xca34,
    /// Brotli cert compression, X25519MLKEM768, GREASE ECH, ALPS 0x44cd), locks transport parameters,
    /// pads Chaos Initial packets to 1250 bytes, and generates zero-length source connection IDs.
    #[serde(default = "default_chrome_parrot")]
    pub chrome_parrot: bool,

    /// Number of concurrent QUIC connections (each using its own local UDP source port) in the outbound pool.
    #[serde(default = "super::default_max_connections")]
    pub max_connections: usize,

    /// Smooth connection rotation interval in seconds (0 disables rotation; old connections drain existing streams).
    #[serde(default = "super::default_connection_rotate_secs")]
    pub connection_rotate_secs: u64,

    /// Optional maximum MTU ceiling for MTU discovery.
    /// When set, QUIC path MTU discovery will never probe or send packets exceeding this payload size.
    #[serde(default)]
    pub max_mtu: Option<u16>,

    /// Soft cap on upload in bits per second, applied locally by BBR.
    #[serde(default, deserialize_with = "deserialize_option_bps")]
    pub max_upload_bandwidth: Option<u64>,

    /// Soft cap on download in bits per second, requested from the server.
    #[serde(default, deserialize_with = "deserialize_option_bps")]
    pub max_download_bandwidth: Option<u64>,

    /// Share the configured upload and download budgets across this outbound's connections.
    #[serde(default)]
    pub shared_bandwidth: bool,

    /// Android Only. the unix socket path for protecting android socket
    #[serde(default)]
    pub protect_path: Option<std::path::PathBuf>,

    /// Socket options like bind interface and fwmark
    #[serde(flatten)]
    pub socket_opt: SocketOpt,

    /// Optional path to an encrypted persistent 0-RTT session ticket & warm RTT/loss cache file.
    #[serde(default)]
    pub session_cache: Option<std::path::PathBuf>,

    /// Optional 1-RTT GF(256) sliding-window FEC + HARQ configuration.
    #[serde(default)]
    pub fec: FecCfg,
}

impl HasCipherSuitePreference for ShadowQuicClientCfg {
    fn has_cipher_suite_preference(&self) -> bool {
        self.cipher_suite_preference
            .as_ref()
            .is_some_and(|preferences| !preferences.is_empty())
    }
}

/// Returns human-readable configuration conflict warnings when `chrome-parrot: true`
/// is combined with client options that alter or are overridden by the Chrome 155 fingerprint.
pub fn chrome_parrot_config_warnings(cfg: &ShadowQuicClientCfg) -> Vec<String> {
    if !cfg.chrome_parrot {
        return Vec::new();
    }

    let mut warnings = Vec::new();

    if let Some(prefs) = &cfg.cipher_suite_preference {
        let chrome_order = [
            CipherSuitePreference::Aes128Gcm,
            CipherSuitePreference::Aes256Gcm,
            CipherSuitePreference::Chacha20Poly1305,
        ];
        if normalize_cipher_suite_preference(prefs).as_slice() != chrome_order {
            warnings.push(
                "`chrome-parrot: true` is combined with a custom `cipher-suite-preference`, \
                 which overrides Chrome 155's TLS 1.3 cipher suite order and changes the JA4 fingerprint."
                    .to_string(),
            );
        }
    }

    if cfg.alpn.len() != 1 || cfg.alpn[0] != "h3" {
        warnings.push(format!(
            "`chrome-parrot: true` expects `alpn: [\"h3\"]` to match Chrome 155 QUIC; \
             configured `alpn: {:?}` alters JA4/ALPS consistency.",
            cfg.alpn
        ));
    }

    if cfg.keep_alive_interval > 0 {
        warnings.push(format!(
            "`chrome-parrot: true` with `keep-alive-interval: {}` emits periodic QUIC PING frames \
             that deviate from Chrome's idle behavior; consider setting `keep-alive-interval: 0`.",
            cfg.keep_alive_interval
        ));
    }

    if (cfg.initial_mtu != default_initial_mtu() && cfg.initial_mtu != CHROME_PARROT_INITIAL_MTU)
        || (cfg.min_mtu != default_min_mtu() && cfg.min_mtu != CHROME_PARROT_MIN_MTU)
    {
        warnings.push(format!(
            "`chrome-parrot: true` locks initial/min MTU to {CHROME_PARROT_INITIAL_MTU}/{CHROME_PARROT_MIN_MTU} \
             and ignores custom `initial-mtu: {}` / `min-mtu: {}`; use `max-mtu` to cap discovered MTU.",
            cfg.initial_mtu, cfg.min_mtu
        ));
    }

    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: &str = "tag: client\naddr: localhost:443\nusername: user\npassword: pass\nserver-name: localhost\n";
    const SERVER: &str =
        "tag: server\nbind-addr: 127.0.0.1:443\nusers: []\njls-upstream:\n  addr: localhost:443\n";

    #[test]
    fn blackhole_threshold_defaults_and_parses_on_client_and_server() {
        assert_eq!(ShadowQuicClientCfg::default().blackhole_threshold, 15);
        assert_eq!(ShadowQuicServerCfg::default().blackhole_threshold, 15);

        for (field, expected) in [
            ("", 15),
            ("blackhole-threshold: 0\n", 0),
            ("blackhole-threshold: 12\n", 12),
        ] {
            let client: ShadowQuicClientCfg =
                serde_saphyr::from_str(&format!("{CLIENT}{field}")).unwrap();
            let server: ShadowQuicServerCfg =
                serde_saphyr::from_str(&format!("{SERVER}{field}")).unwrap();
            assert_eq!(client.blackhole_threshold, expected);
            assert_eq!(server.blackhole_threshold, expected);
        }
    }

    #[test]
    fn blackhole_threshold_rejects_invalid_values_on_client_and_server() {
        for value in ["-1", "1.5", "true", "invalid", "null"] {
            let field = format!("blackhole-threshold: {value}\n");
            assert!(
                serde_saphyr::from_str::<ShadowQuicClientCfg>(&format!("{CLIENT}{field}")).is_err(),
                "client accepted {value}"
            );
            assert!(
                serde_saphyr::from_str::<ShadowQuicServerCfg>(&format!("{SERVER}{field}")).is_err(),
                "server accepted {value}"
            );
        }
    }

    #[test]
    fn chrome_parrot_defaults_and_parses_on_client() {
        assert!(ShadowQuicClientCfg::default().chrome_parrot);

        let default_client: ShadowQuicClientCfg = serde_saphyr::from_str(CLIENT).unwrap();
        assert!(default_client.chrome_parrot);
        assert_eq!(default_client.max_connections, 2);
        assert_eq!(default_client.connection_rotate_secs, 1200);

        let parrot_client: ShadowQuicClientCfg =
            serde_saphyr::from_str(&format!("{CLIENT}chrome-parrot: true\n")).unwrap();
        assert!(parrot_client.chrome_parrot);

        let explicit_false: ShadowQuicClientCfg =
            serde_saphyr::from_str(&format!("{CLIENT}chrome-parrot: false\n")).unwrap();
        assert!(!explicit_false.chrome_parrot);

        assert!(
            serde_saphyr::from_str::<ShadowQuicClientCfg>(&format!(
                "{CLIENT}chrome-parrot: invalid\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn chrome_parrot_config_warnings_detects_conflicts_and_stays_silent_for_clean_config() {
        let mut clean = ShadowQuicClientCfg {
            chrome_parrot: true,
            alpn: vec!["h3".into()],
            max_mtu: Some(1452),
            ..Default::default()
        };
        assert!(chrome_parrot_config_warnings(&clean).is_empty());

        clean.cipher_suite_preference = Some(vec![
            CipherSuitePreference::Aes128Gcm,
            CipherSuitePreference::Aes256Gcm,
            CipherSuitePreference::Chacha20Poly1305,
        ]);
        assert!(chrome_parrot_config_warnings(&clean).is_empty());

        let non_parrot = ShadowQuicClientCfg {
            chrome_parrot: false,
            cipher_suite_preference: Some(vec![CipherSuitePreference::Chacha20Poly1305]),
            alpn: vec!["http/1.1".into()],
            keep_alive_interval: 10_000,
            initial_mtu: 1360,
            ..Default::default()
        };
        assert!(chrome_parrot_config_warnings(&non_parrot).is_empty());

        let conflicting = ShadowQuicClientCfg {
            chrome_parrot: true,
            cipher_suite_preference: Some(vec![CipherSuitePreference::Chacha20Poly1305]),
            alpn: vec!["h3".into(), "hq-29".into()],
            keep_alive_interval: 15_000,
            initial_mtu: 1360,
            ..Default::default()
        };
        let warnings = chrome_parrot_config_warnings(&conflicting);
        assert_eq!(warnings.len(), 4);
        assert!(warnings[0].contains("cipher-suite-preference"));
        assert!(warnings[1].contains("alpn"));
        assert!(warnings[2].contains("keep-alive-interval"));
        assert!(warnings[3].contains("initial-mtu"));
    }

    #[test]
    fn fec_cfg_defaults_parses_and_rejects_unknown_fields() {
        let default_client: ShadowQuicClientCfg = serde_saphyr::from_str(CLIENT).unwrap();
        assert!(default_client.fec.enabled);
        assert_eq!(default_client.fec.mode, FecModeCfg::Adaptive);
        assert!((default_client.fec.max_redundancy - 0.35).abs() < 1e-6);
        assert_eq!(default_client.fec.window_size, 16);
        assert!(default_client.fec.tail_repair);
        assert!(default_client.fec.harq);

        let disabled_yaml = format!("{CLIENT}fec:\n  enabled: false\n");
        let disabled: ShadowQuicClientCfg = serde_saphyr::from_str(&disabled_yaml).unwrap();
        assert!(!disabled.fec.enabled);

        let yaml = format!(
            "{CLIENT}fec:\n  enabled: true\n  mode: fixed\n  max-redundancy: 0.4\n  fixed-redundancy: 0.3\n  window-size: 12\n  tail-repair: false\n  harq: true\n"
        );
        let parsed: ShadowQuicClientCfg = serde_saphyr::from_str(&yaml).unwrap();
        assert!(parsed.fec.enabled);
        assert_eq!(parsed.fec.mode, FecModeCfg::Fixed);
        assert!((parsed.fec.max_redundancy - 0.4).abs() < 1e-6);
        assert!((parsed.fec.fixed_redundancy - 0.3).abs() < 1e-6);
        assert_eq!(parsed.fec.window_size, 12);
        assert!(!parsed.fec.tail_repair);
        assert!(parsed.fec.harq);

        let server_yaml = format!("{SERVER}fec:\n  enabled: true\n");
        let parsed_server: ShadowQuicServerCfg = serde_saphyr::from_str(&server_yaml).unwrap();
        assert!(parsed_server.fec.enabled);

        let bad_yaml = format!("{CLIENT}fec:\n  enabled: true\n  bogus: 1\n");
        assert!(serde_saphyr::from_str::<ShadowQuicClientCfg>(&bad_yaml).is_err());
    }
}
