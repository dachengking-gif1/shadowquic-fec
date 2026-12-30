//! Connection statistics

use crate::{Dir, Duration, frame::Frame};

/// Statistics about UDP datagrams transmitted or received on a connection
///
/// All QUIC packets are carried by UDP datagrams. Hence, these statistics cover all traffic on a connection.
#[derive(Default, Debug, Copy, Clone)]
#[non_exhaustive]
pub struct UdpStats {
    /// The amount of UDP datagrams observed
    pub datagrams: u64,
    /// The total amount of bytes which have been transferred inside UDP datagrams
    pub bytes: u64,
    /// The amount of I/O operations executed
    ///
    /// Can be less than `datagrams` when GSO, GRO, and/or batched system calls are in use.
    pub ios: u64,
}

impl UdpStats {
    pub(crate) fn on_sent(&mut self, datagrams: u64, bytes: usize) {
        self.datagrams += datagrams;
        self.bytes += bytes as u64;
        self.ios += 1;
    }
}

/// Number of frames transmitted or received of each frame type
#[derive(Default, Copy, Clone)]
#[non_exhaustive]
#[allow(missing_docs)]
pub struct FrameStats {
    pub acks: u64,
    pub ack_frequency: u64,
    pub crypto: u64,
    pub connection_close: u64,
    pub data_blocked: u64,
    pub datagram: u64,
    pub handshake_done: u8,
    pub immediate_ack: u64,
    pub max_data: u64,
    pub max_stream_data: u64,
    pub max_streams_bidi: u64,
    pub max_streams_uni: u64,
    pub new_connection_id: u64,
    pub new_token: u64,
    pub path_challenge: u64,
    pub path_response: u64,
    pub ping: u64,
    pub reset_stream: u64,
    pub retire_connection_id: u64,
    pub stream_data_blocked: u64,
    pub streams_blocked_bidi: u64,
    pub streams_blocked_uni: u64,
    pub stop_sending: u64,
    pub stream: u64,
    pub fec_src: u64,
    pub fec_repair: u64,
    pub fec_feedback: u64,
    pub fec_telemetry: u64,
    pub fec_v3_announce: u64,
    pub fec_delivery: u64,
    /// Encoded FEC frame bytes, including source markers but not protected payload.
    pub fec_overhead_bytes: u64,
    /// Encoded FEC_REPAIR bytes. On TX also included in fec_overhead_bytes.
    pub fec_repair_bytes: u64,
}

impl FrameStats {
    pub(crate) fn record(&mut self, frame: &Frame) {
        match frame {
            Frame::Padding => {}
            Frame::Ping => self.ping += 1,
            Frame::Ack(_) => self.acks += 1,
            Frame::ResetStream(_) => self.reset_stream += 1,
            Frame::StopSending(_) => self.stop_sending += 1,
            Frame::Crypto(_) => self.crypto += 1,
            Frame::Datagram(_) => self.datagram += 1,
            Frame::NewToken(_) => self.new_token += 1,
            Frame::MaxData(_) => self.max_data += 1,
            Frame::MaxStreamData { .. } => self.max_stream_data += 1,
            Frame::MaxStreams { dir, .. } => {
                if *dir == Dir::Bi {
                    self.max_streams_bidi += 1;
                } else {
                    self.max_streams_uni += 1;
                }
            }
            Frame::DataBlocked { .. } => self.data_blocked += 1,
            Frame::Stream(_) => self.stream += 1,
            Frame::StreamDataBlocked { .. } => self.stream_data_blocked += 1,
            Frame::StreamsBlocked { dir, .. } => {
                if *dir == Dir::Bi {
                    self.streams_blocked_bidi += 1;
                } else {
                    self.streams_blocked_uni += 1;
                }
            }
            Frame::NewConnectionId(_) => self.new_connection_id += 1,
            Frame::RetireConnectionId { .. } => self.retire_connection_id += 1,
            Frame::PathChallenge(_) => self.path_challenge += 1,
            Frame::PathResponse(_) => self.path_response += 1,
            Frame::Close(_) => self.connection_close += 1,
            Frame::AckFrequency(_) => self.ack_frequency += 1,
            Frame::ImmediateAck => self.immediate_ack += 1,
            Frame::HandshakeDone => self.handshake_done = self.handshake_done.saturating_add(1),
            Frame::FecSrc(_) => self.fec_src += 1,
            Frame::FecRepair(_) => self.fec_repair += 1,
            Frame::FecFeedback(_) => self.fec_feedback += 1,
            Frame::FecTelemetry(_) => self.fec_telemetry += 1,
            Frame::FecV3Announce => self.fec_v3_announce += 1,
            Frame::FecDelivery(_) => self.fec_delivery += 1,
        }
    }
}

impl std::fmt::Debug for FrameStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameStats")
            .field("ACK", &self.acks)
            .field("ACK_FREQUENCY", &self.ack_frequency)
            .field("CONNECTION_CLOSE", &self.connection_close)
            .field("CRYPTO", &self.crypto)
            .field("DATA_BLOCKED", &self.data_blocked)
            .field("DATAGRAM", &self.datagram)
            .field("HANDSHAKE_DONE", &self.handshake_done)
            .field("IMMEDIATE_ACK", &self.immediate_ack)
            .field("MAX_DATA", &self.max_data)
            .field("MAX_STREAM_DATA", &self.max_stream_data)
            .field("MAX_STREAMS_BIDI", &self.max_streams_bidi)
            .field("MAX_STREAMS_UNI", &self.max_streams_uni)
            .field("NEW_CONNECTION_ID", &self.new_connection_id)
            .field("NEW_TOKEN", &self.new_token)
            .field("PATH_CHALLENGE", &self.path_challenge)
            .field("PATH_RESPONSE", &self.path_response)
            .field("PING", &self.ping)
            .field("RESET_STREAM", &self.reset_stream)
            .field("RETIRE_CONNECTION_ID", &self.retire_connection_id)
            .field("STREAM_DATA_BLOCKED", &self.stream_data_blocked)
            .field("STREAMS_BLOCKED_BIDI", &self.streams_blocked_bidi)
            .field("STREAMS_BLOCKED_UNI", &self.streams_blocked_uni)
            .field("STOP_SENDING", &self.stop_sending)
            .field("STREAM", &self.stream)
            .field("FEC_SRC", &self.fec_src)
            .field("FEC_REPAIR", &self.fec_repair)
            .field("FEC_FEEDBACK", &self.fec_feedback)
            .field("FEC_TELEMETRY", &self.fec_telemetry)
            .field("FEC_V3_ANNOUNCE", &self.fec_v3_announce)
            .field("FEC_DELIVERY", &self.fec_delivery)
            .field("fec_overhead_bytes", &self.fec_overhead_bytes)
            .field("fec_repair_bytes", &self.fec_repair_bytes)
            .finish()
    }
}

/// Statistics related to a transmission path
#[derive(Debug, Default, Copy, Clone)]
#[non_exhaustive]
pub struct PathStats {
    /// Current best estimate of this connection's latency (round-trip-time)
    pub rtt: Duration,
    /// Minimum RTT seen on this path, ignoring ack delay
    pub min_rtt: Duration,
    /// Current congestion window of the connection
    pub cwnd: u64,
    /// Congestion controller's estimate of sustainable path bandwidth, in bits per second
    ///
    /// `None` when the congestion controller does not provide an estimate.
    pub bandwidth_estimate: Option<u64>,
    /// Effective soft bandwidth cap applied by the congestion controller, in bits per second
    pub bandwidth_cap_bps: Option<u64>,
    /// Cumulative time transmission waited for a configured sending budget.
    pub bandwidth_limited: Duration,
    /// Congestion events on the connection
    pub congestion_events: u64,
    /// Spurious congestion events on the connection
    pub spurious_congestion_events: u64,
    /// The amount of packets lost on this path
    pub lost_packets: u64,
    /// The amount of bytes lost on this path
    pub lost_bytes: u64,
    /// The amount of packets sent on this path
    pub sent_packets: u64,
    /// The amount of PLPMTUD probe packets sent on this path (also counted by `sent_packets`)
    pub sent_plpmtud_probes: u64,
    /// The amount of PLPMTUD probe packets lost on this path (ignored by `lost_packets` and
    /// `lost_bytes`)
    pub lost_plpmtud_probes: u64,
    /// The number of times a black hole was detected in the path
    pub black_holes_detected: u64,
    /// Largest UDP payload size the path currently supports
    pub current_mtu: u16,
}

/// Statistics related to 1-RTT GF(256) FEC + HARQ operation on a connection
#[derive(Debug, Default, Copy, Clone)]
#[non_exhaustive]
pub struct FecStats {
    /// Local decoder delivery counters.
    pub delivery: crate::FecDelivery,
    /// Last valid cumulative report from a v4 client, if received.
    pub peer_delivery: Option<crate::FecDelivery>,
    /// Total source symbols reconstructed from `FEC_REPAIR` frames
    pub recovered_packets: u64,
    /// Total in-flight `STREAM` frame entries whose retransmission was cancelled via `FEC_FEEDBACK`
    pub harq_cancelled_streams: u64,
    /// Late physical `FEC_SRC` packets suppressed because they were already recovered
    pub suppressed_duplicates: u64,
    /// Queued `FEC_REPAIR` frames discarded after path MTU shrank below their encoded size
    pub dropped_oversized_repairs: u64,
    /// Congestion-control loss events suppressed because all lost packets were already FEC-recovered without RTT inflation
    pub suppressed_congestion_events: u64,
    /// Number of adaptive FEC backoff events triggered by delivery-rate policer detection
    pub policer_backoff_events: u64,
    /// Remote peer's reported reconstructed source symbols (via `FEC_TELEMETRY`)
    pub peer_recovered_packets: u64,
    /// Remote peer's reported suppressed late duplicates (via `FEC_TELEMETRY`)
    pub peer_suppressed_duplicates: u64,
    /// Total stride-2 even/odd interleaved repair frames emitted during burst loss
    pub burst_interleave_repairs: u64,
    /// Number of times consecutive burst loss mode was triggered
    pub burst_events: u64,
    /// Total FEC_REPAIR packets physically detected lost
    pub repair_packets_lost: u64,
    /// Share of observed ack-eliciting packets that were FEC_REPAIR frames in the last epoch
    pub repair_packet_rate: f32,
    /// Physical loss rate of FEC_REPAIR packets in the last epoch
    pub repair_loss_rate: f32,
    /// Delivered non-repair bytes per second in the last epoch (effective FEC goodput)
    pub effective_goodput_bps: u64,
    /// Number of times proactive bulk redundancy was throttled by the FEC efficiency guard
    pub efficiency_backoff_events: u64,
    /// Current efficiency guard scale applied to proactive bulk redundancy (0.0..=1.0)
    pub efficiency_scale: f32,
    /// Consecutive time at the efficiency floor, through the last evaluated epoch.
    pub efficiency_floor_ms: u64,
    /// Whether the last epoch had sustained bulk send demand.
    pub bulk_backlogged: bool,
    /// Whether another shared-budget member offset a local delivery drop.
    pub load_shift: bool,
    /// New STREAM bytes delivered by the local decoder, excluding overlaps.
    pub useful_stream_bytes: u64,
    /// Transitions to a stronger RTT brake.
    pub rtt_brakes: u64,
    /// Actual efficiency cuts due to excess repair loss.
    pub repair_backoffs: u64,
    /// Actual efficiency cuts due to increasing repair cost without goodput growth.
    pub plateau_backoffs: u64,
    /// Nominal capped bulk redundancy before any adaptive correction.
    pub raw_target: f32,
    /// Main reason for the current bulk target.
    pub bulk_reason: &'static str,
    /// Last applied v4 feedback multiplier for bulk data only.
    pub feedback_scale: f32,
    /// Whether the last receiver interval had sufficient samples.
    pub feedback_ready: bool,
    /// Current EWMA physical loss estimate (0.0..=1.0)
    pub loss_ewma: f32,
    /// Current adaptive/fixed target repair redundancy ratio
    pub target_redundancy: f32,
    /// Whether FEC transmission is currently active on this connection
    pub tx_active: bool,
}

/// Connection statistics
#[derive(Debug, Default, Copy, Clone)]
#[non_exhaustive]
pub struct ConnectionStats {
    /// Statistics about UDP datagrams transmitted on a connection
    pub udp_tx: UdpStats,
    /// Statistics about UDP datagrams received on a connection
    pub udp_rx: UdpStats,
    /// Statistics about frames transmitted on a connection
    pub frame_tx: FrameStats,
    /// Statistics about frames received on a connection
    pub frame_rx: FrameStats,
    /// Statistics related to the current transmission path
    pub path: PathStats,
    /// Statistics related to 1-RTT GF(256) FEC + HARQ
    pub fec: FecStats,
}
