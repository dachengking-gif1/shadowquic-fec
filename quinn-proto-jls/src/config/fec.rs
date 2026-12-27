use std::sync::{Arc, atomic::AtomicBool};

/// Rate adaptation mode for 1-RTT GF(256) FEC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FecMode {
    /// Dynamically adjust repair redundancy based on physical packet loss and RTT inflation.
    #[default]
    Adaptive,
    /// Transmit a fixed repair redundancy ratio capped by `max_redundancy`.
    Fixed,
}

/// Configuration for optional 1-RTT GF(256) sliding-window FEC + HARQ.
///
/// FEC is strictly confined to encrypted 1-RTT packets and never adds or modifies
/// QUIC Transport Parameters or handshake flights.
#[derive(Clone, Debug)]
pub struct FecConfig {
    /// Enable FEC frame decoding/encoding on this endpoint.
    pub enabled: bool,
    /// Redundancy scheduling mode.
    pub mode: FecMode,
    /// Upper bound on proactive repair redundancy ratio (0.0..=0.50).
    pub max_redundancy: f32,
    /// Target redundancy ratio when `mode` is [`FecMode::Fixed`] (0.0..=0.50).
    pub fixed_redundancy: f32,
    /// Maximum number of source symbols retained in the sliding encoding window (2..=32).
    pub window_size: u8,
    /// Emit a single tail-loss repair symbol when an outgoing burst drains.
    pub tail_repair: bool,
    /// Enable `FEC_FEEDBACK` incremental redundancy and stream retransmit cancellation.
    pub harq: bool,
    /// Optional initial physical loss estimate (0.0..=0.50) inherited across rotated connections
    /// so replacement connections start with warm FEC redundancy immediately.
    pub initial_loss_rate: f32,
    /// Optional client-side activation gate flipped to `true` only after 1-RTT
    /// capability negotiation confirms the server supports FEC.
    ///
    /// When `None` (server side), TX remains passive until the peer sends a valid
    /// FEC frame on the connection.
    pub tx_gate: Option<Arc<AtomicBool>>,
    /// Optional client-side capability gate flipped to `true` only after 1-RTT
    /// `EnableFec(2+)` negotiation confirms the server supports interleaved burst
    /// repairs and `FEC_TELEMETRY` frames.
    pub tx_v2_gate: Option<Arc<AtomicBool>>,
    /// Optional client-side capability gate flipped to `true` only after 1-RTT
    /// `EnableFec(3)` negotiation confirms FEC v3 (stride 3/4 + window 32).
    pub tx_v3_gate: Option<Arc<AtomicBool>>,
}

impl Default for FecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: FecMode::Adaptive,
            max_redundancy: 0.25,
            fixed_redundancy: 0.20,
            window_size: 16,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: None,
            tx_v2_gate: None,
            tx_v3_gate: None,
        }
    }
}

impl FecConfig {
    /// Return a normalized copy with ratios and window size clamped to safe bounds.
    pub(crate) fn normalized(&self) -> Self {
        Self {
            enabled: self.enabled,
            mode: self.mode,
            max_redundancy: self.max_redundancy.clamp(0.0, 0.50),
            fixed_redundancy: self.fixed_redundancy.clamp(0.0, 0.50),
            window_size: self.window_size.clamp(2, 32),
            tail_repair: self.tail_repair,
            harq: self.harq,
            initial_loss_rate: self.initial_loss_rate.clamp(0.0, 0.50),
            tx_gate: self.tx_gate.clone(),
            tx_v2_gate: self.tx_v2_gate.clone(),
            tx_v3_gate: self.tx_v3_gate.clone(),
        }
    }
}
