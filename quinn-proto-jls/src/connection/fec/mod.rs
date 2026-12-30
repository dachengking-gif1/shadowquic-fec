//! 1-RTT GF(256) Cauchy sliding-window FEC + HARQ state machine.
//!
//! Protects encrypted 1-RTT payloads (both `STREAM` and `DATAGRAM` frames) without
//! altering any handshake messages or QUIC Transport Parameters.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::atomic::Ordering::Relaxed,
};

use bytes::Bytes;

use crate::{
    Duration, Instant, VarInt,
    config::{FecConfig, FecMode},
    frame::{FecDelivery, FecFeedback, FecRepair, FecTelemetry},
};

mod adaptive;
pub(super) mod gf256;

/// Maximum queued repair frames awaiting transmission.
const MAX_PENDING_REPAIRS: usize = 8;

/// Maximum number of source symbols allowed in a single repair window.
const MAX_WINDOW_LEN: u8 = 32;
/// Maximum window length understood by FEC v2 peers (interleaving uses 24).
const V2_MAX_WINDOW_LEN: u8 = 24;

/// Internal length prefix bytes prepended to each source symbol before GF(256) coding.
const LEN_PREFIX: usize = 2;

/// Fixed `FEC_REPAIR` header bytes other than the base ID and data-length varints:
/// frame type varint (2) + window_len (1) + seed (2).
const REPAIR_HEADER_FIXED: usize = 2 + 1 + 2;
/// Worst-case varint size for a 64-bit source base ID.
const MAX_VARINT_SIZE: usize = 8;

/// Largest `FEC_REPAIR` data payload that fits within `max_frame_space` bytes.
///
/// Uses the worst-case base-ID varint size so any repair frame generated from a
/// source symbol of this size or smaller is guaranteed to fit within the frame
/// budget.
pub(super) fn max_repair_data_len(max_frame_space: usize) -> usize {
    let fixed = REPAIR_HEADER_FIXED + MAX_VARINT_SIZE;
    let avail = max_frame_space.saturating_sub(fixed);
    let mut len = avail;
    while len > 0 {
        let len_size = VarInt::from_u64(len as u64).map_or(8, |v| v.size());
        if len_size + len <= avail {
            return len;
        }
        len -= 1;
    }
    0
}

/// Largest raw source payload whose wrapped symbol still fits inside a
/// `FEC_REPAIR` frame within `max_frame_space`.
pub(super) fn max_source_raw_len(max_frame_space: usize) -> usize {
    max_repair_data_len(max_frame_space).saturating_sub(LEN_PREFIX)
}

/// Number of recent symbols covered by a tail-loss repair frame.
const TAIL_REPAIR_SPAN: usize = 4;

/// Payload size threshold below which a 1-RTT packet is treated as interactive QoS traffic.
const INTERACTIVE_WINDOW_SPAN: usize = 6;

/// Minimum physical loss ratio before proactive FEC activates for interactive packets.
const INTERACTIVE_LOSS_FLOOR: f32 = 0.005;

/// RTT inflation ratio above which the link is considered queueing-congested (no CC suppression).
const CONGESTION_RTT_RATIO: f32 = 1.35;

/// Minimum measurement window duration for delivery-rate policer evaluation.
const POLICER_MIN_EPOCH_DURATION: Duration = Duration::from_millis(500);

/// Maximum epoch gap before treating the connection as idle and resetting the baseline.
const POLICER_MAX_EPOCH_GAP: Duration = Duration::from_secs(5);

/// Minimum packet observations required before evaluating a policer epoch.
const POLICER_MIN_EPOCH_PACKETS: u32 = 24;

/// Minimum send-rate increase factor required to test marginal delivery efficiency.
const POLICER_RATE_INCREASE_RATIO: f32 = 1.12;

/// If marginal delivered bytes per extra sent byte falls below this ratio, treat as policer hit.
const POLICER_MARGINAL_DELIVERY_THRESHOLD: f32 = 0.30;

/// Minimum epoch loss rate required before classifying a rate-increase plateau as a policer hit.
const POLICER_MIN_LOSS_RATE: f32 = 0.05;

/// Minimum absolute loss-rate jump over the prior epoch to distinguish policer from floor loss.
const POLICER_LOSS_JUMP_MIN: f32 = 0.03;

/// Minimum repair packet observations in an epoch before judging FEC efficiency.
const EFFICIENCY_MIN_REPAIR_PACKETS: u32 = 8;
/// Minimum repair share increase over the previous epoch that signals rising repair pressure.
const EFFICIENCY_REPAIR_GROWTH_MIN: f32 = 0.02;
/// Maximum goodput growth ratio while repair pressure rises before treating it as a plateau.
const EFFICIENCY_GOODPUT_PLATEAU_RATIO: f32 = 1.02;
/// Repair loss rate at or above which proactive repairs are considered heavily lost.
const EFFICIENCY_REPAIR_LOSS_RATE: f32 = 0.25;
/// Minimum repair loss rate for a relative-loss guard to trigger.
const EFFICIENCY_REPAIR_LOSS_FLOOR: f32 = 0.15;
/// Repair loss rate relative to non-repair loss rate that indicates repairs are targeted.
const EFFICIENCY_REPAIR_LOSS_RATIO: f32 = 1.5;
/// Minimum goodput growth that marks an efficiency recovery epoch.
const EFFICIENCY_GOODPUT_RECOVERY_RATIO: f32 = 1.05;
/// Repair share at or above which proactive redundancy is considered disproportionate
/// when delivered goodput is no longer improving.
const EFFICIENCY_HIGH_REPAIR_RATE: f32 = 0.12;
/// Minimum ratio by which the absolute repair packet rate must grow over the prior epoch.
const EFFICIENCY_REPAIR_RATE_GROWTH_RATIO: f32 = 1.15;

/// Maximum incremental HARQ repair frames emitted in response to one feedback frame.
const MAX_HARQ_REPAIRS_PER_FEEDBACK: usize = 2;

/// Upper seed bit signaling interleaved repair coding (FEC v2+).
const SEED_INTERLEAVE_FLAG: u16 = 0x0100;
/// FEC v3 marker bit in `seed`; ignored by v2 decoders because they only use the low 7 bits.
const SEED_V3_FLAG: u16 = 0x0800;
/// Two-bit stride code (`stride - 2`) stored above the v2 interleave flag.
const SEED_STRIDE_SHIFT: u16 = 9;
const SEED_STRIDE_MASK: u16 = 0x0600;
/// Supported interleaving strides for FEC v3.
const MIN_INTERLEAVE_STRIDE: u8 = 2;
const MAX_INTERLEAVE_STRIDE: u8 = 4;

/// Consecutive physical losses (or contiguous `missing_mask` bits) that trigger burst mode.
const BURST_TRIGGER_CONSECUTIVE: u8 = 3;
/// Burst length that promotes stride 2 -> 3 and 3 -> 4 in FEC v3.
const BURST_STRIDE_3_LEN: u8 = 6;
const BURST_STRIDE_4_LEN: u8 = 9;
/// Number of physical ACKs before stride-2 burst mode decays back to normal mode.
const BURST_HOLD_PACKETS: u16 = 64;
/// Longer hold windows for wider interleaving so the next burst keeps the learned stride.
const BURST_HOLD_PACKETS_STRIDE_3: u16 = 96;
const BURST_HOLD_PACKETS_STRIDE_4: u16 = 128;

/// Minimum interval between piggybacked `FEC_TELEMETRY` updates after the initial announcement.
const TELEMETRY_MIN_INTERVAL: Duration = Duration::from_secs(2);

fn burst_stride_for_len(burst_len: u8) -> u8 {
    if burst_len >= BURST_STRIDE_4_LEN {
        MIN_INTERLEAVE_STRIDE + 2
    } else if burst_len >= BURST_STRIDE_3_LEN {
        MIN_INTERLEAVE_STRIDE + 1
    } else {
        MIN_INTERLEAVE_STRIDE
    }
}

fn max_contiguous_ones(mut mask: u32) -> u8 {
    let mut best = 0u8;
    let mut cur = 0u8;
    while mask != 0 {
        if (mask & 1) != 0 {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
        mask >>= 1;
    }
    best
}

#[derive(Clone, Debug)]
struct SourceSymbol {
    id: u64,
    encoded: Vec<u8>,
}

fn wrap_source(raw: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(LEN_PREFIX + raw.len());
    encoded.extend_from_slice(&(raw.len() as u16).to_be_bytes());
    encoded.extend_from_slice(raw);
    encoded
}

fn unwrap_source(encoded: &[u8]) -> Option<Bytes> {
    if encoded.len() < LEN_PREFIX {
        return None;
    }
    let raw_len = u16::from_be_bytes([encoded[0], encoded[1]]) as usize;
    if LEN_PREFIX + raw_len > encoded.len() {
        return None;
    }
    Some(Bytes::copy_from_slice(
        &encoded[LEN_PREFIX..LEN_PREFIX + raw_len],
    ))
}

/// Adaptive physical-loss controller with RTT-inflation congestion brake and
/// delivery-rate policer detection/backoff.
#[derive(Debug)]
pub(super) struct FecController {
    mode: FecMode,
    max_redundancy: f32,
    fixed_redundancy: f32,
    loss_ewma: f32,
    latest_rtt: Duration,
    min_rtt: Duration,
    epoch_start: Option<Instant>,
    epoch_acked_bytes: u64,
    epoch_lost_bytes: u64,
    epoch_packets: u32,
    epoch_lost_packets: u32,
    epoch_repair_packets: u32,
    epoch_repair_lost_packets: u32,
    epoch_goodput_bytes: u64,
    prev_send_rate: f32,
    prev_delivery_rate: f32,
    prev_loss_rate: f32,
    prev_goodput_rate: f32,
    prev_repair_packet_rate: f32,
    prev_repair_rate: f32,
    policer_scale: f32,
    policer_hold_epochs: u8,
    policer_backoff_events: u64,
    efficiency_scale: f32,
    efficiency_hold_epochs: u8,
    adaptive: adaptive::Adaptive,
    repair_packets_lost: u64,
    repair_packet_rate: f32,
    repair_loss_rate: f32,
    effective_goodput_bps: u64,
    consecutive_losses: u8,
    burst_hold_packets: u16,
    burst_stride: u8,
    burst_events: u64,
}

impl FecController {
    pub(super) fn new(cfg: &FecConfig) -> Self {
        Self {
            mode: cfg.mode,
            max_redundancy: cfg.max_redundancy,
            fixed_redundancy: cfg.fixed_redundancy,
            loss_ewma: cfg.initial_loss_rate.clamp(0.0, 0.50),
            latest_rtt: Duration::ZERO,
            min_rtt: Duration::ZERO,
            epoch_start: None,
            epoch_acked_bytes: 0,
            epoch_lost_bytes: 0,
            epoch_packets: 0,
            epoch_lost_packets: 0,
            epoch_repair_packets: 0,
            epoch_repair_lost_packets: 0,
            epoch_goodput_bytes: 0,
            prev_send_rate: 0.0,
            prev_delivery_rate: 0.0,
            prev_loss_rate: 0.0,
            prev_goodput_rate: 0.0,
            prev_repair_packet_rate: 0.0,
            prev_repair_rate: 0.0,
            policer_scale: 1.0,
            policer_hold_epochs: 0,
            policer_backoff_events: 0,
            efficiency_scale: 1.0,
            efficiency_hold_epochs: 0,
            adaptive: adaptive::Adaptive::default(),
            repair_packets_lost: 0,
            repair_packet_rate: 0.0,
            repair_loss_rate: 0.0,
            effective_goodput_bps: 0,
            consecutive_losses: 0,
            burst_hold_packets: 0,
            burst_stride: MIN_INTERLEAVE_STRIDE,
            burst_events: 0,
        }
    }

    pub(super) fn on_physical_ack(
        &mut self,
        now: Instant,
        bytes: u64,
        smoothed_rtt: Duration,
        min_rtt: Duration,
        is_repair: bool,
    ) {
        self.adaptive.no_delivery = false;
        self.loss_ewma *= 0.96;
        self.consecutive_losses = 0;
        self.burst_hold_packets = self.burst_hold_packets.saturating_sub(1);
        if self.burst_hold_packets == 0 {
            self.burst_stride = MIN_INTERLEAVE_STRIDE;
        }
        self.update_rtt(smoothed_rtt, min_rtt);
        if self.epoch_start.is_none() {
            self.epoch_start = Some(now);
        }
        self.epoch_acked_bytes = self.epoch_acked_bytes.saturating_add(bytes);
        self.epoch_packets = self.epoch_packets.saturating_add(1);
        if is_repair {
            self.epoch_repair_packets = self.epoch_repair_packets.saturating_add(1);
        } else {
            self.epoch_goodput_bytes = self.epoch_goodput_bytes.saturating_add(bytes);
        }
        self.maybe_evaluate_epoch(now);
    }

    pub(super) fn on_physical_loss(
        &mut self,
        now: Instant,
        bytes: u64,
        smoothed_rtt: Duration,
        min_rtt: Duration,
        is_repair: bool,
    ) {
        self.loss_ewma = self.loss_ewma * 0.96 + 0.04;
        self.consecutive_losses = self.consecutive_losses.saturating_add(1);
        if self.consecutive_losses >= BURST_TRIGGER_CONSECUTIVE {
            self.trigger_burst_for(self.consecutive_losses);
        }
        self.update_rtt(smoothed_rtt, min_rtt);
        if self.epoch_start.is_none() {
            self.epoch_start = Some(now);
        }
        self.epoch_lost_bytes = self.epoch_lost_bytes.saturating_add(bytes);
        self.epoch_packets = self.epoch_packets.saturating_add(1);
        self.epoch_lost_packets = self.epoch_lost_packets.saturating_add(1);
        if is_repair {
            self.epoch_repair_packets = self.epoch_repair_packets.saturating_add(1);
            self.epoch_repair_lost_packets = self.epoch_repair_lost_packets.saturating_add(1);
            self.repair_packets_lost = self.repair_packets_lost.saturating_add(1);
        }
        self.maybe_evaluate_epoch(now);
    }

    #[cfg(test)]
    pub(super) fn trigger_burst(&mut self) {
        self.trigger_burst_for(BURST_TRIGGER_CONSECUTIVE);
    }

    /// Enter or extend burst mode, promoting the interleave stride with the observed
    /// contiguous-loss length.
    pub(super) fn trigger_burst_for(&mut self, burst_len: u8) {
        if self.burst_hold_packets == 0 {
            self.burst_events = self.burst_events.saturating_add(1);
        }
        let stride = burst_stride_for_len(burst_len);
        self.burst_stride = self.burst_stride.max(stride).min(MAX_INTERLEAVE_STRIDE);
        self.burst_hold_packets = match self.burst_stride {
            2 => BURST_HOLD_PACKETS,
            3 => BURST_HOLD_PACKETS_STRIDE_3,
            _ => BURST_HOLD_PACKETS_STRIDE_4,
        }
        .max(self.burst_hold_packets);
    }

    pub(super) fn is_burst_mode(&self) -> bool {
        self.burst_hold_packets > 0
    }

    pub(super) fn burst_stride(&self) -> u8 {
        self.burst_stride
    }

    pub(super) fn burst_events(&self) -> u64 {
        self.burst_events
    }

    fn maybe_evaluate_epoch(&mut self, now: Instant) {
        let Some(start) = self.epoch_start else {
            return;
        };
        let elapsed = now.saturating_duration_since(start);
        let min_dur = (self.latest_rtt * 2).max(POLICER_MIN_EPOCH_DURATION);
        if elapsed < min_dur || self.epoch_packets < POLICER_MIN_EPOCH_PACKETS {
            return;
        }
        let secs = elapsed.as_secs_f32().max(0.001);
        let total_bytes = (self.epoch_acked_bytes + self.epoch_lost_bytes) as f32;
        let send_rate = total_bytes / secs;
        let delivery_rate = self.epoch_acked_bytes as f32 / secs;
        let epoch_loss = if total_bytes > 0.0 {
            self.epoch_lost_bytes as f32 / total_bytes
        } else {
            0.0
        };

        let repair_packets = self.epoch_repair_packets;
        let repair_loss_rate = if repair_packets > 0 {
            self.epoch_repair_lost_packets as f32 / repair_packets as f32
        } else {
            0.0
        };
        let repair_packet_rate = if self.epoch_packets > 0 {
            repair_packets as f32 / self.epoch_packets as f32
        } else {
            0.0
        };
        let nonrepair_packets = self.epoch_packets.saturating_sub(repair_packets);
        let nonrepair_lost = self
            .epoch_lost_packets
            .saturating_sub(self.epoch_repair_lost_packets);
        let nonrepair_loss = if nonrepair_packets > 0 {
            nonrepair_lost as f32 / nonrepair_packets as f32
        } else {
            0.0
        };
        let goodput_rate = self.epoch_goodput_bytes as f32 / secs;
        let repair_rate = repair_packets as f32 / secs;

        self.repair_packet_rate = repair_packet_rate;
        self.repair_loss_rate = repair_loss_rate;
        self.effective_goodput_bps = (goodput_rate * 8.0).min(u64::MAX as f32) as u64;

        if elapsed > POLICER_MAX_EPOCH_GAP {
            self.adaptive.reset_path();
            self.policer_hold_epochs = 0;
            self.prev_send_rate = 0.0;
            self.prev_delivery_rate = 0.0;
            self.prev_loss_rate = 0.0;
            self.prev_goodput_rate = 0.0;
            self.prev_repair_packet_rate = 0.0;
            self.prev_repair_rate = 0.0;
            self.policer_scale = (self.policer_scale + 0.25).min(1.0);
            self.efficiency_scale = (self.efficiency_scale + 0.25).min(1.0);
            self.efficiency_hold_epochs = 0;
        } else {
            if self.prev_send_rate > 0.0 {
                let delta_s = send_rate - self.prev_send_rate;
                let delta_d = delivery_rate - self.prev_delivery_rate;
                let rate_pushed =
                    send_rate >= self.prev_send_rate * POLICER_RATE_INCREASE_RATIO && delta_s > 0.0;
                let policer_hit = rate_pushed
                    && epoch_loss >= POLICER_MIN_LOSS_RATE
                    && epoch_loss > self.prev_loss_rate + POLICER_LOSS_JUMP_MIN
                    && (delta_d / delta_s) < POLICER_MARGINAL_DELIVERY_THRESHOLD;
                if policer_hit {
                    self.policer_backoff_events = self.policer_backoff_events.saturating_add(1);
                    self.policer_scale = if self.policer_scale > 0.5 {
                        0.5
                    } else if self.policer_scale > 0.25 {
                        0.25
                    } else {
                        0.0
                    };
                    self.policer_hold_epochs = 2;
                } else if self.policer_hold_epochs > 0 {
                    self.policer_hold_epochs -= 1;
                } else if self.policer_scale < 1.0 {
                    let step = if epoch_loss < 0.03 || (rate_pushed && (delta_d / delta_s) >= 0.55)
                    {
                        0.25
                    } else {
                        0.125
                    };
                    self.policer_scale = (self.policer_scale + step).min(1.0);
                }
            }

            if self.mode == FecMode::Adaptive {
                self.evaluate_repairs(now, elapsed, nonrepair_loss, repair_rate, goodput_rate);
            }
            self.prev_send_rate = send_rate;
            self.prev_delivery_rate = delivery_rate;
            self.prev_loss_rate = epoch_loss;
            self.prev_goodput_rate = goodput_rate;
            self.prev_repair_packet_rate = repair_packet_rate;
            self.prev_repair_rate = repair_rate;
        }
        self.epoch_start = Some(now);
        self.epoch_acked_bytes = 0;
        self.epoch_lost_bytes = 0;
        self.epoch_packets = 0;
        self.epoch_lost_packets = 0;
        self.epoch_repair_packets = 0;
        self.epoch_repair_lost_packets = 0;
        self.epoch_goodput_bytes = 0;
    }

    fn update_rtt(&mut self, smoothed_rtt: Duration, min_rtt: Duration) {
        let previous = self.rtt_brake();
        if smoothed_rtt > Duration::ZERO {
            self.latest_rtt = smoothed_rtt;
        }
        if min_rtt > Duration::ZERO {
            self.min_rtt = min_rtt;
        }
        if self.mode == FecMode::Adaptive && self.rtt_brake() < previous {
            self.adaptive.rtt_brakes += 1;
        }
    }

    pub(super) fn loss_rate(&self) -> f32 {
        self.loss_ewma
    }

    pub(super) fn is_policer_active(&self) -> bool {
        self.policer_scale < 0.99
    }

    pub(super) fn policer_backoff_events(&self) -> u64 {
        self.policer_backoff_events
    }

    pub(super) fn repair_packets_lost(&self) -> u64 {
        self.repair_packets_lost
    }

    pub(super) fn repair_packet_rate(&self) -> f32 {
        self.repair_packet_rate
    }

    pub(super) fn repair_loss_rate(&self) -> f32 {
        self.repair_loss_rate
    }

    pub(super) fn effective_goodput_bps(&self) -> u64 {
        self.effective_goodput_bps
    }

    pub(super) fn efficiency_backoff_events(&self) -> u64 {
        self.adaptive
            .repair_backoffs
            .saturating_add(self.adaptive.plateau_backoffs)
    }

    pub(super) fn efficiency_scale(&self) -> f32 {
        self.efficiency_scale
    }

    pub(super) fn is_congested(&self) -> bool {
        let rtt_congested = self.min_rtt > Duration::ZERO
            && self.latest_rtt > Duration::ZERO
            && (self.latest_rtt.as_secs_f32() / self.min_rtt.as_secs_f32()) > CONGESTION_RTT_RATIO;
        rtt_congested || self.is_policer_active()
    }

    pub(super) fn on_path_migrated(&mut self) {
        self.adaptive.reset_path();
        self.latest_rtt = Duration::ZERO;
        self.min_rtt = Duration::ZERO;
        self.loss_ewma *= 0.5;
        self.epoch_start = None;
        self.epoch_acked_bytes = 0;
        self.epoch_lost_bytes = 0;
        self.epoch_packets = 0;
        self.epoch_lost_packets = 0;
        self.epoch_repair_packets = 0;
        self.epoch_repair_lost_packets = 0;
        self.epoch_goodput_bytes = 0;
        self.prev_send_rate = 0.0;
        self.prev_delivery_rate = 0.0;
        self.prev_loss_rate = 0.0;
        self.prev_goodput_rate = 0.0;
        self.prev_repair_packet_rate = 0.0;
        self.prev_repair_rate = 0.0;
        self.policer_scale = 1.0;
        self.policer_hold_epochs = 0;
        self.efficiency_scale = 1.0;
        self.efficiency_hold_epochs = 0;
        self.repair_packet_rate = 0.0;
        self.repair_loss_rate = 0.0;
        self.effective_goodput_bps = 0;
        self.consecutive_losses = 0;
        self.burst_hold_packets = 0;
        self.burst_stride = MIN_INTERLEAVE_STRIDE;
    }

    pub(super) fn target_redundancy(&self) -> f32 {
        self.target_redundancy_for(false)
    }

    fn raw_target(&self, interactive: bool) -> f32 {
        if self.mode == FecMode::Fixed {
            return self.fixed_redundancy.min(self.max_redundancy);
        }
        let (floor, mult) = if interactive {
            (INTERACTIVE_LOSS_FLOOR, 1.6)
        } else {
            (0.02, 1.25)
        };
        if self.loss_ewma < floor {
            0.0
        } else {
            (self.loss_ewma * mult).min(self.max_redundancy)
        }
    }

    pub(super) fn target_redundancy_for(&self, is_interactive: bool) -> f32 {
        let raw = self.raw_target(is_interactive);
        if self.mode == FecMode::Fixed || raw == 0.0 {
            return raw;
        }
        if self.policer_scale <= 0.0 || (!is_interactive && self.adaptive.no_delivery) {
            return 0.0;
        }
        let scale = if is_interactive {
            self.policer_scale.max(0.5)
        } else {
            self.policer_scale * self.efficiency_scale * self.feedback_scale()
        };
        (raw * self.rtt_brake() * scale).min(self.max_redundancy)
    }
}

/// Maximum consecutive bulk data packets before a queued bulk FEC_REPAIR is forced out.
const BULK_REPAIR_SKIP_LIMIT: u8 = 2;

/// Interleaving parameters for one repair block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Interleave {
    pub(super) stride: u8,
    pub(super) v3: bool,
}

impl Interleave {
    fn stride(self) -> u64 {
        if self.v3 {
            u64::from(
                self.stride
                    .clamp(MIN_INTERLEAVE_STRIDE, MAX_INTERLEAVE_STRIDE),
            )
        } else {
            2
        }
    }
}

/// Encode an interleaving marker into the spare high bits of `seed`.
fn interleaved_seed(base_seed: u16, stride: u8, v3: bool) -> u16 {
    let seed = (base_seed & 0x7f) | SEED_INTERLEAVE_FLAG;
    if v3 {
        let code = u16::from(stride.clamp(MIN_INTERLEAVE_STRIDE, MAX_INTERLEAVE_STRIDE) - 2);
        seed | SEED_V3_FLAG | (code << SEED_STRIDE_SHIFT)
    } else {
        seed
    }
}

/// Decode the interleaving stride from a repair frame seed.
fn repair_stride(seed: u16) -> u64 {
    if (seed & SEED_INTERLEAVE_FLAG) == 0 {
        return 1;
    }
    if (seed & SEED_V3_FLAG) != 0 {
        let code = (seed & SEED_STRIDE_MASK) >> SEED_STRIDE_SHIFT;
        2 + u64::from(code.min(2))
    } else {
        2
    }
}

/// Sliding-window GF(256) Cauchy encoder.
#[derive(Debug)]
pub(super) struct FecEncoder {
    base_window_size: usize,
    tail_repair: bool,
    harq: bool,
    window: VecDeque<SourceSymbol>,
    next_source_id: u64,
    repair_seed: u16,
    interleave_lane: u64,
    burst_interleave_repairs: u64,
    /// Interactive and HARQ repairs: emitted before bulk data.
    urgent_repairs: VecDeque<FecRepair>,
    /// Proactive bulk repairs: emitted after bulk data with a bounded skip budget.
    bulk_repairs: VecDeque<FecRepair>,
    bulk_repair_skipped: u8,
    debt: f32,
    unprotected_tail_count: u8,
    harq_last_feedback_base: Option<u64>,
    harq_last_missing_mask: u32,
    acked_or_recovered: BTreeSet<u64>,
    dropped_oversized_repairs: u64,
    last_was_interactive: bool,
    max_frame_space: usize,
    max_symbol_encoded_len: usize,
}

impl FecEncoder {
    pub(super) fn new(cfg: &FecConfig) -> Self {
        let default_frame_space = u16::MAX as usize;
        Self {
            base_window_size: cfg.window_size.clamp(2, MAX_WINDOW_LEN) as usize,
            tail_repair: cfg.tail_repair,
            harq: cfg.harq,
            window: VecDeque::new(),
            next_source_id: 0,
            repair_seed: 0,
            interleave_lane: 0,
            burst_interleave_repairs: 0,
            urgent_repairs: VecDeque::new(),
            bulk_repairs: VecDeque::new(),
            bulk_repair_skipped: 0,
            debt: 0.0,
            unprotected_tail_count: 0,
            harq_last_feedback_base: None,
            harq_last_missing_mask: 0,
            acked_or_recovered: BTreeSet::new(),
            dropped_oversized_repairs: 0,
            last_was_interactive: false,
            max_frame_space: default_frame_space,
            max_symbol_encoded_len: max_repair_data_len(default_frame_space),
        }
    }

    /// Update the encoder's frame-space budget for the current path MTU.
    ///
    /// When the budget shrinks, queued repairs that no longer fit and source
    /// window symbols that can no longer be covered by an in-budget repair are
    /// pruned proactively. They are not counted as oversized repair drops because
    /// they were valid when generated; this keeps `dropped_oversized_repairs`
    /// reserved for genuine invariant violations.
    pub(super) fn set_frame_space(&mut self, max_frame_space: usize) {
        let max_symbol_encoded_len = max_repair_data_len(max_frame_space);
        if max_symbol_encoded_len < self.max_symbol_encoded_len {
            self.urgent_repairs
                .retain(|r| r.encoded_size() <= max_frame_space);
            self.bulk_repairs
                .retain(|r| r.encoded_size() <= max_frame_space);
            if let Some(last_oversized) = self
                .window
                .iter()
                .rposition(|s| s.encoded.len() > max_symbol_encoded_len)
            {
                for _ in 0..=last_oversized {
                    self.window.pop_front();
                }
                if self.window.is_empty() {
                    self.debt = 0.0;
                    self.unprotected_tail_count = 0;
                }
            }
        }
        self.max_frame_space = max_frame_space;
        self.max_symbol_encoded_len = max_symbol_encoded_len;
    }

    #[cfg(test)]
    pub(super) fn max_frame_space(&self) -> usize {
        self.max_frame_space
    }

    pub(super) fn next_source_id(&self) -> u64 {
        self.next_source_id
    }

    fn pending_repair_len(&self) -> usize {
        self.urgent_repairs.len() + self.bulk_repairs.len()
    }

    #[cfg(test)]
    pub(super) fn has_pending_repair(&self) -> bool {
        self.pending_repair_len() > 0
    }

    pub(super) fn peek_repair_encoded_size(&self) -> Option<usize> {
        self.urgent_repairs
            .front()
            .or_else(|| self.bulk_repairs.front())
            .map(FecRepair::encoded_size)
    }

    pub(super) fn peek_urgent_repair_encoded_size(&self) -> Option<usize> {
        self.urgent_repairs.front().map(FecRepair::encoded_size)
    }

    pub(super) fn peek_bulk_repair_encoded_size(&self) -> Option<usize> {
        self.bulk_repairs.front().map(FecRepair::encoded_size)
    }

    #[cfg(test)]
    pub(super) fn pop_repair(&mut self) -> Option<FecRepair> {
        self.urgent_repairs.pop_front().or_else(|| {
            let repair = self.bulk_repairs.pop_front();
            if repair.is_some() {
                self.bulk_repair_skipped = 0;
            }
            repair
        })
    }

    pub(super) fn pop_urgent_repair(&mut self) -> Option<FecRepair> {
        self.urgent_repairs.pop_front()
    }

    pub(super) fn pop_bulk_repair(&mut self) -> Option<FecRepair> {
        let repair = self.bulk_repairs.pop_front();
        if repair.is_some() {
            self.bulk_repair_skipped = 0;
        }
        repair
    }

    /// Whether a queued bulk repair should go out before the next bulk data packet.
    /// Bulk repairs yield to interactive data, but are forced out after at least
    /// `BULK_REPAIR_SKIP_LIMIT` intervening bulk packets.
    pub(super) fn bulk_repair_due(&self, has_bulk_data: bool) -> bool {
        if self.bulk_repairs.is_empty() {
            return false;
        }
        !has_bulk_data || self.bulk_repair_skipped >= BULK_REPAIR_SKIP_LIMIT
    }

    pub(super) fn note_bulk_data_packet_sent(&mut self) {
        if !self.bulk_repairs.is_empty() {
            self.bulk_repair_skipped = self.bulk_repair_skipped.saturating_add(1);
        }
    }

    fn enqueue_repair(&mut self, repair: FecRepair, urgent: bool) -> bool {
        if self.pending_repair_len() >= MAX_PENDING_REPAIRS {
            return false;
        }
        if urgent {
            self.urgent_repairs.push_back(repair);
        } else {
            self.bulk_repairs.push_back(repair);
        }
        true
    }

    pub(super) fn drop_oversized_repairs(&mut self, max_frame_space: usize) {
        let before = self.pending_repair_len();
        self.urgent_repairs
            .retain(|r| r.encoded_size() <= max_frame_space);
        self.bulk_repairs
            .retain(|r| r.encoded_size() <= max_frame_space);
        self.dropped_oversized_repairs += (before - self.pending_repair_len()) as u64;
    }

    pub(super) fn is_confirmed_recovered(&self, sid: u64) -> bool {
        self.acked_or_recovered.contains(&sid)
    }

    #[cfg(test)]
    pub(super) fn push_source(
        &mut self,
        id: u64,
        raw: &[u8],
        redundancy: f32,
        is_interactive: bool,
        use_interleave: bool,
    ) {
        let interleave = use_interleave.then_some(Interleave {
            stride: 2,
            v3: false,
        });
        self.push_source_with_interleave(id, raw, redundancy, is_interactive, interleave, false);
    }

    pub(super) fn push_source_with_interleave(
        &mut self,
        id: u64,
        raw: &[u8],
        redundancy: f32,
        is_interactive: bool,
        interleave: Option<Interleave>,
        v3_enabled: bool,
    ) {
        if raw.len() > u16::MAX as usize {
            if id >= self.next_source_id {
                self.next_source_id = id + 1;
            }
            return;
        }
        if id >= self.next_source_id {
            self.next_source_id = id + 1;
        }
        self.last_was_interactive = is_interactive;
        if raw.len().saturating_add(LEN_PREFIX) > self.max_symbol_encoded_len {
            // The packet is too large to be covered by a repair frame within the
            // current MTU budget. Drop older window entries too so subsequent
            // repairs stay contiguous and never reference this skipped symbol.
            self.window.clear();
            self.debt = 0.0;
            self.unprotected_tail_count = 0;
            return;
        }
        self.window.push_back(SourceSymbol {
            id,
            encoded: wrap_source(raw),
        });
        let interleave = interleave.filter(|_| !is_interactive);
        let active_window = if let Some(interleave) = interleave {
            if interleave.v3 {
                MAX_WINDOW_LEN as usize
            } else {
                V2_MAX_WINDOW_LEN as usize
            }
        } else if v3_enabled {
            self.base_window_size
        } else {
            self.base_window_size.min(V2_MAX_WINDOW_LEN as usize)
        };
        while self.window.len() > active_window {
            self.window.pop_front();
        }
        self.unprotected_tail_count = self.unprotected_tail_count.saturating_add(1);
        self.debt += redundancy.max(0.0);
        let span = if is_interactive {
            self.window.len().min(INTERACTIVE_WINDOW_SPAN)
        } else {
            self.window.len()
        };
        while self.debt >= 1.0 && self.pending_repair_len() < MAX_PENDING_REPAIRS {
            self.debt -= 1.0;
            let repair = if let Some(interleave) = interleave
                && self.window.len() >= interleave.stride() as usize * 2
            {
                let stride = interleave.stride();
                let lane = self.interleave_lane % stride;
                self.interleave_lane = (lane + 1) % stride;
                self.build_interleaved_repair(lane as u8, interleave)
                    .or_else(|| self.build_repair_over_tail(span))
            } else {
                self.build_repair_over_tail(span)
            };
            if let Some(repair) = repair {
                let urgent = is_interactive;
                if !self.enqueue_repair(repair, urgent) {
                    self.debt += 1.0;
                    break;
                }
                self.unprotected_tail_count = 0;
            }
        }
    }

    #[cfg(test)]
    fn build_interleaved_repair_for_lane(&mut self, lane: u64) -> Option<FecRepair> {
        self.build_interleaved_repair(
            (lane & 1) as u8,
            Interleave {
                stride: 2,
                v3: false,
            },
        )
    }

    fn build_interleaved_repair(&mut self, lane: u8, interleave: Interleave) -> Option<FecRepair> {
        let stride = interleave.stride();
        let lane = u64::from(lane) % stride;
        let max_window = if interleave.v3 {
            MAX_WINDOW_LEN
        } else {
            V2_MAX_WINDOW_LEN
        };
        let mut indices: Vec<usize> = self
            .window
            .iter()
            .enumerate()
            .filter_map(|(i, s)| ((s.id % stride) == lane).then_some(i))
            .collect();
        if indices.len() < 2 {
            return None;
        }
        let last_id = self.window.get(*indices.last()?)?.id;
        while indices.len() > 2 {
            let first_id = self.window.get(indices[0])?.id;
            let span = (last_id.saturating_sub(first_id) / stride).saturating_add(1);
            if span <= u64::from(max_window) {
                break;
            }
            indices.remove(0);
        }
        let base_id = self.window.get(indices[0])?.id;
        let window_len = ((last_id.saturating_sub(base_id) / stride).saturating_add(1)) as u8;
        if window_len == 0 || window_len > max_window {
            return None;
        }
        let max_len = indices
            .iter()
            .filter_map(|&i| self.window.get(i).map(|s| s.encoded.len()))
            .max()?;
        let seed = interleaved_seed(self.repair_seed, interleave.stride, interleave.v3);
        self.repair_seed = self.repair_seed.wrapping_add(1) & 0x7f;

        let mut acc = vec![0u8; max_len];
        for &i in &indices {
            if let Some(sym) = self.window.get(i) {
                let c = gf256::coeff(seed, sym.id);
                gf256::mul_add_slice(&mut acc, &sym.encoded, c);
            }
        }
        self.burst_interleave_repairs = self.burst_interleave_repairs.saturating_add(1);

        Some(FecRepair {
            base_id,
            window_len,
            seed,
            data: Bytes::from(acc),
        })
    }

    pub(super) fn maybe_enqueue_tail_repair(
        &mut self,
        mode: FecMode,
        fixed_redundancy: f32,
        loss_rate: f32,
    ) {
        if !self.tail_repair || self.unprotected_tail_count == 0 || self.pending_repair_len() > 0 {
            return;
        }
        let urgent = self.last_was_interactive;
        let threshold = if urgent { INTERACTIVE_LOSS_FLOOR } else { 0.03 };
        let active = match mode {
            FecMode::Fixed => fixed_redundancy > 0.0,
            FecMode::Adaptive => loss_rate >= threshold,
        };
        if !active {
            return;
        }
        let span = self.window.len().min(TAIL_REPAIR_SPAN);
        if let Some(repair) = self.build_repair_over_tail(span) {
            self.enqueue_repair(repair, urgent);
            self.unprotected_tail_count = 0;
        }
    }

    fn build_repair_over_tail(&mut self, count: usize) -> Option<FecRepair> {
        let len = self.window.len();
        if len == 0 || count == 0 {
            return None;
        }
        let start = len.saturating_sub(count);
        let first = self.window.get(start)?;
        let last = self.window.back()?;
        let window_span = last.id.saturating_sub(first.id).saturating_add(1);
        if window_span == 0 || window_span > MAX_WINDOW_LEN as u64 {
            // Fall back to contiguous suffix ending at `last`.
            let mut safe_start = len - 1;
            while safe_start > start {
                let cand = self.window.get(safe_start - 1).unwrap();
                if last.id.saturating_sub(cand.id) >= MAX_WINDOW_LEN as u64 {
                    break;
                }
                safe_start -= 1;
            }
            return self.build_repair_from_range(safe_start, len);
        }
        self.build_repair_from_range(start, len)
    }

    fn build_repair_from_range(&mut self, start: usize, end: usize) -> Option<FecRepair> {
        let base_id = self.window.get(start)?.id;
        let last_id = self.window.get(end - 1)?.id;
        let window_len = last_id.saturating_sub(base_id).saturating_add(1) as u8;
        let max_len = self
            .window
            .range(start..end)
            .map(|s| s.encoded.len())
            .max()?;
        let seed = self.repair_seed;
        self.repair_seed = self.repair_seed.wrapping_add(1) & 0x7f;

        let mut acc = vec![0u8; max_len];
        for sym in self.window.range(start..end) {
            let c = gf256::coeff(seed, sym.id);
            gf256::mul_add_slice(&mut acc, &sym.encoded, c);
        }

        Some(FecRepair {
            base_id,
            window_len,
            seed,
            data: Bytes::from(acc),
        })
    }

    /// Process peer HARQ feedback.
    ///
    /// Retires acknowledged source symbols, returns `(recovered_ids, burst_detected)`
    /// for stream retransmission cancellation and burst-loss detection, and enqueues
    /// incremental repair symbols for missing symbols still present in the TX window.
    pub(super) fn on_feedback(
        &mut self,
        fb: FecFeedback,
        v2_active: bool,
        use_interleave: bool,
        stride: u8,
        v3_active: bool,
    ) -> (Vec<u64>, bool) {
        while self.window.front().is_some_and(|s| s.id < fb.cumulative_id) {
            self.window.pop_front();
        }
        self.acked_or_recovered
            .retain(|&id| id + 64 >= fb.cumulative_id);

        let mut recovered = Vec::new();
        for bit in 0..32u32 {
            if (fb.recovered_mask & (1u32 << bit)) != 0 {
                let id = fb.cumulative_id + u64::from(bit);
                if self.acked_or_recovered.insert(id) {
                    recovered.push(id);
                }
            }
        }

        let burst_detected = max_contiguous_ones(fb.missing_mask) >= BURST_TRIGGER_CONSECUTIVE;
        if self.harq && fb.missing_mask != 0 {
            let already_sent_same = self.harq_last_feedback_base == Some(fb.cumulative_id)
                && self.harq_last_missing_mask == fb.missing_mask;
            if !already_sent_same {
                self.harq_last_feedback_base = Some(fb.cumulative_id);
                self.harq_last_missing_mask = fb.missing_mask;
                let interleave_harq = v2_active && (use_interleave || burst_detected);
                let effective_stride = if interleave_harq {
                    if v3_active {
                        stride.clamp(MIN_INTERLEAVE_STRIDE, MAX_INTERLEAVE_STRIDE)
                    } else {
                        2
                    }
                } else {
                    1
                };
                let mut missing_in_window = 0usize;
                let mut missing_lanes = BTreeSet::new();
                for bit in 0..32u32 {
                    if (fb.missing_mask & (1u32 << bit)) != 0 {
                        let id = fb.cumulative_id + u64::from(bit);
                        if self.window.iter().any(|s| s.id == id) {
                            missing_in_window += 1;
                            missing_lanes.insert((id % u64::from(effective_stride)) as u8);
                        }
                    }
                }
                let to_send = missing_in_window.min(MAX_HARQ_REPAIRS_PER_FEEDBACK);
                let lanes: Vec<u8> = missing_lanes.into_iter().collect();
                for i in 0..to_send {
                    if self.pending_repair_len() >= MAX_PENDING_REPAIRS {
                        break;
                    }
                    let repair = if interleave_harq && !lanes.is_empty() {
                        let lane = lanes[i % lanes.len()];
                        self.build_interleaved_repair(
                            lane,
                            Interleave {
                                stride: effective_stride,
                                v3: v3_active,
                            },
                        )
                        .or_else(|| self.build_repair_over_tail(self.window.len()))
                    } else {
                        self.build_repair_over_tail(self.window.len())
                    };
                    if let Some(repair) = repair {
                        // HARQ repairs are targeted recovery and stay in the urgent lane.
                        self.enqueue_repair(repair, true);
                    }
                }
            }
        }

        (recovered, burst_detected)
    }
}

#[derive(Debug)]
struct LinearEquation {
    /// Sorted list of `(source_id, coeff)` for unknowns with non-zero coefficient.
    coeffs: Vec<(u64, u8)>,
    rhs: Vec<u8>,
}

impl LinearEquation {
    fn substitute(&mut self, id: u64, encoded: &[u8]) {
        if let Ok(pos) = self.coeffs.binary_search_by_key(&id, |&(k, _)| k) {
            let (_, c) = self.coeffs.remove(pos);
            if encoded.len() > self.rhs.len() {
                self.rhs.resize(encoded.len(), 0);
            }
            gf256::mul_add_slice(&mut self.rhs, encoded, c);
        }
    }

    fn eliminate_with(&mut self, pivot_id: u64, pivot_coeffs: &[(u64, u8)], pivot_rhs: &[u8]) {
        let Ok(pos) = self.coeffs.binary_search_by_key(&pivot_id, |&(k, _)| k) else {
            return;
        };
        let factor = self.coeffs[pos].1;
        if factor == 0 {
            self.coeffs.remove(pos);
            return;
        }
        if pivot_rhs.len() > self.rhs.len() {
            self.rhs.resize(pivot_rhs.len(), 0);
        }
        gf256::mul_add_slice(&mut self.rhs, pivot_rhs, factor);

        // Merge sorted coeff vectors: self = self ^ (factor * pivot).
        let mut merged = Vec::with_capacity(self.coeffs.len() + pivot_coeffs.len());
        let mut i = 0;
        let mut j = 0;
        while i < self.coeffs.len() && j < pivot_coeffs.len() {
            let (ki, vi) = self.coeffs[i];
            let (kj, vj) = pivot_coeffs[j];
            if ki < kj {
                merged.push((ki, vi));
                i += 1;
            } else if ki > kj {
                let nv = gf256::mul(vj, factor);
                if nv != 0 {
                    merged.push((kj, nv));
                }
                j += 1;
            } else {
                let nv = vi ^ gf256::mul(vj, factor);
                if nv != 0 {
                    merged.push((ki, nv));
                }
                i += 1;
                j += 1;
            }
        }
        merged.extend_from_slice(&self.coeffs[i..]);
        for &(kj, vj) in &pivot_coeffs[j..] {
            let nv = gf256::mul(vj, factor);
            if nv != 0 {
                merged.push((kj, nv));
            }
        }
        self.coeffs = merged;
    }
}

/// Sliding-window GF(256) Gaussian-elimination decoder with late-duplicate suppression.
#[derive(Debug)]
pub(super) struct FecDecoder {
    window_size: usize,
    cumulative_id: u64,
    residual_sources: u64,
    recovered_stream_sources: u64,
    timely_stream_sources: u64,
    useful_stream_bytes: u64,
    max_seen_id: Option<u64>,
    received: BTreeMap<u64, Vec<u8>>,
    delivered_ids: BTreeSet<u64>,
    recently_recovered: BTreeSet<u64>,
    equations: Vec<LinearEquation>,
    feedback_dirty: bool,
    recovered_packets: u64,
    suppressed_duplicates: u64,
}

impl FecDecoder {
    pub(super) fn new(cfg: &FecConfig) -> Self {
        Self {
            window_size: cfg.window_size.clamp(2, MAX_WINDOW_LEN) as usize,
            cumulative_id: 0,
            residual_sources: 0,
            recovered_stream_sources: 0,
            timely_stream_sources: 0,
            useful_stream_bytes: 0,
            max_seen_id: None,
            received: BTreeMap::new(),
            delivered_ids: BTreeSet::new(),
            recently_recovered: BTreeSet::new(),
            equations: Vec::new(),
            feedback_dirty: false,
            recovered_packets: 0,
            suppressed_duplicates: 0,
        }
    }

    pub(super) fn has_pending_feedback(&self) -> bool {
        self.feedback_dirty
    }

    /// Record a physically received source packet.
    ///
    /// Returns `(already_delivered, newly_recovered)`. When `already_delivered` is `true`,
    /// the caller must skip delivering the frames after `FEC_SRC` to avoid duplicate
    /// datagram delivery.
    pub(super) fn on_source_received(&mut self, id: u64, raw: Bytes) -> (bool, Vec<(u64, Bytes)>) {
        if id < self.cumulative_id || self.delivered_ids.contains(&id) {
            self.suppressed_duplicates += 1;
            return (true, Vec::new());
        }
        let encoded = wrap_source(&raw);
        self.max_seen_id = Some(self.max_seen_id.map_or(id, |m| m.max(id)));
        self.delivered_ids.insert(id);
        self.received.insert(id, encoded.clone());

        for eq in &mut self.equations {
            eq.substitute(id, &encoded);
        }
        self.equations.retain(|eq| !eq.coeffs.is_empty());

        let recovered = self.solve();
        let had_gap = self.max_seen_id.is_some_and(|m| m > self.cumulative_id);
        self.advance_and_prune();
        if had_gap || !recovered.is_empty() {
            self.feedback_dirty = true;
        }
        (false, recovered)
    }

    /// Feed a `FEC_REPAIR` frame into the Gaussian-elimination solver and return any
    /// source payloads recovered immediately.
    pub(super) fn on_repair_received(&mut self, repair: FecRepair) -> Vec<(u64, Bytes)> {
        if repair.window_len == 0 || repair.window_len > MAX_WINDOW_LEN {
            return Vec::new();
        }
        let stride = repair_stride(repair.seed);
        let last_id = repair
            .base_id
            .saturating_add(u64::from(repair.window_len - 1).saturating_mul(stride));
        if last_id < self.cumulative_id {
            return Vec::new();
        }

        let mut coeffs = Vec::new();
        let mut rhs = repair.data.to_vec();
        for step in 0..u64::from(repair.window_len) {
            let id = repair.base_id.saturating_add(step.saturating_mul(stride));
            let c = gf256::coeff(repair.seed, id);
            if let Some(known) = self.received.get(&id) {
                if known.len() > rhs.len() {
                    rhs.resize(known.len(), 0);
                }
                gf256::mul_add_slice(&mut rhs, known, c);
            } else if id < self.cumulative_id {
                // Already evicted from the window; cannot eliminate accurately.
                return Vec::new();
            } else {
                coeffs.push((id, c));
            }
        }
        if coeffs.is_empty() {
            return Vec::new();
        }

        let eq_end = last_id;
        self.max_seen_id = Some(self.max_seen_id.map_or(eq_end, |m| m.max(eq_end)));
        let max_equations = self.window_size.max(MAX_WINDOW_LEN as usize);
        if self.equations.len() >= max_equations {
            self.equations.remove(0);
        }
        self.equations.push(LinearEquation { coeffs, rhs });

        let recovered = self.solve();
        self.advance_and_prune();
        if !recovered.is_empty() {
            self.feedback_dirty = true;
        }
        recovered
    }

    fn solve(&mut self) -> Vec<(u64, Bytes)> {
        let mut recovered = Vec::new();
        loop {
            // Find any equation reduced to a single unknown.
            let single_pos = self.equations.iter().position(|eq| eq.coeffs.len() == 1);
            if let Some(idx) = single_pos {
                let mut eq = self.equations.swap_remove(idx);
                let (id, coeff) = eq.coeffs[0];
                gf256::scale_slice(&mut eq.rhs, gf256::inv(coeff));

                for other in &mut self.equations {
                    other.substitute(id, &eq.rhs);
                }
                self.equations.retain(|e| !e.coeffs.is_empty());

                if !self.delivered_ids.contains(&id) && id >= self.cumulative_id {
                    if let Some(raw) = unwrap_source(&eq.rhs) {
                        self.delivered_ids.insert(id);
                        self.recently_recovered.insert(id);
                        self.received.insert(id, eq.rhs);
                        self.recovered_packets += 1;
                        recovered.push((id, raw));
                    }
                }
                continue;
            }

            // Full Gaussian elimination step on remaining equations (typically m <= 4).
            if self.equations.len() < 2 {
                break;
            }
            // Work in row-echelon order by smallest leading unknown ID.
            self.equations.sort_unstable_by_key(|eq| eq.coeffs[0].0);
            let mut reduced_any = false;
            let len = self.equations.len();
            for p in 0..len {
                if self.equations[p].coeffs.is_empty() {
                    continue;
                }
                let (pivot_id, pivot_coeff) = self.equations[p].coeffs[0];
                if pivot_coeff != 1 {
                    let inv_c = gf256::inv(pivot_coeff);
                    for (_, c) in &mut self.equations[p].coeffs {
                        *c = gf256::mul(*c, inv_c);
                    }
                    gf256::scale_slice(&mut self.equations[p].rhs, inv_c);
                }
                let pivot_coeffs = self.equations[p].coeffs.clone();
                let pivot_rhs = self.equations[p].rhs.clone();
                for r in 0..len {
                    if r == p || self.equations[r].coeffs.is_empty() {
                        continue;
                    }
                    if self.equations[r]
                        .coeffs
                        .binary_search_by_key(&pivot_id, |&(k, _)| k)
                        .is_ok()
                    {
                        self.equations[r].eliminate_with(pivot_id, &pivot_coeffs, &pivot_rhs);
                        reduced_any = true;
                    }
                }
            }
            self.equations.retain(|e| !e.coeffs.is_empty());
            if !reduced_any || !self.equations.iter().any(|eq| eq.coeffs.len() == 1) {
                break;
            }
        }
        recovered
    }

    fn delivery(&self) -> FecDelivery {
        FecDelivery {
            finalized_sources: self.cumulative_id,
            residual_sources: self.residual_sources,
            recovered_stream_sources: self.recovered_stream_sources,
            timely_stream_sources: self.timely_stream_sources,
        }
    }

    pub(super) fn record_stream_recovery(&mut self, useful_bytes: u64) {
        self.recovered_stream_sources += 1;
        self.timely_stream_sources += u64::from(useful_bytes > 0);
        self.useful_stream_bytes = self.useful_stream_bytes.saturating_add(useful_bytes);
    }

    fn advance_and_prune(&mut self) {
        let span = self.window_size.max(MAX_WINDOW_LEN as usize);
        if let Some(max_seen) = self.max_seen_id {
            let floor = max_seen.saturating_sub((span * 3) as u64);
            if self.cumulative_id < floor {
                // Only holes that have left the decoder count as residual loss.
                // Scan retained IDs, never the (possibly very large) gap itself.
                let delivered = self.delivered_ids.range(self.cumulative_id..floor).count() as u64;
                self.residual_sources += floor - self.cumulative_id - delivered;
                self.cumulative_id = floor;
            }
        }
        while self.delivered_ids.contains(&self.cumulative_id) {
            self.cumulative_id += 1;
        }
        if let Some(max_seen) = self.max_seen_id {
            let recv_floor = max_seen.saturating_sub((span * 2) as u64);
            self.received.retain(|&id, _| id >= recv_floor);
            let deliv_floor = max_seen.saturating_sub((span * 4) as u64);
            self.delivered_ids.retain(|&id| id >= deliv_floor);
            self.recently_recovered.retain(|&id| id >= deliv_floor);
            self.equations
                .retain(|eq| eq.coeffs.iter().all(|&(id, _)| id >= recv_floor));
        }
    }

    /// Build and clear the next `FEC_FEEDBACK` frame if dirty.
    pub(super) fn take_feedback(&mut self) -> Option<FecFeedback> {
        if !self.feedback_dirty {
            return None;
        }
        self.feedback_dirty = false;
        let max_seen = self.max_seen_id?;
        // Pull `base` back when `advance_and_prune` already moved `cumulative_id` past a
        // freshly FEC-recovered packet, while preserving a wide forward bit window for
        // active missing gaps. Wider 32-symbol windows reserve more bits for missing gaps.
        let max_pullback = if self.window_size >= MAX_WINDOW_LEN as usize {
            8
        } else {
            16
        };
        let min_base = self.cumulative_id.saturating_sub(max_pullback);
        let base = self
            .recently_recovered
            .iter()
            .copied()
            .find(|&id| id >= min_base)
            .map_or(self.cumulative_id, |first_rec| {
                self.cumulative_id.min(first_rec)
            });
        let mut recovered_mask = 0u32;
        let mut missing_mask = 0u32;
        for bit in 0..32u32 {
            let id = base + u64::from(bit);
            if self.recently_recovered.contains(&id) {
                recovered_mask |= 1u32 << bit;
            }
            if id >= self.cumulative_id && id < max_seen && !self.delivered_ids.contains(&id) {
                missing_mask |= 1u32 << bit;
            }
        }
        let reported_end = base.saturating_add(32);
        self.recently_recovered.retain(|&id| id >= reported_end);
        // Only re-arm immediately if another recovered ID still fits within the
        // reportable 32-bit window starting at `cumulative_id`. IDs further ahead
        // will be reported once `cumulative_id` advances, avoiding a tight
        // non-ack-eliciting `FEC_FEEDBACK` spin loop.
        let next_reportable_end = self.cumulative_id.saturating_add(32);
        if self
            .recently_recovered
            .iter()
            .any(|&id| id < next_reportable_end)
        {
            self.feedback_dirty = true;
        }
        Some(FecFeedback {
            cumulative_id: base,
            recovered_mask,
            missing_mask,
        })
    }
}

/// Per-connection 1-RTT FEC + HARQ coordinator.
#[derive(Debug)]
pub(super) struct FecState {
    rx_enabled: bool,
    is_client: bool,
    peer_enabled: bool,
    peer_v2: bool,
    peer_v3: bool,
    tx_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    tx_v2_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    tx_v3_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    mode: FecMode,
    fixed_redundancy: f32,
    harq: bool,
    harq_cancelled_streams: u64,
    suppressed_congestion_events: u64,
    telemetry_announced: bool,
    v3_announce_sent: bool,
    last_telemetry_sent: Option<Instant>,
    last_telemetry_recovered: u64,
    last_telemetry_suppressed: u64,
    last_delivery_sent: Option<(Instant, FecDelivery)>,
    peer_delivery: Option<FecDelivery>,
    peer_recovered_packets: u64,
    peer_suppressed_duplicates: u64,
    pub(super) controller: FecController,
    pub(super) encoder: FecEncoder,
    pub(super) decoder: FecDecoder,
}

impl FecState {
    pub(super) fn new(config: Option<&FecConfig>, is_client: bool) -> Self {
        let cfg = config
            .filter(|c| c.enabled)
            .map(FecConfig::normalized)
            .unwrap_or_default();
        let rx_enabled = cfg.enabled;
        Self {
            rx_enabled,
            is_client,
            peer_enabled: false,
            peer_v2: false,
            peer_v3: false,
            tx_gate: cfg.tx_gate.clone(),
            tx_v2_gate: cfg.tx_v2_gate.clone(),
            tx_v3_gate: cfg.tx_v3_gate.clone(),
            mode: cfg.mode,
            fixed_redundancy: cfg.fixed_redundancy,
            harq: cfg.harq,
            harq_cancelled_streams: 0,
            suppressed_congestion_events: 0,
            telemetry_announced: false,
            v3_announce_sent: false,
            last_telemetry_sent: None,
            last_telemetry_recovered: 0,
            last_telemetry_suppressed: 0,
            last_delivery_sent: None,
            peer_delivery: None,
            peer_recovered_packets: 0,
            peer_suppressed_duplicates: 0,
            controller: FecController::new(&cfg),
            encoder: FecEncoder::new(&cfg),
            decoder: FecDecoder::new(&cfg),
        }
    }

    #[inline]
    pub(super) fn rx_enabled(&self) -> bool {
        self.rx_enabled
    }

    #[inline]
    pub(super) fn tx_active(&self) -> bool {
        if !self.rx_enabled {
            return false;
        }
        if self.is_client {
            self.tx_gate.as_ref().is_some_and(|g| g.load(Relaxed))
        } else {
            self.peer_enabled
        }
    }

    #[inline]
    pub(super) fn v2_active(&self) -> bool {
        if !self.tx_active() {
            return false;
        }
        if self.is_client {
            self.tx_v2_gate.as_ref().is_none_or(|g| g.load(Relaxed))
        } else {
            self.peer_v2
        }
    }

    #[inline]
    pub(super) fn v3_active(&self) -> bool {
        if !self.v2_active() {
            return false;
        }
        if self.is_client {
            self.tx_v3_gate.as_ref().is_some_and(|g| g.load(Relaxed))
        } else {
            self.peer_v3
        }
    }

    #[inline]
    pub(super) fn harq_enabled(&self) -> bool {
        self.harq && self.tx_active()
    }

    pub(super) fn on_peer_fec_seen(&mut self) {
        if self.rx_enabled {
            self.peer_enabled = true;
        }
    }

    pub(super) fn on_peer_v2_seen(&mut self) {
        if self.rx_enabled {
            self.peer_enabled = true;
            self.peer_v2 = true;
        }
    }

    pub(super) fn on_peer_v3_seen(&mut self) {
        self.on_peer_v2_seen();
        if self.rx_enabled {
            self.peer_v3 = true;
        }
    }

    fn should_send_telemetry(&self, now: Instant) -> bool {
        if !self.v2_active() {
            return false;
        }
        if self.is_client && !self.telemetry_announced {
            return true;
        }
        let changed = self.decoder.recovered_packets != self.last_telemetry_recovered
            || self.decoder.suppressed_duplicates != self.last_telemetry_suppressed;
        if !changed {
            return false;
        }
        self.last_telemetry_sent
            .is_none_or(|t| now.saturating_duration_since(t) >= TELEMETRY_MIN_INTERVAL)
    }

    pub(super) fn can_send_telemetry(&self, now: Instant, max_size: usize) -> bool {
        max_size >= FecTelemetry::SIZE_BOUND && self.should_send_telemetry(now)
    }

    pub(super) fn take_telemetry(&mut self, now: Instant) -> Option<FecTelemetry> {
        if !self.should_send_telemetry(now) {
            return None;
        }
        self.telemetry_announced = true;
        self.last_telemetry_sent = Some(now);
        self.last_telemetry_recovered = self.decoder.recovered_packets;
        self.last_telemetry_suppressed = self.decoder.suppressed_duplicates;
        Some(FecTelemetry {
            recovered_packets: self.decoder.recovered_packets,
            suppressed_duplicates: self.decoder.suppressed_duplicates,
        })
    }

    pub(super) fn on_telemetry_received(&mut self, t: FecTelemetry) {
        self.on_peer_v2_seen();
        self.peer_recovered_packets = self.peer_recovered_packets.max(t.recovered_packets);
        self.peer_suppressed_duplicates =
            self.peer_suppressed_duplicates.max(t.suppressed_duplicates);
    }

    /// Piggyback delivery even on loss-free links where v2 counters never change.
    pub(super) fn take_delivery(&mut self, now: Instant) -> Option<FecDelivery> {
        if !self.is_client || !self.v3_active() {
            return None;
        }
        let current = self.decoder.delivery();
        if current == FecDelivery::default()
            || self.last_delivery_sent.is_some_and(|(sent, previous)| {
                previous == current || now.saturating_duration_since(sent) < TELEMETRY_MIN_INTERVAL
            })
        {
            return None;
        }
        self.last_delivery_sent = Some((now, current));
        Some(current)
    }

    pub(super) fn expire_delivery(&mut self, now: Instant) {
        self.controller.adaptive.expire(now);
    }

    pub(super) fn on_delivery_received(&mut self, now: Instant, report: FecDelivery) {
        // Ignore reordered reports and impossible increments, including a
        // numerator growing faster than its denominator between samples.
        let prev = self.peer_delivery.unwrap_or_default();
        let sent = self.encoder.next_source_id();
        if report == prev
            || report.finalized_sources > sent
            || report.recovered_stream_sources > sent.saturating_sub(report.residual_sources)
            || report.finalized_sources < prev.finalized_sources
            || report.residual_sources < prev.residual_sources
            || report.recovered_stream_sources < prev.recovered_stream_sources
            || report.timely_stream_sources < prev.timely_stream_sources
            || report.residual_sources - prev.residual_sources
                > report.finalized_sources - prev.finalized_sources
            || report.timely_stream_sources - prev.timely_stream_sources
                > report.recovered_stream_sources - prev.recovered_stream_sources
        {
            return;
        }
        self.controller.observe_delivery(now, report);
        self.peer_delivery = Some(report);
    }

    /// Whether the client still needs to tell the peer that FEC v3 was negotiated.
    pub(super) fn has_pending_v3_announce(&self) -> bool {
        self.is_client && self.v3_active() && !self.v3_announce_sent
    }

    pub(super) fn take_v3_announce(&mut self) -> bool {
        if self.has_pending_v3_announce() {
            self.v3_announce_sent = true;
            true
        } else {
            false
        }
    }

    pub(super) fn on_v3_announce_received(&mut self) {
        self.on_peer_v3_seen();
    }

    pub(super) fn can_send_repair(&self, max_size: usize) -> bool {
        if !self.tx_active() {
            return false;
        }
        self.encoder
            .peek_repair_encoded_size()
            .is_some_and(|sz| sz <= max_size)
    }

    pub(super) fn can_send_feedback(&self, max_size: usize) -> bool {
        if !self.tx_active() || !self.harq {
            return false;
        }
        self.decoder.has_pending_feedback() && max_size >= FecFeedback::SIZE_BOUND
    }

    #[cfg(test)]
    pub(super) fn has_pending_repair(&self) -> bool {
        self.tx_active() && self.encoder.has_pending_repair()
    }

    pub(super) fn peek_urgent_repair_encoded_size(&self) -> Option<usize> {
        self.encoder.peek_urgent_repair_encoded_size()
    }

    pub(super) fn peek_bulk_repair_encoded_size(&self) -> Option<usize> {
        self.encoder.peek_bulk_repair_encoded_size()
    }

    #[cfg(test)]
    pub(super) fn pop_repair(&mut self) -> Option<FecRepair> {
        self.encoder.pop_repair()
    }

    pub(super) fn pop_urgent_repair(&mut self) -> Option<FecRepair> {
        self.encoder.pop_urgent_repair()
    }

    pub(super) fn pop_bulk_repair(&mut self) -> Option<FecRepair> {
        self.encoder.pop_bulk_repair()
    }

    pub(super) fn bulk_repair_due(&self, has_bulk_data: bool) -> bool {
        self.tx_active() && self.encoder.bulk_repair_due(has_bulk_data)
    }

    pub(super) fn note_bulk_data_packet_sent(&mut self) {
        if self.tx_active() {
            self.encoder.note_bulk_data_packet_sent();
        }
    }

    pub(super) fn set_frame_space(&mut self, max_frame_space: usize) {
        self.encoder.set_frame_space(max_frame_space);
    }

    pub(super) fn drop_oversized_repairs(&mut self, max_frame_space: usize) {
        self.encoder.drop_oversized_repairs(max_frame_space);
    }

    pub(super) fn has_pending_feedback(&self) -> bool {
        self.tx_active() && self.harq && self.decoder.has_pending_feedback()
    }

    pub(super) fn on_physical_ack(
        &mut self,
        now: Instant,
        bytes: u64,
        smoothed_rtt: Duration,
        min_rtt: Duration,
        is_repair: bool,
    ) {
        if self.rx_enabled {
            self.controller
                .on_physical_ack(now, bytes, smoothed_rtt, min_rtt, is_repair);
        }
    }

    pub(super) fn on_physical_loss(
        &mut self,
        now: Instant,
        bytes: u64,
        smoothed_rtt: Duration,
        min_rtt: Duration,
        is_repair: bool,
    ) {
        if self.rx_enabled {
            self.controller
                .on_physical_loss(now, bytes, smoothed_rtt, min_rtt, is_repair);
        }
    }

    pub(super) fn next_source_id(&self) -> u64 {
        self.encoder.next_source_id()
    }

    pub(super) fn on_source_sent(&mut self, id: u64, raw: &[u8], is_interactive: bool) {
        let redundancy = self.controller.target_redundancy_for(is_interactive);
        let v3_active = self.v3_active();
        let use_interleave = self.v2_active() && self.controller.is_burst_mode();
        let interleave = use_interleave.then_some(Interleave {
            stride: if v3_active {
                self.controller.burst_stride()
            } else {
                2
            },
            v3: v3_active,
        });
        self.encoder.push_source_with_interleave(
            id,
            raw,
            redundancy,
            is_interactive,
            interleave,
            v3_active,
        );
    }

    pub(super) fn is_confirmed_recovered(&self, sid: u64) -> bool {
        self.encoder.is_confirmed_recovered(sid)
    }

    pub(super) fn is_congested(&self) -> bool {
        self.controller.is_congested()
    }

    pub(super) fn record_suppressed_congestion_event(&mut self) {
        self.suppressed_congestion_events += 1;
    }

    pub(super) fn on_path_migrated(&mut self, new_frame_space: usize) {
        if self.rx_enabled {
            self.controller.on_path_migrated();
            self.encoder.set_frame_space(new_frame_space);
            self.encoder.drop_oversized_repairs(new_frame_space);
        }
    }

    pub(super) fn maybe_enqueue_tail_repair(&mut self) {
        self.encoder.maybe_enqueue_tail_repair(
            self.mode,
            self.fixed_redundancy,
            self.controller.loss_rate(),
        );
    }

    pub(super) fn on_source_received(&mut self, id: u64, raw: Bytes) -> (bool, Vec<(u64, Bytes)>) {
        self.decoder.on_source_received(id, raw)
    }

    pub(super) fn on_repair_received(&mut self, repair: FecRepair) -> Vec<(u64, Bytes)> {
        if (repair.seed & SEED_INTERLEAVE_FLAG) != 0 {
            if (repair.seed & (SEED_V3_FLAG | SEED_STRIDE_MASK)) != 0 {
                self.on_peer_v3_seen();
            } else {
                self.on_peer_v2_seen();
            }
        }
        self.decoder.on_repair_received(repair)
    }

    pub(super) fn on_feedback(&mut self, fb: FecFeedback) -> Vec<u64> {
        let v2_active = self.v2_active();
        let v3_active = self.v3_active();
        let burst_len = max_contiguous_ones(fb.missing_mask);
        let burst_detected = burst_len >= BURST_TRIGGER_CONSECUTIVE;
        let use_interleave = v2_active && (self.controller.is_burst_mode() || burst_detected);
        let stride = if v3_active {
            let prior = if self.controller.is_burst_mode() {
                self.controller.burst_stride()
            } else {
                MIN_INTERLEAVE_STRIDE
            };
            prior.max(burst_stride_for_len(burst_len))
        } else {
            2
        };
        let (recovered, burst_detected) =
            self.encoder
                .on_feedback(fb, v2_active, use_interleave, stride, v3_active);
        if burst_detected {
            self.controller.trigger_burst_for(burst_len);
        }
        recovered
    }

    pub(super) fn take_feedback(&mut self) -> Option<FecFeedback> {
        if !self.harq || !self.tx_active() {
            return None;
        }
        self.decoder.take_feedback()
    }

    pub(super) fn record_harq_cancelled_streams(&mut self, count: u64) {
        self.harq_cancelled_streams += count;
    }

    pub(super) fn stats(&self) -> super::stats::FecStats {
        super::stats::FecStats {
            delivery: self.decoder.delivery(),
            peer_delivery: self.peer_delivery,
            recovered_packets: self.decoder.recovered_packets,
            harq_cancelled_streams: self.harq_cancelled_streams,
            suppressed_duplicates: self.decoder.suppressed_duplicates,
            dropped_oversized_repairs: self.encoder.dropped_oversized_repairs,
            suppressed_congestion_events: self.suppressed_congestion_events,
            policer_backoff_events: self.controller.policer_backoff_events(),
            peer_recovered_packets: self.peer_recovered_packets,
            peer_suppressed_duplicates: self.peer_suppressed_duplicates,
            burst_interleave_repairs: self.encoder.burst_interleave_repairs,
            burst_events: self.controller.burst_events(),
            repair_packets_lost: self.controller.repair_packets_lost(),
            repair_packet_rate: self.controller.repair_packet_rate(),
            repair_loss_rate: self.controller.repair_loss_rate(),
            effective_goodput_bps: self.controller.effective_goodput_bps(),
            useful_stream_bytes: self.decoder.useful_stream_bytes,
            rtt_brakes: self.controller.adaptive.rtt_brakes,
            repair_backoffs: self.controller.adaptive.repair_backoffs,
            plateau_backoffs: self.controller.adaptive.plateau_backoffs,
            raw_target: self.controller.raw_target(false),
            bulk_reason: self.controller.bulk_reason(),
            feedback_scale: self.controller.feedback_scale(),
            feedback_ready: self.controller.feedback_ready(),
            efficiency_backoff_events: self.controller.efficiency_backoff_events(),
            efficiency_scale: self.controller.efficiency_scale(),
            efficiency_floor_ms: self
                .controller
                .adaptive
                .floor_ms(self.controller.epoch_start),
            bulk_backlogged: self.controller.adaptive.backlogged,
            load_shift: self.controller.adaptive.load_shift,
            loss_ewma: self.controller.loss_rate(),
            target_redundancy: if self.tx_active() {
                self.controller.target_redundancy()
            } else {
                0.0
            },
            tx_active: self.tx_active(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(mode: FecMode) -> FecConfig {
        FecConfig {
            enabled: true,
            mode,
            max_redundancy: 0.50,
            fixed_redundancy: 0.34,
            window_size: 16,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: None,
            tx_v2_gate: None,
            tx_v3_gate: None,
        }
    }

    #[test]
    fn single_loss_mixed_lengths_recovers_exact_bytes() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);

        let payloads: Vec<Vec<u8>> = vec![
            (0u8..17).collect(),
            (0u8..71).map(|i| i ^ 0x5a).collect(),
            (0..1200).map(|i| (i % 251) as u8).collect(),
            vec![0xaa, 0xbb, 0xcc],
        ];
        for (id, p) in payloads.iter().enumerate() {
            enc.push_source(id as u64, p, 0.25, false, false);
        }
        let repair = enc.pop_repair().expect("one repair at 4 * 0.25");

        // Drop symbol 1 (71 bytes)
        for &id in &[0usize, 2, 3] {
            let (dup, rec) = dec.on_source_received(id as u64, Bytes::from(payloads[id].clone()));
            assert!(!dup);
            assert!(rec.is_empty());
        }
        let rec = dec.on_repair_received(repair);
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].0, 1);
        assert_eq!(&rec[0].1[..], &payloads[1][..]);

        // Late physical arrival of symbol 1 must be suppressed as duplicate.
        let (dup, rec2) = dec.on_source_received(1, Bytes::from(payloads[1].clone()));
        assert!(dup);
        assert!(rec2.is_empty());
    }

    #[test]
    fn burst_loss_of_three_consecutive_packets_recovers_with_three_repairs() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);

        let payloads: Vec<Vec<u8>> = (0..8)
            .map(|i| vec![(i * 17 + 3) as u8; 40 + i * 30])
            .collect();
        for (id, p) in payloads.iter().enumerate() {
            enc.push_source(id as u64, p, 0.40, false, false);
        }
        let mut repairs = Vec::new();
        while let Some(r) = enc.pop_repair() {
            repairs.push(r);
        }
        assert!(repairs.len() >= 3, "got {} repairs", repairs.len());

        // Drop symbols 2, 3, 4 (3 consecutive packets!)
        for &id in &[0usize, 1, 5, 6, 7] {
            let (dup, _) = dec.on_source_received(id as u64, Bytes::from(payloads[id].clone()));
            assert!(!dup);
        }
        let mut recovered = BTreeMap::new();
        for r in repairs.into_iter().take(3) {
            for (id, bytes) in dec.on_repair_received(r) {
                recovered.insert(id, bytes);
            }
        }
        assert_eq!(recovered.len(), 3);
        for id in 2..=4 {
            assert_eq!(&recovered[&(id as u64)][..], &payloads[id][..]);
        }
    }

    #[test]
    fn out_of_order_repair_arriving_before_sources_cascade_solves() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);

        let p0 = b"first-short".to_vec();
        let p1 = b"second-lost-payload-data".to_vec();
        let p2 = b"third-payload".to_vec();
        enc.push_source(0, &p0, 0.0, false, false);
        enc.push_source(1, &p1, 0.0, false, false);
        enc.push_source(2, &p2, 1.0, false, false);
        let repair = enc.pop_repair().unwrap();

        // Repair arrives FIRST before any source packets!
        assert!(dec.on_repair_received(repair).is_empty());
        assert!(dec.on_source_received(0, Bytes::from(p0)).1.is_empty());
        let (_, rec) = dec.on_source_received(2, Bytes::from(p2));
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].0, 1);
        assert_eq!(&rec[0].1[..], &p1[..]);
    }

    #[test]
    fn sliding_window_eviction_keeps_memory_bounded() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);

        for id in 0u64..1000 {
            let p = vec![(id & 0xff) as u8; 64];
            enc.push_source(id, &p, 0.25, false, false);
            while enc.pop_repair().is_some() {}
            let _ = dec.on_source_received(id, Bytes::from(p));
        }
        assert!(enc.window.len() <= cfg.window_size as usize);
        assert!(dec.received.len() <= (MAX_WINDOW_LEN as usize) * 2 + 1);
        assert!(dec.delivered_ids.len() <= (MAX_WINDOW_LEN as usize) * 4 + 1);
        assert!(dec.equations.len() <= MAX_WINDOW_LEN as usize);
    }

    #[test]
    fn adaptive_controller_scales_with_loss_and_brakes_on_congestion() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.25,
            ..Default::default()
        };
        let mut ctrl = FecController::new(&cfg);
        let min_rtt = Duration::from_millis(100);
        let now = Instant::now();

        // Low loss -> 0% redundancy
        for _ in 0..50 {
            ctrl.on_physical_ack(now, 1200, Duration::from_millis(105), min_rtt, false);
        }
        assert_eq!(ctrl.target_redundancy(), 0.0);

        // 20% random loss, stable RTT -> elevated redundancy near 20-25%
        for i in 0..200 {
            if i % 5 == 0 {
                ctrl.on_physical_loss(now, 1200, Duration::from_millis(110), min_rtt, false);
            } else {
                ctrl.on_physical_ack(now, 1200, Duration::from_millis(110), min_rtt, false);
            }
        }
        let steady = ctrl.target_redundancy();
        assert!(
            (0.20..=0.25).contains(&steady),
            "expected ~0.20..=0.25 at 20% loss, got {steady}"
        );

        // RTT inflation 1.7x -> congestion brake halves redundancy
        ctrl.on_physical_ack(now, 1200, Duration::from_millis(170), min_rtt, false);
        let braked = ctrl.target_redundancy();
        assert!(braked < steady * 0.6 && braked > 0.05, "got {braked}");

        // Severe RTT inflation 2.2x -> brake cuts redundancy to 0
        ctrl.on_physical_ack(now, 1200, Duration::from_millis(220), min_rtt, false);
        assert_eq!(ctrl.target_redundancy(), 0.0);
    }

    #[test]
    fn drop_oversized_repairs_prunes_unsendable_entries_only() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);

        // First push a large symbol and enqueue a large repair frame.
        enc.push_source(0, &vec![0x11u8; 1000], 1.0, false, false);
        // Reset window so the next repair frame is small.
        enc.window.clear();
        enc.push_source(1, &vec![0x22u8; 32], 1.0, false, false);

        let large_size = enc.peek_repair_encoded_size().unwrap();
        assert!(large_size > 1000);
        enc.drop_oversized_repairs(500);

        let remaining = enc
            .pop_repair()
            .expect("smaller repair should remain queued");
        assert!(remaining.encoded_size() <= 500);
        assert_eq!(remaining.base_id, 1);
        assert!(enc.pop_repair().is_none());
        assert_eq!(enc.dropped_oversized_repairs, 1);
    }

    #[test]
    fn frame_space_shrink_prunes_unsendable_symbols_without_oversized_drops() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);

        let large_space = 1200;
        let small_space = 1100;
        enc.set_frame_space(large_space);
        let large_raw = vec![0x55u8; max_source_raw_len(large_space)];
        for id in 0..4 {
            enc.push_source(id, &large_raw, 0.5, false, false);
        }
        let old_size = enc.peek_repair_encoded_size().expect("large repair queued");
        assert!(old_size > small_space && old_size <= large_space);

        // Simulate an MTU/frame-space shrink (e.g. black hole reset or peer max payload clamp).
        enc.set_frame_space(small_space);
        enc.drop_oversized_repairs(small_space);
        assert_eq!(enc.dropped_oversized_repairs, 0);
        assert!(enc.pending_repair_len() == 0);
        assert!(enc.window.is_empty());

        let small_raw = vec![0x66u8; max_source_raw_len(small_space)];
        for id in 4..8 {
            enc.push_source(id, &small_raw, 0.5, false, false);
        }
        while let Some(repair) = enc.pop_repair() {
            assert!(
                repair.encoded_size() <= small_space,
                "repair size {} exceeds new frame space {small_space}",
                repair.encoded_size()
            );
        }

        // A symbol too large for the new budget is skipped without leaving a gap in the window.
        let too_large = vec![0x77u8; max_source_raw_len(small_space) + 1];
        enc.push_source(8, &too_large, 1.0, false, false);
        enc.drop_oversized_repairs(small_space);
        assert_eq!(enc.dropped_oversized_repairs, 0);
        assert_eq!(enc.next_source_id(), 9);
        assert!(enc.window.is_empty());
        assert!(enc.pop_repair().is_none());
    }

    #[test]
    fn max_repair_data_len_fits_worst_case_repair_header() {
        for max_frame_space in [256usize, 512, 1200, 1360, 1452, 65_527] {
            let data_len = max_repair_data_len(max_frame_space);
            assert!(data_len > 0, "frame space {max_frame_space} too small");
            let max_base_id = (1u64 << 62) - 1;
            let repair = FecRepair {
                base_id: max_base_id,
                window_len: MAX_WINDOW_LEN,
                seed: u16::MAX,
                data: Bytes::from(vec![0u8; data_len]),
            };
            assert!(
                repair.encoded_size() <= max_frame_space,
                "repair {} exceeds frame space {max_frame_space}",
                repair.encoded_size()
            );
        }
    }

    #[test]
    fn initial_loss_rate_warm_starts_redundancy_and_decays() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            initial_loss_rate: 0.16,
            ..Default::default()
        };
        let mut ctrl = FecController::new(&cfg);
        assert!((ctrl.loss_rate() - 0.16).abs() < 1e-6);
        assert!((ctrl.target_redundancy() - 0.20).abs() < 1e-5);

        let min_rtt = Duration::from_millis(100);
        let now = Instant::now();
        for _ in 0..80 {
            ctrl.on_physical_ack(now, 1200, Duration::from_millis(105), min_rtt, false);
        }
        assert_eq!(ctrl.target_redundancy(), 0.0);
    }

    #[test]
    fn interactive_qos_activates_earlier_and_respects_congestion_brake() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            initial_loss_rate: 0.01,
            ..Default::default()
        };
        let mut ctrl = FecController::new(&cfg);
        assert_eq!(ctrl.target_redundancy_for(false), 0.0);
        assert!((ctrl.target_redundancy_for(true) - 0.016).abs() < 1e-5);

        ctrl.update_rtt(Duration::from_millis(145), Duration::from_millis(100));
        assert!(ctrl.is_congested());

        ctrl.update_rtt(Duration::from_millis(210), Duration::from_millis(100));
        assert_eq!(ctrl.target_redundancy_for(true), 0.0);
    }

    #[test]
    fn path_migration_resets_rtt_baseline_and_preserves_peer_enabled() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            initial_loss_rate: 0.20,
            ..Default::default()
        };
        let mut state = FecState::new(Some(&cfg), false);
        state.on_peer_fec_seen();
        let now = Instant::now();
        state.on_physical_ack(
            now,
            1200,
            Duration::from_millis(250),
            Duration::from_millis(100),
            false,
        );
        assert!(state.is_congested());
        assert!(state.tx_active());

        state.on_path_migrated(1200);
        assert!(state.tx_active());
        assert!(!state.is_congested());
        assert!(state.controller.loss_rate() > 0.08 && state.controller.loss_rate() < 0.11);
    }

    fn feed_epoch(
        ctrl: &mut FecController,
        start: Instant,
        duration_ms: u64,
        acked_pkts: u32,
        lost_pkts: u32,
        pkt_bytes: u64,
        rtt: Duration,
    ) -> Instant {
        let total = acked_pkts + lost_pkts;
        let mut t = start;
        for i in 0..total {
            // Ensure the final packet crosses the epoch duration boundary.
            if i == total - 1 {
                t = start + Duration::from_millis(duration_ms);
            } else {
                let off = (duration_ms * u64::from(i)) / u64::from(total);
                t = start + Duration::from_millis(off);
            }
            let is_loss = (u64::from(i + 1) * u64::from(lost_pkts)) / u64::from(total)
                > (u64::from(i) * u64::from(lost_pkts)) / u64::from(total);
            if is_loss {
                ctrl.on_physical_loss(t, pkt_bytes, rtt, rtt, false);
            } else {
                ctrl.on_physical_ack(t, pkt_bytes, rtt, rtt, false);
            }
        }
        t
    }

    #[test]
    fn policer_detector_backs_off_when_rate_increase_yields_flat_delivery() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            ..Default::default()
        };
        let mut ctrl = FecController::new(&cfg);
        let rtt = Duration::from_millis(100);
        let mut t = Instant::now();

        // Epoch 1: baseline below policer (40 pkts acked, 0 lost in 600 ms).
        t = feed_epoch(&mut ctrl, t, 600, 40, 0, 1200, rtt);
        assert_eq!(ctrl.policer_backoff_events(), 0);
        assert!(!ctrl.is_congested());

        // Epoch 2: send rate pushed +50% (60 pkts), but policer drops extra 20 pkts (flat delivery).
        t = feed_epoch(
            &mut ctrl,
            t + Duration::from_millis(1),
            600,
            40,
            20,
            1200,
            rtt,
        );
        assert_eq!(ctrl.policer_backoff_events(), 1);
        assert!(ctrl.is_congested());
        assert!(ctrl.policer_scale <= 0.5);

        // Bulk redundancy is halved by policer backoff; interactive keeps floor of 0.5.
        let bulk = ctrl.target_redundancy_for(false);
        let interactive = ctrl.target_redundancy_for(true);
        assert!(bulk > 0.0 && interactive >= bulk);

        // Subsequent clean epochs recover policer_scale back to 1.0 (2 hold + 2 recovery epochs).
        for _ in 0..4 {
            t = feed_epoch(
                &mut ctrl,
                t + Duration::from_millis(1),
                600,
                40,
                0,
                1200,
                rtt,
            );
        }
        assert!((ctrl.policer_scale - 1.0).abs() < 1e-6);
        assert!(!ctrl.is_congested());
    }

    #[test]
    fn policer_detector_allows_fec_under_uniform_random_floor_loss() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            ..Default::default()
        };
        let mut ctrl = FecController::new(&cfg);
        let rtt = Duration::from_millis(100);
        let mut t = Instant::now();

        // Epoch 1: 15% uniform random loss at base rate (34 acked, 6 lost = 40 pkts).
        t = feed_epoch(&mut ctrl, t, 600, 34, 6, 1200, rtt);
        assert_eq!(ctrl.policer_backoff_events(), 0);

        // Epoch 2: +50% send rate with the same 15% random floor loss (51 acked, 9 lost = 60 pkts).
        let _ = feed_epoch(
            &mut ctrl,
            t + Duration::from_millis(1),
            600,
            51,
            9,
            1200,
            rtt,
        );
        assert_eq!(ctrl.policer_backoff_events(), 0);
        assert!(!ctrl.is_congested());
        assert!((ctrl.policer_scale - 1.0).abs() < 1e-6);
        assert!(ctrl.target_redundancy_for(false) > 0.10);
    }

    #[allow(clippy::too_many_arguments)]
    fn feed_mixed_epoch(
        ctrl: &mut FecController,
        start: Instant,
        duration_ms: u64,
        data_acked: u32,
        data_lost: u32,
        repair_acked: u32,
        repair_lost: u32,
        pkt_bytes: u64,
        rtt: Duration,
    ) -> Instant {
        feed_epoch_with_demand(
            ctrl,
            start,
            duration_ms,
            data_acked,
            data_lost,
            repair_acked,
            repair_lost,
            pkt_bytes,
            rtt,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn feed_epoch_with_demand(
        ctrl: &mut FecController,
        start: Instant,
        duration_ms: u64,
        data_acked: u32,
        data_lost: u32,
        repair_acked: u32,
        repair_lost: u32,
        pkt_bytes: u64,
        rtt: Duration,
        backlogged: bool,
    ) -> Instant {
        let total = data_acked + data_lost + repair_acked + repair_lost;
        let end = start + Duration::from_millis(duration_ms);
        let data_lost_end = data_acked + data_lost;
        let repair_acked_end = data_lost_end + repair_acked;
        for i in 0..total {
            let t = if i + 1 == total { end } else { start };
            if i < data_lost_end {
                let sent = start
                    + Duration::from_millis(duration_ms * u64::from(i) / u64::from(data_lost_end));
                ctrl.adaptive.record_load(sent, backlogged, None, 0);
            }
            if i < data_acked {
                ctrl.on_physical_ack(t, pkt_bytes, rtt, rtt, false);
            } else if i < data_lost_end {
                ctrl.on_physical_loss(t, pkt_bytes, rtt, rtt, false);
            } else if i < repair_acked_end {
                ctrl.on_physical_ack(t, pkt_bytes, rtt, rtt, true);
            } else {
                ctrl.on_physical_loss(t, pkt_bytes, rtt, rtt, true);
            }
        }
        end
    }

    #[test]
    fn light_demand_and_a_single_send_burst_do_not_justify_plateau_cuts() {
        let mut ctrl = FecController::new(&test_cfg(FecMode::Adaptive));
        let rtt = Duration::from_millis(100);
        let mut t = feed_mixed_epoch(&mut ctrl, Instant::now(), 600, 80, 0, 8, 0, 1200, rtt);
        for (data, repairs) in [(50, 12), (32, 16), (24, 20)] {
            // Even a full burst with a queue at one instant is not sustained load.
            for _ in 0..data {
                ctrl.adaptive.record_load(t, true, None, 0);
            }
            t = feed_epoch_with_demand(&mut ctrl, t, 600, data, 0, repairs, 0, 1200, rtt, false);
            assert!(!ctrl.adaptive.backlogged);
            assert_eq!(ctrl.efficiency_scale(), 1.0);
        }
        // Selective loss still has authority on a quiet path.
        feed_epoch_with_demand(&mut ctrl, t, 600, 24, 0, 0, 12, 1200, rtt, false);
        assert_eq!(ctrl.adaptive.plateau_backoffs, 0);
        assert_eq!(ctrl.adaptive.repair_backoffs, 1);
    }

    #[test]
    fn shared_budget_shift_requires_other_senders_to_offset_the_local_drop() {
        let rtt = Duration::from_millis(100);
        for (peer_packets, shift) in [(40, true), (20, false)] {
            let mut ctrl = FecController::new(&test_cfg(FecMode::Adaptive));
            let start = Instant::now();
            // First epoch: this sender delivers 80 packets and its peer 20.
            ctrl.adaptive.record_load(start, false, Some(0), 0);
            ctrl.adaptive.record_load(start, false, Some(100 * 1200), 0);
            let t = feed_mixed_epoch(&mut ctrl, start, 600, 80, 0, 8, 0, 1200, rtt);
            ctrl.adaptive
                .record_load(t, false, Some((100 + 60 + peer_packets) * 1200), 0);
            feed_mixed_epoch(&mut ctrl, t, 600, 60, 0, 16, 0, 1200, rtt);
            assert!(ctrl.adaptive.backlogged);
            assert_eq!(ctrl.adaptive.load_shift, shift);
            assert_eq!(ctrl.efficiency_scale(), if shift { 1.0 } else { 0.5 });
            ctrl.on_path_migrated();
            assert!(!ctrl.adaptive.load_shift);
            assert!(!ctrl.adaptive.backlogged);
        }
    }

    #[test]
    fn rising_share_without_additional_repairs_is_not_pressure() {
        let mut ctrl = FecController::new(&test_cfg(FecMode::Adaptive));
        let mut t = Instant::now();
        for data in [80, 60, 40, 28] {
            t = feed_mixed_epoch(
                &mut ctrl,
                t,
                600,
                data,
                0,
                12,
                0,
                1200,
                Duration::from_millis(100),
            );
        }
        assert_eq!(ctrl.efficiency_backoff_events(), 0);
    }

    #[test]
    fn tentative_recovery_rolls_back_on_higher_data_loss_or_queueing() {
        for queueing in [false, true] {
            let mut ctrl = FecController::new(&test_cfg(FecMode::Adaptive));
            ctrl.efficiency_scale = 0.4;
            let rtt = Duration::from_millis(100);
            let t = feed_epoch_with_demand(
                &mut ctrl,
                Instant::now(),
                600,
                40,
                0,
                4,
                0,
                1200,
                rtt,
                false,
            );
            assert!((ctrl.efficiency_scale() - 0.45).abs() < 1e-6);
            if queueing {
                for i in 0..40 {
                    ctrl.on_physical_ack(
                        t + Duration::from_millis(i * 20),
                        1200,
                        rtt * 2,
                        rtt,
                        false,
                    );
                }
            } else {
                feed_epoch_with_demand(&mut ctrl, t, 600, 34, 6, 4, 0, 1200, rtt, false);
            }
            assert_eq!(ctrl.efficiency_scale(), 0.4);
            assert_eq!(ctrl.efficiency_hold_epochs, 2);
        }
    }

    #[test]
    fn quiet_recovery_measures_floor_and_rolls_back_failed_probe() {
        let mut ctrl = FecController::new(&test_cfg(FecMode::Adaptive));
        let rtt = Duration::from_millis(100);
        let mut t = Instant::now();
        for _ in 0..3 {
            t = feed_epoch_with_demand(&mut ctrl, t, 600, 40, 0, 0, 12, 1200, rtt, false);
        }
        assert_eq!(ctrl.efficiency_scale(), 0.2);
        for data in [35, 30] {
            t = feed_epoch_with_demand(&mut ctrl, t, 600, data, 0, 4, 0, 1200, rtt, false);
        }
        assert_eq!(ctrl.adaptive.floor_ms(ctrl.epoch_start), 1200);
        t = feed_epoch_with_demand(&mut ctrl, t, 600, 24, 0, 4, 0, 1200, rtt, false);
        assert_eq!(ctrl.efficiency_scale(), 0.25);
        assert_eq!(ctrl.adaptive.floor_ms(ctrl.epoch_start), 0);
        // ACKs for repair packets alone cannot validate the trial.
        t = feed_epoch_with_demand(&mut ctrl, t, 600, 0, 20, 4, 0, 1200, rtt, false);
        assert_eq!(ctrl.efficiency_scale(), 0.2);
        for i in 0..36 {
            t = feed_epoch_with_demand(&mut ctrl, t, 600, 24, 0, 4, 0, 1200, rtt, false);
            if i < 2 {
                assert_eq!(ctrl.efficiency_scale(), 0.2);
            }
            if i == 2 || i == 3 {
                assert_eq!(ctrl.efficiency_scale(), 0.25);
            }
        }
        assert_eq!(ctrl.efficiency_scale(), 1.0);
        assert_eq!(ctrl.adaptive.floor_ms(ctrl.epoch_start), 0);
    }

    #[test]
    fn uniform_loss_does_not_disable_bulk_but_selective_loss_does_back_off() {
        let mut ctrl = FecController::new(&test_cfg(FecMode::Adaptive));
        let rtt = Duration::from_millis(100);
        let mut t = Instant::now();
        // 25% loss on both data and repair, flat goodput, 20% repair share.
        for _ in 0..10 {
            t = feed_mixed_epoch(&mut ctrl, t, 600, 60, 20, 15, 5, 1200, rtt);
            assert_eq!(ctrl.efficiency_scale(), 1.0);
            assert!(ctrl.target_redundancy() > 0.0);
        }
        // A single bad repair epoch should not lock out protection.
        t = feed_mixed_epoch(&mut ctrl, t, 600, 60, 20, 10, 10, 1200, rtt);
        assert_eq!(ctrl.efficiency_backoff_events(), 0);
        t = feed_mixed_epoch(&mut ctrl, t, 600, 60, 20, 15, 5, 1200, rtt);
        for i in 0..8 {
            t = feed_mixed_epoch(&mut ctrl, t, 600, 60, 20, 10, 10, 1200, rtt);
            if i == 0 {
                assert_eq!(ctrl.efficiency_scale(), 1.0);
            }
            if i == 1 {
                assert_eq!(ctrl.efficiency_scale(), 0.8);
            }
        }
        assert_eq!(ctrl.bulk_reason(), "repair_loss");
        assert_eq!(ctrl.adaptive.repair_backoffs, 4);
        assert!(ctrl.efficiency_scale() >= 0.2);
        for i in 0..11 {
            t = feed_mixed_epoch(&mut ctrl, t, 600, 60, 20, 15, 5, 1200, rtt);
            if i < 2 {
                assert!((ctrl.efficiency_scale() - 0.2).abs() < 1e-5);
            }
        }
        assert_eq!(ctrl.efficiency_scale(), 1.0);
        assert_eq!(ctrl.bulk_reason(), "baseline");
    }

    #[test]
    fn missing_all_acknowledgements_pauses_bulk_until_delivery_resumes() {
        let mut ctrl = FecController::new(&test_cfg(FecMode::Adaptive));
        let rtt = Duration::from_millis(100);
        let t = feed_mixed_epoch(&mut ctrl, Instant::now(), 600, 0, 40, 0, 10, 1200, rtt);
        assert_eq!(ctrl.bulk_reason(), "no_delivery");
        assert_eq!(ctrl.target_redundancy(), 0.0);
        assert!(ctrl.target_redundancy_for(true) > 0.0);
        ctrl.on_physical_ack(t, 1200, rtt, rtt, false);
        assert!(ctrl.target_redundancy() > 0.0);
    }

    #[test]
    fn repeated_extra_repairs_without_goodput_growth_reduce_bulk_only() {
        let mut ctrl = FecController::new(&test_cfg(FecMode::Adaptive));
        let mut t = Instant::now();
        for repairs in [8, 12, 16] {
            t = feed_mixed_epoch(
                &mut ctrl,
                t,
                600,
                60,
                0,
                repairs,
                0,
                1200,
                Duration::from_millis(100),
            );
        }
        ctrl.loss_ewma = 0.1;
        assert_eq!(ctrl.bulk_reason(), "goodput_plateau");
        assert_eq!(ctrl.adaptive.plateau_backoffs, 1);
        assert!((ctrl.target_redundancy_for(true) - 0.16).abs() < 1e-6);
        assert!((ctrl.target_redundancy() - 0.10).abs() < 1e-6);
        // Do not compare the first post-idle epoch against pre-idle throughput.
        feed_mixed_epoch(
            &mut ctrl,
            t,
            8000,
            50,
            0,
            20,
            0,
            1200,
            Duration::from_millis(100),
        );
        assert_eq!(ctrl.prev_goodput_rate, 0.0);
        assert_eq!(ctrl.efficiency_backoff_events(), 1);
    }

    fn report(n: u64) -> FecDelivery {
        FecDelivery {
            finalized_sources: 200 * n,
            residual_sources: 20 * n,
            recovered_stream_sources: 10 * n,
            timely_stream_sources: 9 * n,
        }
    }

    #[test]
    fn delivery_probe_is_bounded_fresh_and_subordinate_to_congestion() {
        let mut state = FecState::new(Some(&test_cfg(FecMode::Adaptive)), false);
        state.on_peer_v3_seen();
        state.encoder.next_source_id = 5000;
        let rtt = Duration::from_millis(100);
        let t = feed_mixed_epoch(
            &mut state.controller,
            Instant::now(),
            600,
            60,
            10,
            10,
            1,
            1200,
            rtt,
        );
        state.controller.loss_ewma = 0.1;
        let at = |n| t + Duration::from_secs(n);
        state.on_delivery_received(at(0), report(1));
        assert!(!state.stats().feedback_ready);
        state.on_delivery_received(at(2), report(2));
        assert_eq!(state.stats().feedback_scale, 1.05);
        state.on_delivery_received(at(2), report(3));
        assert_eq!(state.stats().feedback_scale, 1.05);
        state.on_delivery_received(at(4), report(4));
        state.on_delivery_received(at(6), report(5));
        assert_eq!(state.stats().feedback_scale, 1.10);
        assert_eq!(state.stats().bulk_reason, "delivery_probe");
        assert!((state.stats().target_redundancy - 0.1375).abs() < 1e-6);
        assert!((state.controller.target_redundancy_for(true) - 0.16).abs() < 1e-6);
        state.controller.loss_ewma = 0.8;
        assert_eq!(state.stats().target_redundancy, 0.50);
        state.controller.update_rtt(Duration::from_millis(160), rtt);
        assert_eq!(state.stats().feedback_scale, 1.0);
        assert_eq!(state.stats().target_redundancy, 0.25);
        state.controller.update_rtt(Duration::from_millis(225), rtt);
        state.controller.update_rtt(Duration::from_millis(225), rtt);
        assert_eq!(state.stats().target_redundancy, 0.0);
        assert_eq!(state.stats().rtt_brakes, 2);
        assert_eq!(state.stats().bulk_reason, "rtt_stop");
        state.controller.update_rtt(rtt, rtt);
        state.controller.policer_scale = 0.5;
        assert_eq!(state.stats().feedback_scale, 1.0);
        state.controller.policer_scale = 1.0;
        // Neither duplicate nor stale reports may extend the useful lifetime.
        state.on_delivery_received(at(11), report(5));
        state.on_delivery_received(at(12), report(2));
        state.expire_delivery(at(13));
        assert!(!state.stats().feedback_ready);
        assert_eq!(state.stats().feedback_scale, 1.0);
        state.on_delivery_received(at(14), report(6));
        assert!(!state.stats().feedback_ready);
        state.on_delivery_received(at(16), report(7));
        assert!(state.stats().feedback_ready);
        state.on_path_migrated(1200);
        assert!(!state.stats().feedback_ready);
        assert_eq!(state.stats().rtt_brakes, 2);
        state.on_delivery_received(at(18), report(8));
        assert!(!state.stats().feedback_ready);
    }

    #[test]
    fn only_well_sampled_recent_feedback_can_trim_the_adaptive_budget() {
        let t = Instant::now();
        for mode in [FecMode::Adaptive, FecMode::Fixed] {
            let mut state = FecState::new(Some(&test_cfg(mode)), false);
            state.on_peer_v3_seen();
            state.controller.loss_ewma = 0.1;
            state.encoder.next_source_id = 5000;
            let mut d = report(10);
            state.on_delivery_received(t, d);
            // Lifetime ratios still look good, but all three new windows were late.
            for i in 1..=3 {
                d.finalized_sources += 200;
                d.recovered_stream_sources += 8;
                state.on_delivery_received(t + Duration::from_secs(2 * i), d);
            }
            if mode == FecMode::Fixed {
                assert_eq!(state.stats().feedback_scale, 1.0);
                assert_eq!(state.stats().target_redundancy, 0.34);
            } else {
                assert_eq!(state.stats().feedback_scale, 0.9);
                assert_eq!(state.stats().bulk_reason, "delivery_trim");
            }
            d.finalized_sources += 200;
            d.recovered_stream_sources += 7;
            state.on_delivery_received(t + Duration::from_secs(8), d);
            assert_eq!(state.stats().feedback_scale, 1.0);
            assert!(!state.stats().feedback_ready);
        }
    }

    #[test]
    fn efficiency_guard_backs_off_when_repair_pressure_rises_but_goodput_plateaus() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            initial_loss_rate: 0.20,
            ..Default::default()
        };
        let mut ctrl = FecController::new(&cfg);
        let rtt = Duration::from_millis(100);
        let mut t = Instant::now();

        // Baseline epoch: low repair share and baseline goodput.
        t = feed_mixed_epoch(&mut ctrl, t, 600, 30, 0, 4, 0, 1200, rtt);
        assert_eq!(ctrl.efficiency_backoff_events(), 0);
        assert_eq!(ctrl.efficiency_scale(), 1.0);

        // Repair share grows while delivered goodput stays flat (or drops):
        // guard halves proactive bulk redundancy.
        let _ = feed_mixed_epoch(
            &mut ctrl,
            t + Duration::from_millis(1),
            600,
            24,
            0,
            12,
            0,
            1200,
            rtt,
        );
        assert_eq!(ctrl.efficiency_backoff_events(), 1);
        assert_eq!(ctrl.efficiency_scale(), 0.5);
        assert!(ctrl.repair_packet_rate() > 0.25);
        assert!(ctrl.effective_goodput_bps() > 0);

        // Interactive redundancy is not throttled by the bulk efficiency guard.
        ctrl.loss_ewma = 0.20;
        let bulk = ctrl.target_redundancy_for(false);
        let interactive = ctrl.target_redundancy_for(true);
        assert!(bulk > 0.0 && interactive > bulk * 1.5);
    }

    #[test]
    fn efficiency_guard_backs_off_when_repair_packets_are_heavily_lost() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            initial_loss_rate: 0.15,
            ..Default::default()
        };
        let mut ctrl = FecController::new(&cfg);
        let rtt = Duration::from_millis(100);
        let mut t = Instant::now();

        t = feed_mixed_epoch(&mut ctrl, t, 600, 30, 0, 10, 0, 1200, rtt);
        assert_eq!(ctrl.efficiency_backoff_events(), 0);

        // Repairs themselves are completely lost in the next epoch.
        let _ = feed_mixed_epoch(
            &mut ctrl,
            t + Duration::from_millis(1),
            600,
            30,
            0,
            0,
            10,
            1200,
            rtt,
        );
        assert_eq!(ctrl.efficiency_backoff_events(), 1);
        assert_eq!(ctrl.efficiency_scale(), 0.5);
        assert!(ctrl.repair_loss_rate() >= EFFICIENCY_REPAIR_LOSS_RATE);
        assert_eq!(ctrl.repair_packets_lost(), 10);
    }

    #[test]
    fn efficiency_guard_keeps_redundancy_when_repairs_grow_with_goodput() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            initial_loss_rate: 0.20,
            ..Default::default()
        };
        let mut ctrl = FecController::new(&cfg);
        let rtt = Duration::from_millis(100);
        let mut t = Instant::now();

        t = feed_mixed_epoch(&mut ctrl, t, 600, 20, 0, 8, 0, 1200, rtt);
        let _ = feed_mixed_epoch(
            &mut ctrl,
            t + Duration::from_millis(1),
            600,
            30,
            0,
            15,
            0,
            1200,
            rtt,
        );
        assert_eq!(ctrl.efficiency_backoff_events(), 0);
        assert_eq!(ctrl.efficiency_scale(), 1.0);
    }

    #[test]
    fn single_head_of_window_recovery_reports_recovered_mask_for_harq_and_cc() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);

        let payloads: Vec<Vec<u8>> = (0..4)
            .map(|i| vec![(i * 23 + 7) as u8; 80 + i * 16])
            .collect();
        for (id, p) in payloads.iter().enumerate() {
            enc.push_source(id as u64, p, 0.25, false, false);
        }
        let repair = enc.pop_repair().expect("one repair at 4 * 0.25");

        // Drop only symbol 1 (head of window after 0 arrives).
        for &id in &[0usize, 2, 3] {
            let (dup, rec) = dec.on_source_received(id as u64, Bytes::from(payloads[id].clone()));
            assert!(!dup);
            assert!(rec.is_empty());
        }
        let rec = dec.on_repair_received(repair);
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].0, 1);
        assert_eq!(&rec[0].1[..], &payloads[1][..]);
        assert_eq!(dec.cumulative_id, 4);

        let fb = dec.take_feedback().expect("feedback must be dirty");
        assert!(
            fb.cumulative_id <= 1,
            "cumulative_id {} must include recovered id 1",
            fb.cumulative_id
        );
        let bit = 1 - fb.cumulative_id;
        assert_ne!(fb.recovered_mask & (1u32 << bit), 0);

        let (confirmed, _) = enc.on_feedback(fb, false, false, 1, false);
        assert_eq!(confirmed, vec![1]);
        assert!(enc.is_confirmed_recovered(1));
    }

    #[test]
    fn head_recovery_with_later_gap_reports_both_recovered_and_missing_masks() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);

        let payloads: Vec<Vec<u8>> = (0..7)
            .map(|i| vec![(i * 31 + 5) as u8; 64 + i * 12])
            .collect();
        for id in 0..4 {
            let r = if id == 3 { 1.0 } else { 0.0 };
            enc.push_source(id as u64, &payloads[id], r, false, false);
        }
        let repair = enc.pop_repair().expect("repair over 0..4");
        for id in 4..7 {
            enc.push_source(id as u64, &payloads[id], 0.0, false, false);
        }

        // Drop symbol 1 (inside repair window) and symbol 5 (later active gap).
        for &id in &[0usize, 2, 3, 4, 6] {
            let (dup, _) = dec.on_source_received(id as u64, Bytes::from(payloads[id].clone()));
            assert!(!dup);
        }
        let rec = dec.on_repair_received(repair);
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].0, 1);
        assert_eq!(dec.cumulative_id, 5);

        let fb = dec.take_feedback().expect("feedback must be dirty");
        assert!(fb.cumulative_id <= 1);
        assert_ne!(fb.recovered_mask & (1u32 << (1 - fb.cumulative_id)), 0);
        assert_ne!(fb.missing_mask & (1u32 << (5 - fb.cumulative_id)), 0);

        assert!(!enc.has_pending_repair());
        let (confirmed, _) = enc.on_feedback(fb, false, false, 1, false);
        assert_eq!(confirmed, vec![1]);
        assert!(enc.is_confirmed_recovered(1));
        assert!(
            enc.has_pending_repair(),
            "HARQ repair must be enqueued for missing symbol 5"
        );
    }

    #[test]
    fn interleaved_fec_recovers_six_consecutive_burst_losses() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);

        let payloads: Vec<Vec<u8>> = (0..16)
            .map(|i| vec![(i * 19 + 11) as u8; 80 + i * 7])
            .collect();
        for (id, p) in payloads.iter().enumerate() {
            enc.push_source(id as u64, p, 0.0, false, true);
        }
        // Emit 3 even + 3 odd interleaved repairs covering all 16 symbols.
        let mut repairs = Vec::new();
        for lane in 0..6u64 {
            let r = enc
                .build_interleaved_repair_for_lane(lane & 1)
                .expect("interleaved repair");
            assert_ne!(r.seed & SEED_INTERLEAVE_FLAG, 0);
            repairs.push(r);
        }
        assert_eq!(enc.burst_interleave_repairs, 6);

        // Drop 6 consecutive packets: 4, 5, 6, 7, 8, 9 (3 even + 3 odd).
        for id in (0..16).filter(|id| !(4..=9).contains(id)) {
            let (dup, _) = dec.on_source_received(id as u64, Bytes::from(payloads[id].clone()));
            assert!(!dup);
        }
        let mut recovered = BTreeMap::new();
        for r in repairs {
            for (id, bytes) in dec.on_repair_received(r) {
                recovered.insert(id, bytes);
            }
        }
        assert_eq!(recovered.len(), 6);
        for id in 4..=9 {
            assert_eq!(&recovered[&(id as u64)][..], &payloads[id][..]);
        }
    }

    #[test]
    fn burst_controller_triggers_on_consecutive_losses_and_missing_mask() {
        let cfg = test_cfg(FecMode::Adaptive);
        let mut ctrl = FecController::new(&cfg);
        let rtt = Duration::from_millis(100);
        let now = Instant::now();

        ctrl.on_physical_loss(now, 1200, rtt, rtt, false);
        ctrl.on_physical_loss(now, 1200, rtt, rtt, false);
        assert!(!ctrl.is_burst_mode());
        ctrl.on_physical_loss(now, 1200, rtt, rtt, false);
        assert!(ctrl.is_burst_mode());
        assert_eq!(ctrl.burst_events(), 1);

        // Decay after BURST_HOLD_PACKETS ACKs.
        for _ in 0..BURST_HOLD_PACKETS {
            ctrl.on_physical_ack(now, 1200, rtt, rtt, false);
        }
        assert!(!ctrl.is_burst_mode());

        // Trigger via contiguous 3-bit missing_mask in HARQ feedback.
        let mut state = FecState::new(Some(&cfg), true);
        state.tx_gate = Some(std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
            true,
        )));
        state.on_feedback(FecFeedback {
            cumulative_id: 0,
            recovered_mask: 0,
            missing_mask: 0b0111,
        });
        assert!(state.controller.is_burst_mode());
        assert_eq!(state.controller.burst_events(), 1);
    }

    #[test]
    fn v1_compat_never_emits_interleaved_or_telemetry() {
        let tx_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let tx_v2_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Fixed,
            max_redundancy: 0.50,
            fixed_redundancy: 0.50,
            window_size: 16,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: Some(tx_gate),
            tx_v2_gate: Some(tx_v2_gate),
            tx_v3_gate: None,
        };
        let mut state = FecState::new(Some(&cfg), true);
        let now = Instant::now();
        assert!(!state.v2_active());
        assert!(!state.can_send_telemetry(now, FecTelemetry::SIZE_BOUND));

        state.controller.trigger_burst();
        for id in 0..10u64 {
            state.on_source_sent(id, &vec![0x33u8; 64], false);
        }
        while let Some(r) = state.pop_repair() {
            assert_eq!(r.seed & SEED_INTERLEAVE_FLAG, 0);
        }

        // Server side with peer_v2 == false must also stay on v1.
        let s_cfg = test_cfg(FecMode::Fixed);
        let mut server = FecState::new(Some(&s_cfg), false);
        server.on_peer_fec_seen();
        assert!(server.tx_active());
        assert!(!server.v2_active());
        assert!(!server.can_send_telemetry(now, FecTelemetry::SIZE_BOUND));
    }

    #[test]
    fn delivery_settles_only_expired_holes_and_ignores_late_duplicates() {
        let mut dec = FecDecoder::new(&test_cfg(FecMode::Fixed));
        for id in [0, 2, 1, 4, 4, 6] {
            dec.on_source_received(id, Bytes::from_static(b"x"));
        }
        assert_eq!(dec.delivery().finalized_sources, 3);
        assert_eq!(dec.delivery().residual_sources, 0);
        let jump = u64::from(MAX_WINDOW_LEN) * 3 + 6;
        dec.on_source_received(jump, Bytes::from_static(b"x"));
        let settled = dec.delivery();
        assert_eq!(settled.finalized_sources, 7);
        assert_eq!(settled.residual_sources, 2);
        assert!(dec.on_source_received(3, Bytes::from_static(b"x")).0);
        assert_eq!(dec.delivery(), settled);
        dec.on_source_received(1 << 40, Bytes::from_static(b"x"));
        assert_eq!(
            dec.delivery().finalized_sources - dec.delivery().residual_sources,
            6
        );
    }

    #[test]
    fn delivery_reports_are_throttled_and_monotone() {
        let mut cfg = test_cfg(FecMode::Fixed);
        let enabled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        cfg.tx_gate = Some(enabled.clone());
        cfg.tx_v3_gate = Some(enabled);
        let mut client = FecState::new(Some(&cfg), true);
        let mut server = FecState::new(Some(&cfg), false);
        let t = Instant::now();
        assert_eq!(client.take_delivery(t), None);
        client
            .decoder
            .on_source_received(0, Bytes::from_static(b"x"));
        let first = client.take_delivery(t).unwrap();
        assert_eq!(first.finalized_sources, 1);
        client.decoder.record_stream_recovery(350);
        client.decoder.record_stream_recovery(0);
        assert_eq!(client.stats().useful_stream_bytes, 350);
        assert_eq!(client.take_delivery(t), None);
        let second = client.take_delivery(t + TELEMETRY_MIN_INTERVAL).unwrap();
        assert_eq!(second.timely_stream_sources, 1);
        assert_eq!(second.recovered_stream_sources, 2);
        assert_eq!(client.take_delivery(t + TELEMETRY_MIN_INTERVAL * 2), None);
        server.encoder.next_source_id = 4;
        server.on_delivery_received(t, second);
        server.on_delivery_received(t, first);
        server.on_delivery_received(
            t,
            FecDelivery {
                residual_sources: 1,
                ..second
            },
        );
        server.on_delivery_received(
            t,
            FecDelivery {
                timely_stream_sources: 3,
                ..second
            },
        );
        server.on_delivery_received(
            t,
            FecDelivery {
                finalized_sources: 5,
                ..second
            },
        );
        assert_eq!(server.stats().peer_delivery, Some(second));
    }

    #[test]
    fn bidirectional_telemetry_piggybacks_and_throttles() {
        let tx_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let tx_v2_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let c_cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            fixed_redundancy: 0.20,
            window_size: 16,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: Some(tx_gate),
            tx_v2_gate: Some(tx_v2_gate),
            tx_v3_gate: None,
        };
        let mut client = FecState::new(Some(&c_cfg), true);
        let t0 = Instant::now();

        // Client announces v2 once immediately.
        assert!(client.can_send_telemetry(t0, FecTelemetry::SIZE_BOUND));
        let first = client.take_telemetry(t0).expect("initial announce");
        assert_eq!(first.recovered_packets, 0);
        assert!(!client.can_send_telemetry(t0, FecTelemetry::SIZE_BOUND));

        // After recovery, throttled until TELEMETRY_MIN_INTERVAL elapses.
        client.decoder.recovered_packets = 5;
        client.decoder.suppressed_duplicates = 2;
        assert!(!client.can_send_telemetry(t0 + Duration::from_secs(1), FecTelemetry::SIZE_BOUND));
        let t1 = t0 + TELEMETRY_MIN_INTERVAL;
        assert!(client.can_send_telemetry(t1, FecTelemetry::SIZE_BOUND));
        let second = client.take_telemetry(t1).expect("throttled update");
        assert_eq!(second.recovered_packets, 5);
        assert_eq!(second.suppressed_duplicates, 2);

        // Server receiving telemetry enables v2 and stores monotonic peer counters.
        let s_cfg = test_cfg(FecMode::Adaptive);
        let mut server = FecState::new(Some(&s_cfg), false);
        assert!(!server.v2_active());
        server.on_telemetry_received(second);
        assert!(server.v2_active());
        assert_eq!(server.stats().peer_recovered_packets, 5);
        assert_eq!(server.stats().peer_suppressed_duplicates, 2);
        // Smaller stale packet must not regress counters.
        server.on_telemetry_received(FecTelemetry {
            recovered_packets: 2,
            suppressed_duplicates: 1,
        });
        assert_eq!(server.stats().peer_recovered_packets, 5);
        assert_eq!(server.stats().peer_suppressed_duplicates, 2);
    }

    #[test]
    fn take_feedback_does_not_spin_when_recovered_id_exceeds_32_past_cumulative_id() {
        let cfg = test_cfg(FecMode::Fixed);
        let mut dec = FecDecoder::new(&cfg);
        dec.cumulative_id = 0;
        dec.max_seen_id = Some(40);
        dec.recently_recovered.insert(35);
        dec.feedback_dirty = true;

        let fb = dec.take_feedback().expect("feedback should emit once");
        assert_eq!(fb.cumulative_id, 0);
        assert!(!dec.has_pending_feedback(), "must not spin on id 35");
        assert!(dec.recently_recovered.contains(&35));

        // Now test mixed IDs: {85, 120, 145} with cumulative_id = 100.
        let mut dec2 = FecDecoder::new(&cfg);
        dec2.cumulative_id = 100;
        dec2.max_seen_id = Some(150);
        dec2.recently_recovered.extend([85, 120, 145]);
        dec2.feedback_dirty = true;

        let fb1 = dec2.take_feedback().expect("first feedback for 85");
        assert_eq!(fb1.cumulative_id, 85);
        assert_ne!(fb1.recovered_mask & (1u32 << 0), 0);
        assert!(dec2.has_pending_feedback(), "120 must remain reportable");

        let fb2 = dec2.take_feedback().expect("second feedback for 120");
        assert_eq!(fb2.cumulative_id, 100);
        assert_ne!(fb2.recovered_mask & (1u32 << 20), 0);
        assert!(!dec2.has_pending_feedback(), "must not spin on 145");
        assert!(dec2.recently_recovered.contains(&145));
    }

    #[test]
    fn v3_stride3_recovers_nine_consecutive_burst_losses() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Fixed,
            max_redundancy: 0.50,
            fixed_redundancy: 0.50,
            window_size: 24,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: None,
            tx_v2_gate: None,
            tx_v3_gate: None,
        };
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);
        let payloads: Vec<Vec<u8>> = (0..24)
            .map(|i| vec![(i * 13 + 5) as u8; 60 + i * 9])
            .collect();
        let interleave = Interleave {
            stride: 3,
            v3: true,
        };
        for (id, p) in payloads.iter().enumerate() {
            enc.push_source_with_interleave(id as u64, p, 0.0, false, Some(interleave), true);
        }

        // Three equations per lane can recover three missing symbols per lane = 9 consecutive losses.
        let mut repairs = Vec::new();
        for _round in 0..3 {
            for lane in 0..3u8 {
                let repair = enc
                    .build_interleaved_repair(lane, interleave)
                    .expect("stride-3 repair");
                assert_ne!(repair.seed & SEED_INTERLEAVE_FLAG, 0);
                assert_ne!(repair.seed & SEED_V3_FLAG, 0);
                assert_eq!(repair_stride(repair.seed), 3);
                repairs.push(repair);
            }
        }
        for id in (0..24).filter(|id| !(6..=14).contains(id)) {
            let (dup, _) = dec.on_source_received(id as u64, Bytes::from(payloads[id].clone()));
            assert!(!dup);
        }
        let mut recovered = BTreeMap::new();
        for repair in repairs {
            for (id, bytes) in dec.on_repair_received(repair) {
                recovered.insert(id, bytes);
            }
        }
        assert_eq!(recovered.len(), 9);
        for id in 6..=14u64 {
            assert_eq!(&recovered[&id][..], &payloads[id as usize][..]);
        }
    }

    #[test]
    fn v3_stride4_window32_recovers_twelve_consecutive_burst_losses() {
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Fixed,
            max_redundancy: 0.50,
            fixed_redundancy: 0.50,
            window_size: 32,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: None,
            tx_v2_gate: None,
            tx_v3_gate: None,
        };
        let mut enc = FecEncoder::new(&cfg);
        let mut dec = FecDecoder::new(&cfg);
        let payloads: Vec<Vec<u8>> = (0..32)
            .map(|i| vec![(i * 29 + 7) as u8; 48 + i * 11])
            .collect();
        let interleave = Interleave {
            stride: 4,
            v3: true,
        };
        for (id, p) in payloads.iter().enumerate() {
            enc.push_source_with_interleave(id as u64, p, 0.0, false, Some(interleave), true);
        }

        // Four lanes x 3 equations recover 12 consecutive lost symbols in the 32-symbol window.
        let mut repairs = Vec::new();
        for _round in 0..3 {
            for lane in 0..4u8 {
                let repair = enc
                    .build_interleaved_repair(lane, interleave)
                    .expect("stride-4 repair");
                assert_eq!(repair_stride(repair.seed), 4);
                repairs.push(repair);
            }
        }
        for id in (0..32).filter(|id| !(8..=19).contains(id)) {
            let (dup, _) = dec.on_source_received(id as u64, Bytes::from(payloads[id].clone()));
            assert!(!dup);
        }
        let mut recovered = BTreeMap::new();
        for repair in repairs {
            for (id, bytes) in dec.on_repair_received(repair) {
                recovered.insert(id, bytes);
            }
        }
        assert_eq!(recovered.len(), 12);
        for id in 8..=19u64 {
            assert_eq!(&recovered[&id][..], &payloads[id as usize][..]);
        }
    }

    #[test]
    fn v2_compat_never_sets_v3_markers_or_announces() {
        let tx_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let tx_v2_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let tx_v3_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Fixed,
            max_redundancy: 0.50,
            fixed_redundancy: 0.50,
            window_size: 32,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: Some(tx_gate),
            tx_v2_gate: Some(tx_v2_gate),
            tx_v3_gate: Some(tx_v3_gate),
        };
        let mut state = FecState::new(Some(&cfg), true);
        state.on_peer_v2_seen();
        assert!(state.v2_active());
        assert!(!state.v3_active());
        assert!(!state.has_pending_v3_announce());
        state.controller.trigger_burst_for(10);
        for id in 0..28u64 {
            state.on_source_sent(id, &[0x44u8; 48], false);
        }
        while let Some(repair) = state.pop_repair() {
            if (repair.seed & SEED_INTERLEAVE_FLAG) != 0 {
                assert_eq!(repair_stride(repair.seed), 2, "v2 peers stay stride-2");
                assert_eq!(repair.seed & SEED_V3_FLAG, 0);
                assert_eq!(repair.seed & SEED_STRIDE_MASK, 0);
            }
            assert!(repair.window_len <= V2_MAX_WINDOW_LEN);
        }
    }

    #[test]
    fn v3_announce_enables_server_tx_and_stride_promotes_with_burst_length() {
        let c_tx = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let c_v2 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let c_v3 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            fixed_redundancy: 0.20,
            window_size: 32,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: Some(c_tx),
            tx_v2_gate: Some(c_v2),
            tx_v3_gate: Some(c_v3),
        };
        let mut client = FecState::new(Some(&cfg), true);
        assert!(client.v3_active());
        assert!(client.has_pending_v3_announce());
        assert!(client.take_v3_announce());
        assert!(!client.take_v3_announce());

        let s_cfg = FecConfig {
            enabled: true,
            mode: FecMode::Adaptive,
            max_redundancy: 0.35,
            fixed_redundancy: 0.20,
            window_size: 32,
            tail_repair: true,
            harq: true,
            initial_loss_rate: 0.0,
            tx_gate: None,
            tx_v2_gate: None,
            tx_v3_gate: None,
        };
        let mut server = FecState::new(Some(&s_cfg), false);
        assert!(!server.tx_active());
        server.on_v3_announce_received();
        assert!(server.tx_active());
        assert!(server.v2_active());
        assert!(server.v3_active());
        assert_eq!(server.controller.burst_stride(), 2);

        server.controller.trigger_burst_for(6);
        assert_eq!(server.controller.burst_stride(), 3);
        assert_eq!(
            server.controller.burst_hold_packets,
            BURST_HOLD_PACKETS_STRIDE_3
        );
        server.controller.trigger_burst_for(10);
        assert_eq!(server.controller.burst_stride(), 4);
        assert_eq!(
            server.controller.burst_hold_packets,
            BURST_HOLD_PACKETS_STRIDE_4
        );

        let rtt = Duration::from_millis(100);
        let now = Instant::now();
        for _ in 0..BURST_HOLD_PACKETS_STRIDE_4 {
            server
                .controller
                .on_physical_ack(now, 1200, rtt, rtt, false);
        }
        assert!(!server.controller.is_burst_mode());
        assert_eq!(server.controller.burst_stride(), 2);
    }

    #[test]
    fn repair_priority_bulk_repairs_yield_to_interactive_and_bulk_data() {
        let mut enc = FecEncoder::new(&test_cfg(FecMode::Fixed));
        let dummy = |base_id| FecRepair {
            base_id,
            window_len: 1,
            seed: 0,
            data: Bytes::from_static(&[0xaa]),
        };
        assert!(enc.enqueue_repair(dummy(10), false));
        assert!(enc.enqueue_repair(dummy(20), true));
        assert_eq!(enc.pop_repair().expect("urgent first").base_id, 20);
        assert_eq!(enc.pop_repair().expect("bulk second").base_id, 10);

        assert!(enc.enqueue_repair(dummy(30), false));
        // Bulk data may send two packets before the queued bulk repair is forced out.
        assert!(!enc.bulk_repair_due(true));
        enc.note_bulk_data_packet_sent();
        assert!(!enc.bulk_repair_due(true));
        enc.note_bulk_data_packet_sent();
        assert!(enc.bulk_repair_due(true));
        assert_eq!(
            enc.pop_bulk_repair().expect("forced bulk repair").base_id,
            30
        );
        assert!(enc.enqueue_repair(dummy(40), false));
        assert!(
            enc.bulk_repair_due(false),
            "bulk repair goes immediately when the bulk data queue drains"
        );
    }
}
