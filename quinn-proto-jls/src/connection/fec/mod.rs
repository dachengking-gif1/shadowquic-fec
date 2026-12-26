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
    Duration, Instant,
    config::{FecConfig, FecMode},
    frame::{FecFeedback, FecRepair, FecTelemetry},
};

pub(super) mod gf256;

/// Extra bytes reserved inside 1-RTT packets when FEC TX is active so that
/// every generated `FEC_REPAIR` frame fits within `current_mtu`.
pub(super) const FEC_REPAIR_OVERHEAD: usize = 24;

/// Maximum queued repair frames awaiting transmission.
const MAX_PENDING_REPAIRS: usize = 8;

/// Maximum number of source symbols allowed in a single repair window.
const MAX_WINDOW_LEN: u8 = 24;

/// Internal length prefix bytes prepended to each source symbol before GF(256) coding.
const LEN_PREFIX: usize = 2;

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

/// Maximum incremental HARQ repair frames emitted in response to one feedback frame.
const MAX_HARQ_REPAIRS_PER_FEEDBACK: usize = 2;

/// Upper seed bit signaling stride-2 even/odd interleaved repair coding (FEC v2).
const SEED_INTERLEAVE_FLAG: u16 = 0x0100;

/// Consecutive physical losses (or contiguous `missing_mask` bits) that trigger burst mode.
const BURST_TRIGGER_CONSECUTIVE: u8 = 3;

/// Number of physical ACKs before burst-loss interleaved mode decays back to normal mode.
const BURST_HOLD_PACKETS: u16 = 64;

/// Minimum interval between piggybacked `FEC_TELEMETRY` updates after the initial announcement.
const TELEMETRY_MIN_INTERVAL: Duration = Duration::from_secs(2);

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
    prev_send_rate: f32,
    prev_delivery_rate: f32,
    prev_loss_rate: f32,
    policer_scale: f32,
    policer_hold_epochs: u8,
    policer_backoff_events: u64,
    consecutive_losses: u8,
    burst_hold_packets: u16,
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
            prev_send_rate: 0.0,
            prev_delivery_rate: 0.0,
            prev_loss_rate: 0.0,
            policer_scale: 1.0,
            policer_hold_epochs: 0,
            policer_backoff_events: 0,
            consecutive_losses: 0,
            burst_hold_packets: 0,
            burst_events: 0,
        }
    }

    pub(super) fn on_physical_ack(
        &mut self,
        now: Instant,
        bytes: u64,
        smoothed_rtt: Duration,
        min_rtt: Duration,
    ) {
        self.loss_ewma *= 0.96;
        self.consecutive_losses = 0;
        self.burst_hold_packets = self.burst_hold_packets.saturating_sub(1);
        self.update_rtt(smoothed_rtt, min_rtt);
        if self.epoch_start.is_none() {
            self.epoch_start = Some(now);
        }
        self.epoch_acked_bytes = self.epoch_acked_bytes.saturating_add(bytes);
        self.epoch_packets = self.epoch_packets.saturating_add(1);
        self.maybe_evaluate_epoch(now);
    }

    pub(super) fn on_physical_loss(
        &mut self,
        now: Instant,
        bytes: u64,
        smoothed_rtt: Duration,
        min_rtt: Duration,
    ) {
        self.loss_ewma = self.loss_ewma * 0.96 + 0.04;
        self.consecutive_losses = self.consecutive_losses.saturating_add(1);
        if self.consecutive_losses >= BURST_TRIGGER_CONSECUTIVE {
            self.trigger_burst();
        }
        self.update_rtt(smoothed_rtt, min_rtt);
        if self.epoch_start.is_none() {
            self.epoch_start = Some(now);
        }
        self.epoch_lost_bytes = self.epoch_lost_bytes.saturating_add(bytes);
        self.epoch_packets = self.epoch_packets.saturating_add(1);
        self.maybe_evaluate_epoch(now);
    }

    pub(super) fn trigger_burst(&mut self) {
        if self.burst_hold_packets == 0 {
            self.burst_events = self.burst_events.saturating_add(1);
        }
        self.burst_hold_packets = BURST_HOLD_PACKETS;
    }

    pub(super) fn is_burst_mode(&self) -> bool {
        self.burst_hold_packets > 0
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

        if elapsed > POLICER_MAX_EPOCH_GAP {
            self.prev_send_rate = 0.0;
            self.policer_scale = (self.policer_scale + 0.25).min(1.0);
        } else if self.prev_send_rate > 0.0 {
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
                let step = if epoch_loss < 0.03 || (rate_pushed && (delta_d / delta_s) >= 0.55) {
                    0.25
                } else {
                    0.125
                };
                self.policer_scale = (self.policer_scale + step).min(1.0);
            }
        }

        self.prev_send_rate = send_rate;
        self.prev_delivery_rate = delivery_rate;
        self.prev_loss_rate = epoch_loss;
        self.epoch_start = Some(now);
        self.epoch_acked_bytes = 0;
        self.epoch_lost_bytes = 0;
        self.epoch_packets = 0;
    }

    fn update_rtt(&mut self, smoothed_rtt: Duration, min_rtt: Duration) {
        if smoothed_rtt > Duration::ZERO {
            self.latest_rtt = smoothed_rtt;
        }
        if min_rtt > Duration::ZERO {
            self.min_rtt = min_rtt;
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

    pub(super) fn is_congested(&self) -> bool {
        let rtt_congested = self.min_rtt > Duration::ZERO
            && self.latest_rtt > Duration::ZERO
            && (self.latest_rtt.as_secs_f32() / self.min_rtt.as_secs_f32()) > CONGESTION_RTT_RATIO;
        rtt_congested || self.is_policer_active()
    }

    pub(super) fn on_path_migrated(&mut self) {
        self.latest_rtt = Duration::ZERO;
        self.min_rtt = Duration::ZERO;
        self.loss_ewma *= 0.5;
        self.epoch_start = None;
        self.epoch_acked_bytes = 0;
        self.epoch_lost_bytes = 0;
        self.epoch_packets = 0;
        self.prev_send_rate = 0.0;
        self.prev_delivery_rate = 0.0;
        self.prev_loss_rate = 0.0;
        self.policer_scale = 1.0;
        self.policer_hold_epochs = 0;
        self.consecutive_losses = 0;
        self.burst_hold_packets = 0;
    }

    pub(super) fn target_redundancy(&self) -> f32 {
        self.target_redundancy_for(false)
    }

    pub(super) fn target_redundancy_for(&self, is_interactive: bool) -> f32 {
        match self.mode {
            FecMode::Fixed => self.fixed_redundancy.min(self.max_redundancy),
            FecMode::Adaptive => {
                let (floor, mult) = if is_interactive {
                    (INTERACTIVE_LOSS_FLOOR, 1.6)
                } else {
                    (0.02, 1.25)
                };
                if self.loss_ewma < floor {
                    return 0.0;
                }
                let mut raw = (self.loss_ewma * mult).min(self.max_redundancy);
                if self.min_rtt > Duration::ZERO && self.latest_rtt > Duration::ZERO {
                    let ratio = self.latest_rtt.as_secs_f32() / self.min_rtt.as_secs_f32();
                    if ratio > 2.0 {
                        return 0.0;
                    }
                    if ratio > 1.5 {
                        raw *= 0.5;
                    }
                }
                if self.policer_scale <= 0.0 {
                    return 0.0;
                }
                let pscale = if is_interactive {
                    self.policer_scale.max(0.5)
                } else {
                    self.policer_scale
                };
                raw * pscale
            }
        }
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
    pending_repairs: VecDeque<FecRepair>,
    debt: f32,
    unprotected_tail_count: u8,
    harq_last_feedback_base: Option<u64>,
    harq_last_missing_mask: u32,
    acked_or_recovered: BTreeSet<u64>,
    dropped_oversized_repairs: u64,
    last_was_interactive: bool,
}

impl FecEncoder {
    pub(super) fn new(cfg: &FecConfig) -> Self {
        Self {
            base_window_size: cfg.window_size.clamp(2, MAX_WINDOW_LEN) as usize,
            tail_repair: cfg.tail_repair,
            harq: cfg.harq,
            window: VecDeque::new(),
            next_source_id: 0,
            repair_seed: 0,
            interleave_lane: 0,
            burst_interleave_repairs: 0,
            pending_repairs: VecDeque::new(),
            debt: 0.0,
            unprotected_tail_count: 0,
            harq_last_feedback_base: None,
            harq_last_missing_mask: 0,
            acked_or_recovered: BTreeSet::new(),
            dropped_oversized_repairs: 0,
            last_was_interactive: false,
        }
    }

    pub(super) fn next_source_id(&self) -> u64 {
        self.next_source_id
    }

    pub(super) fn has_pending_repair(&self) -> bool {
        !self.pending_repairs.is_empty()
    }

    pub(super) fn peek_repair_encoded_size(&self) -> Option<usize> {
        self.pending_repairs.front().map(FecRepair::encoded_size)
    }

    pub(super) fn pop_repair(&mut self) -> Option<FecRepair> {
        self.pending_repairs.pop_front()
    }

    pub(super) fn drop_oversized_repairs(&mut self, max_frame_space: usize) {
        let before = self.pending_repairs.len();
        self.pending_repairs
            .retain(|r| r.encoded_size() <= max_frame_space);
        self.dropped_oversized_repairs += (before - self.pending_repairs.len()) as u64;
    }

    pub(super) fn is_confirmed_recovered(&self, sid: u64) -> bool {
        self.acked_or_recovered.contains(&sid)
    }

    pub(super) fn push_source(
        &mut self,
        id: u64,
        raw: &[u8],
        redundancy: f32,
        is_interactive: bool,
        use_interleave: bool,
    ) {
        if raw.len() > u16::MAX as usize {
            return;
        }
        if id >= self.next_source_id {
            self.next_source_id = id + 1;
        }
        self.last_was_interactive = is_interactive;
        self.window.push_back(SourceSymbol {
            id,
            encoded: wrap_source(raw),
        });
        let active_window = if use_interleave {
            MAX_WINDOW_LEN as usize
        } else {
            self.base_window_size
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
        while self.debt >= 1.0 && self.pending_repairs.len() < MAX_PENDING_REPAIRS {
            self.debt -= 1.0;
            let repair = if use_interleave && !is_interactive && self.window.len() >= 6 {
                let lane = self.interleave_lane;
                self.interleave_lane ^= 1;
                self.build_interleaved_repair_for_lane(lane)
                    .or_else(|| self.build_repair_over_tail(span))
            } else {
                self.build_repair_over_tail(span)
            };
            if let Some(repair) = repair {
                self.pending_repairs.push_back(repair);
                self.unprotected_tail_count = 0;
            }
        }
    }

    fn build_interleaved_repair_for_lane(&mut self, lane: u64) -> Option<FecRepair> {
        let parity = lane & 1;
        let mut indices: Vec<usize> = self
            .window
            .iter()
            .enumerate()
            .filter_map(|(i, s)| ((s.id & 1) == parity).then_some(i))
            .collect();
        if indices.len() < 2 {
            return None;
        }
        let last_id = self.window.get(*indices.last()?)?.id;
        while indices.len() > 2 {
            let first_id = self.window.get(indices[0])?.id;
            let span = (last_id.saturating_sub(first_id) / 2).saturating_add(1);
            if span <= MAX_WINDOW_LEN as u64 {
                break;
            }
            indices.remove(0);
        }
        let base_id = self.window.get(indices[0])?.id;
        let window_len = ((last_id.saturating_sub(base_id) / 2).saturating_add(1)) as u8;
        if window_len == 0 || window_len > MAX_WINDOW_LEN {
            return None;
        }
        let max_len = indices
            .iter()
            .filter_map(|&i| self.window.get(i).map(|s| s.encoded.len()))
            .max()?;
        let seed = (self.repair_seed & 0x7f) | SEED_INTERLEAVE_FLAG;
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
        if !self.tail_repair || self.unprotected_tail_count == 0 || !self.pending_repairs.is_empty()
        {
            return;
        }
        let threshold = if self.last_was_interactive {
            INTERACTIVE_LOSS_FLOOR
        } else {
            0.03
        };
        let active = match mode {
            FecMode::Fixed => fixed_redundancy > 0.0,
            FecMode::Adaptive => loss_rate >= threshold,
        };
        if !active {
            return;
        }
        let span = self.window.len().min(TAIL_REPAIR_SPAN);
        if let Some(repair) = self.build_repair_over_tail(span) {
            self.pending_repairs.push_back(repair);
            self.unprotected_tail_count = 0;
        }
    }

    fn build_repair_over_tail(&mut self, count: usize) -> Option<FecRepair> {
        let len = self.window.len();
        if len == 0 || count == 0 {
            return None;
        }
        let start = len.saturating_sub(count);
        let slice_iter = self.window.range(start..len);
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
        let _ = slice_iter;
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
                let mut missing_in_window = 0usize;
                let mut missing_even = false;
                let mut missing_odd = false;
                for bit in 0..32u32 {
                    if (fb.missing_mask & (1u32 << bit)) != 0 {
                        let id = fb.cumulative_id + u64::from(bit);
                        if self.window.iter().any(|s| s.id == id) {
                            missing_in_window += 1;
                            if (id & 1) == 0 {
                                missing_even = true;
                            } else {
                                missing_odd = true;
                            }
                        }
                    }
                }
                let interleave_harq = v2_active && (use_interleave || burst_detected);
                let to_send = missing_in_window.min(MAX_HARQ_REPAIRS_PER_FEEDBACK);
                let mut lanes = Vec::with_capacity(2);
                if missing_even {
                    lanes.push(0u64);
                }
                if missing_odd {
                    lanes.push(1u64);
                }
                for i in 0..to_send {
                    if self.pending_repairs.len() >= MAX_PENDING_REPAIRS {
                        break;
                    }
                    let repair = if interleave_harq && !lanes.is_empty() {
                        let lane = lanes[i % lanes.len()];
                        self.build_interleaved_repair_for_lane(lane)
                            .or_else(|| self.build_repair_over_tail(self.window.len()))
                    } else {
                        self.build_repair_over_tail(self.window.len())
                    };
                    if let Some(repair) = repair {
                        self.pending_repairs.push_back(repair);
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
        let stride: u64 = if (repair.seed & SEED_INTERLEAVE_FLAG) != 0 {
            2
        } else {
            1
        };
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

    fn advance_and_prune(&mut self) {
        let span = self.window_size.max(MAX_WINDOW_LEN as usize);
        if let Some(max_seen) = self.max_seen_id {
            let floor = max_seen.saturating_sub((span * 3) as u64);
            if self.cumulative_id < floor {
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
        // Pull `base` back by up to 16 IDs when `advance_and_prune` already moved
        // `cumulative_id` past a freshly FEC-recovered packet, while keeping at least
        // 16 bits available from `cumulative_id` onward for active missing gaps.
        let min_base = self.cumulative_id.saturating_sub(16);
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
    tx_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    tx_v2_gate: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    mode: FecMode,
    fixed_redundancy: f32,
    harq: bool,
    harq_cancelled_streams: u64,
    suppressed_congestion_events: u64,
    telemetry_announced: bool,
    last_telemetry_sent: Option<Instant>,
    last_telemetry_recovered: u64,
    last_telemetry_suppressed: u64,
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
            tx_gate: cfg.tx_gate.clone(),
            tx_v2_gate: cfg.tx_v2_gate.clone(),
            mode: cfg.mode,
            fixed_redundancy: cfg.fixed_redundancy,
            harq: cfg.harq,
            harq_cancelled_streams: 0,
            suppressed_congestion_events: 0,
            telemetry_announced: false,
            last_telemetry_sent: None,
            last_telemetry_recovered: 0,
            last_telemetry_suppressed: 0,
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

    pub(super) fn has_pending_repair(&self) -> bool {
        self.tx_active() && self.encoder.has_pending_repair()
    }

    pub(super) fn peek_repair_encoded_size(&self) -> Option<usize> {
        self.encoder.peek_repair_encoded_size()
    }

    pub(super) fn pop_repair(&mut self) -> Option<FecRepair> {
        self.encoder.pop_repair()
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
    ) {
        if self.rx_enabled {
            self.controller
                .on_physical_ack(now, bytes, smoothed_rtt, min_rtt);
        }
    }

    pub(super) fn on_physical_loss(
        &mut self,
        now: Instant,
        bytes: u64,
        smoothed_rtt: Duration,
        min_rtt: Duration,
    ) {
        if self.rx_enabled {
            self.controller
                .on_physical_loss(now, bytes, smoothed_rtt, min_rtt);
        }
    }

    pub(super) fn next_source_id(&self) -> u64 {
        self.encoder.next_source_id()
    }

    pub(super) fn on_source_sent(&mut self, id: u64, raw: &[u8], is_interactive: bool) {
        let redundancy = self.controller.target_redundancy_for(is_interactive);
        let use_interleave = self.v2_active() && self.controller.is_burst_mode();
        self.encoder
            .push_source(id, raw, redundancy, is_interactive, use_interleave);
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
            self.on_peer_v2_seen();
        }
        self.decoder.on_repair_received(repair)
    }

    pub(super) fn on_feedback(&mut self, fb: FecFeedback) -> Vec<u64> {
        let v2_active = self.v2_active();
        let use_interleave = v2_active && self.controller.is_burst_mode();
        let (recovered, burst_detected) = self.encoder.on_feedback(fb, v2_active, use_interleave);
        if burst_detected {
            self.controller.trigger_burst();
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
            ctrl.on_physical_ack(now, 1200, Duration::from_millis(105), min_rtt);
        }
        assert_eq!(ctrl.target_redundancy(), 0.0);

        // 20% random loss, stable RTT -> elevated redundancy near 20-25%
        for i in 0..200 {
            if i % 5 == 0 {
                ctrl.on_physical_loss(now, 1200, Duration::from_millis(110), min_rtt);
            } else {
                ctrl.on_physical_ack(now, 1200, Duration::from_millis(110), min_rtt);
            }
        }
        let steady = ctrl.target_redundancy();
        assert!(
            (0.20..=0.25).contains(&steady),
            "expected ~0.20..=0.25 at 20% loss, got {steady}"
        );

        // RTT inflation 1.7x -> congestion brake halves redundancy
        ctrl.on_physical_ack(now, 1200, Duration::from_millis(170), min_rtt);
        let braked = ctrl.target_redundancy();
        assert!(braked < steady * 0.6 && braked > 0.05, "got {braked}");

        // Severe RTT inflation 2.2x -> brake cuts redundancy to 0
        ctrl.on_physical_ack(now, 1200, Duration::from_millis(220), min_rtt);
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
            ctrl.on_physical_ack(now, 1200, Duration::from_millis(105), min_rtt);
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
                ctrl.on_physical_loss(t, pkt_bytes, rtt, rtt);
            } else {
                ctrl.on_physical_ack(t, pkt_bytes, rtt, rtt);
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

        let (confirmed, _) = enc.on_feedback(fb, false, false);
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
        let (confirmed, _) = enc.on_feedback(fb, false, false);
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

        ctrl.on_physical_loss(now, 1200, rtt, rtt);
        ctrl.on_physical_loss(now, 1200, rtt, rtt);
        assert!(!ctrl.is_burst_mode());
        ctrl.on_physical_loss(now, 1200, rtt, rtt);
        assert!(ctrl.is_burst_mode());
        assert_eq!(ctrl.burst_events(), 1);

        // Decay after BURST_HOLD_PACKETS ACKs.
        for _ in 0..BURST_HOLD_PACKETS {
            ctrl.on_physical_ack(now, 1200, rtt, rtt);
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
}
