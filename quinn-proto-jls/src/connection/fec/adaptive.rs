//! Per-path control of proactive bulk repair. No change to HARQ or congestion control.
use super::{
    Duration, EFFICIENCY_GOODPUT_PLATEAU_RATIO, EFFICIENCY_GOODPUT_RECOVERY_RATIO,
    EFFICIENCY_HIGH_REPAIR_RATE, EFFICIENCY_MIN_REPAIR_PACKETS, EFFICIENCY_REPAIR_GROWTH_MIN,
    EFFICIENCY_REPAIR_LOSS_FLOOR, EFFICIENCY_REPAIR_LOSS_RATE, EFFICIENCY_REPAIR_LOSS_RATIO,
    EFFICIENCY_REPAIR_RATE_GROWTH_RATIO, FecController, FecDelivery, FecMode, Instant,
};

const REPORT_TTL: Duration = Duration::from_secs(6);
const MIN_SOURCES: u64 = 128;
const MIN_REPAIRS: u64 = 8;
const EFFICIENCY_FLOOR: f32 = 0.2;

/// Demand is measured on the packets being evaluated, not when their ACKs arrive.
#[derive(Default, Debug)]
struct Load {
    queued_packets: u32,
    queued_span: Option<(Instant, Instant)>,
    group_start: Option<u64>,
    group_end: Option<u64>,
    previous_group_rate: Option<f32>,
}

impl Load {
    fn record(&mut self, sent: Instant, backlogged: bool, group: Option<u64>, delivered: u64) {
        if backlogged {
            self.queued_packets = self.queued_packets.saturating_add(1);
            let (first, last) = self.queued_span.get_or_insert((sent, sent));
            *first = (*first).min(sent);
            *last = (*last).max(sent);
        }
        if let Some(total) = group {
            self.group_start
                .get_or_insert_with(|| total.wrapping_sub(delivered));
            self.group_end = Some(total);
        }
    }

    fn finish(
        &mut self,
        elapsed: Duration,
        data_packets: u32,
        goodput: f32,
        prev: f32,
    ) -> (bool, bool) {
        // One short burst can fill many GSO segments without persistent demand.
        let queued = std::mem::take(&mut self.queued_packets);
        let busy = self.queued_span.take().is_some_and(|(first, last)| {
            queued >= 12
                && queued >= data_packets.div_ceil(2)
                && last.duration_since(first) >= elapsed / 3
        });
        // Take group and local deltas over the same ACK interval. Never infer a
        // shift from a flat total alone: peers must absorb at least half the drop.
        let end = self.group_end.take();
        let rate = self
            .group_start
            .zip(end)
            .map(|(a, b)| b.wrapping_sub(a) as f32 / elapsed.as_secs_f32());
        self.group_start = end;
        let shift = self
            .previous_group_rate
            .zip(rate)
            .is_some_and(|(before, after)| {
                prev > 0.0
                    && goodput < prev * 0.90
                    && after >= before * 0.95
                    && (after - goodput) - (before - prev) >= (prev - goodput) * 0.5
            });
        self.previous_group_rate = rate;
        (busy, shift)
    }
}

impl super::FecState {
    pub(in crate::connection) fn observe_load(
        &mut self,
        packet: &super::super::SentPacket,
        member: Option<&crate::congestion::SharedPacerMember>,
        acked: bool,
    ) {
        if !self.rx_enabled || self.controller.mode != FecMode::Adaptive {
            return;
        }
        let delivered = if acked && !packet.fec_repair {
            u64::from(packet.size)
        } else {
            0
        };
        self.controller.adaptive.record_load(
            packet.time_sent,
            packet.bulk_backlogged,
            member.map(|m| m.record_delivery(delivered)),
            delivered,
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Pressure {
    RepairLoss,
    Plateau,
}

#[derive(Debug)]
struct RecoveryProbe {
    previous_scale: f32,
    nonrepair_loss: Option<f32>,
}

#[derive(Default, Debug)]
pub(super) struct Adaptive {
    load: Load,
    pub(super) backlogged: bool,
    pub(super) load_shift: bool,
    floor_since: Option<Instant>,
    probe_from: Option<RecoveryProbe>,
    pending: Option<Pressure>,
    applied: Option<Pressure>,
    baseline: Option<(Instant, FecDelivery)>,
    // Two steps in either direction, each 5% of the nominal bulk budget.
    trim: i8,
    usable_report: bool,
    declining: bool,
    pub(super) no_delivery: bool,
    pub(super) rtt_brakes: u64,
    pub(super) repair_backoffs: u64,
    pub(super) plateau_backoffs: u64,
}

impl Adaptive {
    pub(super) fn record_load(
        &mut self,
        sent: Instant,
        backlogged: bool,
        group: Option<u64>,
        delivered: u64,
    ) {
        self.load.record(sent, backlogged, group, delivered);
    }

    pub(super) fn floor_ms(&self, through: Option<Instant>) -> u64 {
        self.floor_since.zip(through).map_or(0, |(start, end)| {
            end.saturating_duration_since(start).as_millis() as u64
        })
    }

    pub(super) fn reset_path(&mut self) {
        *self = Self {
            rtt_brakes: self.rtt_brakes,
            repair_backoffs: self.repair_backoffs,
            plateau_backoffs: self.plateau_backoffs,
            ..Self::default()
        };
    }

    pub(super) fn expire(&mut self, now: Instant) {
        if self
            .baseline
            .is_some_and(|(at, _)| now.saturating_duration_since(at) > REPORT_TTL)
        {
            self.baseline = None;
            self.trim = 0;
            self.usable_report = false;
        }
    }
}

impl FecController {
    /// A single epoch of high loss is not evidence of a congested path. Compare
    /// repair loss with data loss and check whether extra repairs displaced data.
    pub(super) fn evaluate_repairs(
        &mut self,
        now: Instant,
        elapsed: Duration,
        nonrepair_loss: f32,
        repair_rate: f32,
        goodput: f32,
    ) {
        let (busy, shift) = self.adaptive.load.finish(
            elapsed,
            self.epoch_packets - self.epoch_repair_packets,
            goodput,
            self.prev_goodput_rate,
        );
        let comparable = busy && self.adaptive.backlogged && !shift;
        self.adaptive.backlogged = busy;
        self.adaptive.load_shift = shift;
        self.adjust_efficiency(nonrepair_loss, repair_rate, goodput, comparable);
        if self.efficiency_scale <= EFFICIENCY_FLOOR + f32::EPSILON {
            self.adaptive.floor_since.get_or_insert(now);
        } else {
            self.adaptive.floor_since = None;
        }
    }

    fn adjust_efficiency(
        &mut self,
        nonrepair_loss: f32,
        repair_rate: f32,
        goodput: f32,
        comparable: bool,
    ) {
        self.adaptive.no_delivery = self.epoch_lost_packets == self.epoch_packets;
        let enough = self.epoch_repair_packets >= EFFICIENCY_MIN_REPAIR_PACKETS;
        let selective = enough
            && self.repair_loss_rate >= EFFICIENCY_REPAIR_LOSS_FLOOR
            && self.repair_loss_rate >= nonrepair_loss * EFFICIENCY_REPAIR_LOSS_RATIO;
        // Share alone rises when the application stops feeding this sender.
        let growing = self.prev_repair_rate > 0.0
            && repair_rate > self.prev_repair_rate
            && (self.repair_packet_rate
                >= self.prev_repair_packet_rate + EFFICIENCY_REPAIR_GROWTH_MIN
                || repair_rate >= self.prev_repair_rate * EFFICIENCY_REPAIR_RATE_GROWTH_RATIO);
        let plateau = self.prev_goodput_rate > 0.0
            && goodput <= self.prev_goodput_rate * EFFICIENCY_GOODPUT_PLATEAU_RATIO;
        // Queue growth or an active policer is independent evidence even on a
        // quiet sender. Otherwise require sustained, comparable load.
        let queueing = self.is_congested();
        let declining = (comparable || queueing)
            && self.prev_goodput_rate > 0.0
            && goodput < self.prev_goodput_rate * 0.90;
        self.adaptive.declining = declining;
        let pressure = if selective
            || (enough
                && self.repair_loss_rate >= EFFICIENCY_REPAIR_LOSS_RATE
                && (declining || queueing))
        {
            Some(Pressure::RepairLoss)
        } else if enough
            && plateau
            && ((comparable && growing)
                || (queueing
                    && (growing || self.repair_packet_rate >= EFFICIENCY_HIGH_REPAIR_RATE)))
        {
            Some(Pressure::Plateau)
        } else {
            None
        };
        let delivered_data = self.epoch_goodput_bytes > 0;
        // A quiet sender's byte rate can vary with demand. Compare its data
        // loss instead, and only when both intervals have enough samples.
        let sampled_loss = (self.epoch_packets - self.epoch_repair_packets
            >= super::POLICER_MIN_EPOCH_PACKETS)
            .then_some(nonrepair_loss);
        if let Some(probe) = self.adaptive.probe_from.take() {
            let loss_jump = probe
                .nonrepair_loss
                .zip(sampled_loss)
                .is_some_and(|(before, after)| after >= before + 0.10);
            if pressure.is_some() || queueing || !delivered_data || declining || loss_jump {
                self.efficiency_scale = probe.previous_scale;
                self.efficiency_hold_epochs = 2;
            }
            if pressure.is_none() {
                return;
            }
        }
        if let Some(cause) = pressure {
            // Strong evidence gets an immediate cut. Ordinary pressure must
            // persist across two epochs; a flat, stable repair share is not enough.
            let severe = (selective && self.repair_loss_rate >= 0.75)
                || (growing && declining && goodput <= self.prev_goodput_rate * 0.85);
            let confirmed = self.adaptive.pending == Some(cause);
            self.adaptive.pending = Some(cause);
            self.adaptive.trim = self.adaptive.trim.min(0);
            if !confirmed && !severe {
                return;
            }
            let next = if severe {
                self.efficiency_scale * 0.5
            } else {
                self.efficiency_scale - 0.2
            };
            // Efficiency alone cannot switch off proactive protection. RTT,
            // policer and no-delivery brakes remain independent.
            let next = next.max(EFFICIENCY_FLOOR);
            self.efficiency_hold_epochs = 2;
            if self.efficiency_scale - next > f32::EPSILON {
                self.efficiency_scale = next;
                self.adaptive.applied = Some(cause);
                match cause {
                    Pressure::RepairLoss => self.adaptive.repair_backoffs += 1,
                    Pressure::Plateau => self.adaptive.plateau_backoffs += 1,
                }
            }
            return;
        }
        self.adaptive.pending = None;
        if self.efficiency_hold_epochs > 0 {
            self.efficiency_hold_epochs -= 1;
        } else if !queueing && !declining && delivered_data && self.efficiency_scale < 1.0 {
            // With changing or light demand, take a smaller, reversible step
            // instead of waiting indefinitely for local goodput to increase.
            let step = if !comparable {
                self.adaptive.probe_from = Some(RecoveryProbe {
                    previous_scale: self.efficiency_scale,
                    nonrepair_loss: sampled_loss,
                });
                0.05
            } else if self.prev_goodput_rate > 0.0
                && goodput >= self.prev_goodput_rate * EFFICIENCY_GOODPUT_RECOVERY_RATIO
            {
                0.2
            } else {
                0.1
            };
            self.efficiency_scale = (self.efficiency_scale + step).min(1.0);
            self.adaptive.applied = None;
        }
    }

    /// Only validated monotone snapshots reach this point. Never bootstrap from
    /// lifetime ratios, or use a delta spanning a migration or a long silence.
    pub(super) fn observe_delivery(&mut self, now: Instant, report: FecDelivery) {
        if self.mode != FecMode::Adaptive {
            return;
        }
        self.adaptive.expire(now);
        let Some((at, prev)) = self.adaptive.baseline else {
            self.adaptive.baseline = Some((now, report));
            return;
        };
        // Tolerate network jitter but do not let a burst of reports stack gains.
        if now.saturating_duration_since(at) < Duration::from_millis(1500) {
            return;
        }
        self.adaptive.baseline = Some((now, report));
        let sources = report.finalized_sources - prev.finalized_sources;
        let recovered = report.recovered_stream_sources - prev.recovered_stream_sources;
        self.adaptive.usable_report = sources >= MIN_SOURCES && recovered >= MIN_REPAIRS;
        if !self.adaptive.usable_report {
            self.adaptive.trim = 0;
            return;
        }
        let residual = (report.residual_sources - prev.residual_sources) as f64 / sources as f64;
        let timely =
            (report.timely_stream_sources - prev.timely_stream_sources) as f64 / recovered as f64;
        let step = if residual >= 0.05 && timely >= 0.85 && self.can_probe() {
            1
        } else if residual <= 0.01 && timely <= 0.5 {
            -1
        } else {
            -self.adaptive.trim.signum()
        };
        self.adaptive.trim = (self.adaptive.trim + step).clamp(-2, 2);
    }

    fn can_probe(&self) -> bool {
        !self.min_rtt.is_zero()
            && !self.latest_rtt.is_zero()
            && !self.is_congested()
            && !self.adaptive.declining
            && self.adaptive.backlogged
            && !self.adaptive.load_shift
            && self.adaptive.probe_from.is_none()
            && self.adaptive.pending.is_none()
            && self.efficiency_scale >= 1.0
            && self.prev_goodput_rate > 0.0
    }

    pub(super) fn feedback_scale(&self) -> f32 {
        if self.adaptive.trim > 0 && !self.can_probe() {
            return 1.0;
        }
        1.0 + f32::from(self.adaptive.trim) * 0.05
    }

    pub(super) fn feedback_ready(&self) -> bool {
        self.adaptive.usable_report
    }

    pub(super) fn rtt_brake(&self) -> f32 {
        if self.min_rtt.is_zero() {
            return 1.0;
        }
        let ratio = self.latest_rtt.as_secs_f32() / self.min_rtt.as_secs_f32();
        if ratio > 2.0 {
            0.0
        } else if ratio > 1.5 {
            0.5
        } else {
            1.0
        }
    }

    pub(super) fn bulk_reason(&self) -> &'static str {
        if self.mode == FecMode::Fixed {
            return "fixed";
        }
        if self.raw_target(false) == 0.0 {
            return "below_threshold";
        }
        if self.adaptive.no_delivery {
            return "no_delivery";
        }
        if self.rtt_brake() == 0.0 {
            return "rtt_stop";
        }
        if self.is_policer_active() {
            return "policer";
        }
        if self.rtt_brake() < 1.0 {
            return "rtt_brake";
        }
        if self.efficiency_scale < 1.0 {
            return match self.adaptive.applied {
                Some(Pressure::RepairLoss) => "repair_loss",
                Some(Pressure::Plateau) => "goodput_plateau",
                None => "recovering",
            };
        }
        if self.feedback_scale() > 1.0 {
            "delivery_probe"
        } else if self.feedback_scale() < 1.0 {
            "delivery_trim"
        } else {
            "baseline"
        }
    }
}
