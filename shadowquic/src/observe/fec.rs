//! Live per-process registry and 24-hour history of 1-RTT GF(256) FEC + HARQ telemetry.

use std::sync::OnceLock;
use std::time::Instant;

use serde::Serialize;

const MAX_HISTORY_SAMPLES: usize = 1440; // 24h at 60s cadence

/// Return process uptime in seconds since the first call to `mark_started` / `uptime_secs`.
pub fn uptime_secs() -> u64 {
    static STARTED: OnceLock<Instant> = OnceLock::new();
    STARTED.get_or_init(Instant::now).elapsed().as_secs()
}

/// Settled source IDs and STREAM repairs, for one receive direction.
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct DeliveryMetrics {
    pub finalized_sources: u64,
    pub residual_sources: u64,
    pub recovered_stream_sources: u64,
    pub timely_stream_sources: u64,
    pub residual_loss_rate: Option<f64>,
    pub timely_repair_rate: Option<f64>,
}

/// Counts are cumulative in snapshots and interval deltas in history.
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct FecMetrics {
    pub local: DeliveryMetrics,
    pub peer: DeliveryMetrics,
    pub udp_tx_bytes: u64,
    pub fec_overhead_tx_bytes: u64,
    pub fec_repair_tx_bytes: u64,
    pub fec_repair_rx_bytes: u64,
    pub useful_stream_rx_bytes: u64,
    pub local_repair_yield: Option<f64>,
    pub repair_loss_backoffs: u64,
    pub plateau_backoffs: u64,
    pub rtt_brakes: u64,
    pub overhead_rate: Option<f64>,
}

/// One sending connection; never combine maxima from different paths into a decision.
#[derive(Debug, Clone, Serialize)]
pub struct BulkControl {
    pub connection: u64,
    pub reason: &'static str,
    pub raw_target: f32,
    pub target: f32,
    pub feedback_ready: bool,
    pub feedback_scale: f32,
    pub efficiency_scale: f32,
    pub efficiency_floor_ms: u64,
    pub bulk_backlogged: bool,
    pub load_shift: bool,
}

/// Aggregated FEC + HARQ counters exposed by `GET /api/v1/fec_stats`.
#[derive(Debug, Default, Clone, Serialize)]
pub struct FecStatsSnapshot {
    pub bulk_control: Vec<BulkControl>,
    pub metrics: FecMetrics,
    pub active_connections: usize,
    pub active_fec_connections: usize,
    pub max_loss_ewma: f32,
    pub max_target_redundancy: f32,
    pub fec_src_tx: u64,
    pub fec_repair_tx: u64,
    pub fec_feedback_tx: u64,
    pub fec_src_rx: u64,
    pub fec_repair_rx: u64,
    pub fec_feedback_rx: u64,
    pub recovered_packets: u64,
    pub harq_cancelled_streams: u64,
    pub suppressed_duplicates: u64,
    pub dropped_oversized_repairs: u64,
    pub suppressed_congestion_events: u64,
    pub policer_backoff_events: u64,
    pub peer_recovered_packets: u64,
    pub peer_suppressed_duplicates: u64,
    pub burst_interleave_repairs: u64,
    pub burst_events: u64,
    pub repair_packets_lost: u64,
    pub efficiency_backoff_events: u64,
    pub max_repair_packet_rate: f32,
    pub max_repair_loss_rate: f32,
    pub total_goodput_bps: u64,
    pub total_bbr_bandwidth_bps: u64,
    pub max_bbr_bandwidth_bps: u64,
    pub min_rtt_ms: f32,
}

/// One 60-second time-series point exposed by `GET /api/v1/fec_history`.
#[derive(Debug, Default, Clone, Serialize)]
pub struct FecHistorySample {
    pub ts_unix: u64,
    pub metrics: FecMetrics,
    pub active_connections: usize,
    pub active_fec_connections: usize,
    pub max_loss_ewma: f32,
    pub max_target_redundancy: f32,
    pub fec_src_tx_delta: u64,
    pub fec_repair_tx_delta: u64,
    pub recovered_delta: u64,
    pub harq_cancelled_delta: u64,
    pub suppressed_congestion_delta: u64,
    pub policer_backoff_delta: u64,
    pub peer_recovered_delta: u64,
    pub burst_interleave_delta: u64,
    pub repair_lost_delta: u64,
    pub efficiency_backoff_delta: u64,
    pub total_goodput_bps: u64,
    pub total_bbr_bandwidth_bps: u64,
}

#[cfg(feature = "shadowquic-quinn")]
mod inner {
    use std::{
        collections::{HashMap, VecDeque},
        sync::{Mutex, OnceLock},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::{
        DeliveryMetrics, FecHistorySample, FecMetrics, FecStatsSnapshot, MAX_HISTORY_SAMPLES,
    };

    fn rate(part: u64, total: u64) -> Option<f64> {
        (total > 0).then(|| part as f64 / total as f64)
    }

    impl DeliveryMetrics {
        fn add(&mut self, d: quinn_proto::FecDelivery) {
            self.finalized_sources = self.finalized_sources.saturating_add(d.finalized_sources);
            self.residual_sources = self.residual_sources.saturating_add(d.residual_sources);
            self.recovered_stream_sources = self
                .recovered_stream_sources
                .saturating_add(d.recovered_stream_sources);
            self.timely_stream_sources = self
                .timely_stream_sources
                .saturating_add(d.timely_stream_sources);
        }

        fn since(self, prev: Self) -> Self {
            let finalized_sources = self
                .finalized_sources
                .saturating_sub(prev.finalized_sources);
            let residual_sources = self.residual_sources.saturating_sub(prev.residual_sources);
            let recovered_stream_sources = self
                .recovered_stream_sources
                .saturating_sub(prev.recovered_stream_sources);
            let timely_stream_sources = self
                .timely_stream_sources
                .saturating_sub(prev.timely_stream_sources);
            Self {
                finalized_sources,
                residual_sources,
                recovered_stream_sources,
                timely_stream_sources,
                residual_loss_rate: rate(residual_sources, finalized_sources),
                timely_repair_rate: rate(timely_stream_sources, recovered_stream_sources),
            }
        }
    }

    impl FecMetrics {
        fn add_conn(&mut self, s: &quinn::ConnectionStats) {
            self.useful_stream_rx_bytes = self
                .useful_stream_rx_bytes
                .saturating_add(s.fec.useful_stream_bytes);
            self.fec_repair_rx_bytes = self
                .fec_repair_rx_bytes
                .saturating_add(s.frame_rx.fec_repair_bytes);
            self.repair_loss_backoffs = self
                .repair_loss_backoffs
                .saturating_add(s.fec.repair_backoffs);
            self.plateau_backoffs = self.plateau_backoffs.saturating_add(s.fec.plateau_backoffs);
            self.rtt_brakes = self.rtt_brakes.saturating_add(s.fec.rtt_brakes);
            self.local.add(s.fec.delivery);
            if let Some(peer) = s.fec.peer_delivery {
                self.peer.add(peer);
            }
            self.udp_tx_bytes = self.udp_tx_bytes.saturating_add(s.udp_tx.bytes);
            self.fec_overhead_tx_bytes = self
                .fec_overhead_tx_bytes
                .saturating_add(s.frame_tx.fec_overhead_bytes);
            self.fec_repair_tx_bytes = self
                .fec_repair_tx_bytes
                .saturating_add(s.frame_tx.fec_repair_bytes);
        }

        // Divide only after summing connections and subtracting the interval baseline.
        fn since(self, prev: Self) -> Self {
            let udp_tx_bytes = self.udp_tx_bytes.saturating_sub(prev.udp_tx_bytes);
            let fec_overhead_tx_bytes = self
                .fec_overhead_tx_bytes
                .saturating_sub(prev.fec_overhead_tx_bytes);
            let useful_stream_rx_bytes = self
                .useful_stream_rx_bytes
                .saturating_sub(prev.useful_stream_rx_bytes);
            let fec_repair_rx_bytes = self
                .fec_repair_rx_bytes
                .saturating_sub(prev.fec_repair_rx_bytes);
            Self {
                useful_stream_rx_bytes,
                fec_repair_rx_bytes,
                local_repair_yield: rate(useful_stream_rx_bytes, fec_repair_rx_bytes),
                repair_loss_backoffs: self
                    .repair_loss_backoffs
                    .saturating_sub(prev.repair_loss_backoffs),
                plateau_backoffs: self.plateau_backoffs.saturating_sub(prev.plateau_backoffs),
                rtt_brakes: self.rtt_brakes.saturating_sub(prev.rtt_brakes),
                local: self.local.since(prev.local),
                peer: self.peer.since(prev.peer),
                udp_tx_bytes,
                fec_overhead_tx_bytes,
                fec_repair_tx_bytes: self
                    .fec_repair_tx_bytes
                    .saturating_sub(prev.fec_repair_tx_bytes),
                overhead_rate: rate(fec_overhead_tx_bytes, udp_tx_bytes),
            }
        }
    }

    #[derive(Default)]
    struct ClosedFecTotals {
        metrics: FecMetrics,
        fec_src_tx: u64,
        fec_repair_tx: u64,
        fec_feedback_tx: u64,
        fec_src_rx: u64,
        fec_repair_rx: u64,
        fec_feedback_rx: u64,
        recovered_packets: u64,
        harq_cancelled_streams: u64,
        suppressed_duplicates: u64,
        dropped_oversized_repairs: u64,
        suppressed_congestion_events: u64,
        policer_backoff_events: u64,
        peer_recovered_packets: u64,
        peer_suppressed_duplicates: u64,
        burst_interleave_repairs: u64,
        burst_events: u64,
        repair_packets_lost: u64,
        efficiency_backoff_events: u64,
    }

    impl ClosedFecTotals {
        fn add_conn(&mut self, s: &quinn::ConnectionStats) {
            self.metrics.add_conn(s);
            self.fec_src_tx += s.frame_tx.fec_src;
            self.fec_repair_tx += s.frame_tx.fec_repair;
            self.fec_feedback_tx += s.frame_tx.fec_feedback;
            self.fec_src_rx += s.frame_rx.fec_src;
            self.fec_repair_rx += s.frame_rx.fec_repair;
            self.fec_feedback_rx += s.frame_rx.fec_feedback;
            self.recovered_packets += s.fec.recovered_packets;
            self.harq_cancelled_streams += s.fec.harq_cancelled_streams;
            self.suppressed_duplicates += s.fec.suppressed_duplicates;
            self.dropped_oversized_repairs += s.fec.dropped_oversized_repairs;
            self.suppressed_congestion_events += s.fec.suppressed_congestion_events;
            self.policer_backoff_events += s.fec.policer_backoff_events;
            self.peer_recovered_packets += s.fec.peer_recovered_packets;
            self.peer_suppressed_duplicates += s.fec.peer_suppressed_duplicates;
            self.burst_interleave_repairs += s.fec.burst_interleave_repairs;
            self.burst_events += s.fec.burst_events;
            self.repair_packets_lost += s.fec.repair_packets_lost;
            self.efficiency_backoff_events += s.fec.efficiency_backoff_events;
        }
    }

    #[derive(Default)]
    struct RegistryState {
        next_id: u64,
        active: HashMap<u64, quinn::Connection>,
        closed: ClosedFecTotals,
        history: VecDeque<FecHistorySample>,
        prev_totals: Option<FecStatsSnapshot>,
    }

    impl RegistryState {
        fn build_snapshot(&self) -> FecStatsSnapshot {
            let mut out = FecStatsSnapshot {
                bulk_control: Vec::new(),
                metrics: self.closed.metrics,
                active_connections: self.active.len(),
                active_fec_connections: 0,
                max_loss_ewma: 0.0,
                max_target_redundancy: 0.0,
                fec_src_tx: self.closed.fec_src_tx,
                fec_repair_tx: self.closed.fec_repair_tx,
                fec_feedback_tx: self.closed.fec_feedback_tx,
                fec_src_rx: self.closed.fec_src_rx,
                fec_repair_rx: self.closed.fec_repair_rx,
                fec_feedback_rx: self.closed.fec_feedback_rx,
                recovered_packets: self.closed.recovered_packets,
                harq_cancelled_streams: self.closed.harq_cancelled_streams,
                suppressed_duplicates: self.closed.suppressed_duplicates,
                dropped_oversized_repairs: self.closed.dropped_oversized_repairs,
                suppressed_congestion_events: self.closed.suppressed_congestion_events,
                policer_backoff_events: self.closed.policer_backoff_events,
                peer_recovered_packets: self.closed.peer_recovered_packets,
                peer_suppressed_duplicates: self.closed.peer_suppressed_duplicates,
                burst_interleave_repairs: self.closed.burst_interleave_repairs,
                burst_events: self.closed.burst_events,
                repair_packets_lost: self.closed.repair_packets_lost,
                efficiency_backoff_events: self.closed.efficiency_backoff_events,
                max_repair_packet_rate: 0.0,
                max_repair_loss_rate: 0.0,
                total_goodput_bps: 0,
                total_bbr_bandwidth_bps: 0,
                max_bbr_bandwidth_bps: 0,
                min_rtt_ms: 0.0,
            };
            let mut min_rtt = f32::INFINITY;
            for (&connection, conn) in &self.active {
                let s = conn.stats();
                if s.fec.tx_active {
                    out.bulk_control.push(super::BulkControl {
                        connection,
                        reason: s.fec.bulk_reason,
                        raw_target: s.fec.raw_target,
                        target: s.fec.target_redundancy,
                        feedback_ready: s.fec.feedback_ready,
                        feedback_scale: s.fec.feedback_scale,
                        efficiency_scale: s.fec.efficiency_scale,
                        efficiency_floor_ms: s.fec.efficiency_floor_ms,
                        bulk_backlogged: s.fec.bulk_backlogged,
                        load_shift: s.fec.load_shift,
                    });
                }
                out.metrics.add_conn(&s);
                if s.fec.tx_active || s.frame_rx.fec_src > 0 {
                    out.active_fec_connections += 1;
                }
                if s.fec.loss_ewma > out.max_loss_ewma {
                    out.max_loss_ewma = s.fec.loss_ewma;
                }
                if s.fec.target_redundancy > out.max_target_redundancy {
                    out.max_target_redundancy = s.fec.target_redundancy;
                }
                let bw = s.path.bandwidth_estimate.unwrap_or(0);
                out.total_bbr_bandwidth_bps = out.total_bbr_bandwidth_bps.saturating_add(bw);
                if bw > out.max_bbr_bandwidth_bps {
                    out.max_bbr_bandwidth_bps = bw;
                }
                if !s.path.rtt.is_zero() {
                    let rtt_ms = s.path.rtt.as_secs_f32() * 1000.0;
                    if rtt_ms < min_rtt {
                        min_rtt = rtt_ms;
                    }
                }
                out.fec_src_tx += s.frame_tx.fec_src;
                out.fec_repair_tx += s.frame_tx.fec_repair;
                out.fec_feedback_tx += s.frame_tx.fec_feedback;
                out.fec_src_rx += s.frame_rx.fec_src;
                out.fec_repair_rx += s.frame_rx.fec_repair;
                out.fec_feedback_rx += s.frame_rx.fec_feedback;
                out.recovered_packets += s.fec.recovered_packets;
                out.harq_cancelled_streams += s.fec.harq_cancelled_streams;
                out.suppressed_duplicates += s.fec.suppressed_duplicates;
                out.dropped_oversized_repairs += s.fec.dropped_oversized_repairs;
                out.suppressed_congestion_events += s.fec.suppressed_congestion_events;
                out.policer_backoff_events += s.fec.policer_backoff_events;
                out.peer_recovered_packets += s.fec.peer_recovered_packets;
                out.peer_suppressed_duplicates += s.fec.peer_suppressed_duplicates;
                out.burst_interleave_repairs += s.fec.burst_interleave_repairs;
                out.burst_events += s.fec.burst_events;
                out.repair_packets_lost += s.fec.repair_packets_lost;
                out.efficiency_backoff_events += s.fec.efficiency_backoff_events;
                if s.fec.repair_packet_rate > out.max_repair_packet_rate {
                    out.max_repair_packet_rate = s.fec.repair_packet_rate;
                }
                if s.fec.repair_loss_rate > out.max_repair_loss_rate {
                    out.max_repair_loss_rate = s.fec.repair_loss_rate;
                }
                out.total_goodput_bps = out
                    .total_goodput_bps
                    .saturating_add(s.fec.effective_goodput_bps);
            }
            out.bulk_control.sort_unstable_by_key(|c| c.connection);
            out.metrics = out.metrics.since(FecMetrics::default());
            if min_rtt.is_finite() {
                out.min_rtt_ms = min_rtt;
            }
            out
        }
    }

    #[test]
    fn delivery_metrics_use_weighted_counts_and_interval_deltas() {
        let mut registry = RegistryState::default();
        let mut conn = quinn::ConnectionStats::default();
        conn.udp_tx.bytes = 100;
        conn.frame_tx.fec_overhead_bytes = 10;
        conn.frame_tx.fec_repair_bytes = 7;
        conn.fec.delivery.finalized_sources = 100;
        registry.closed.add_conn(&conn);
        let legacy = registry.build_snapshot().metrics;
        assert_eq!(legacy.peer.residual_loss_rate, None);
        assert_eq!(legacy.local.residual_loss_rate, Some(0.0));
        assert_eq!(legacy.local.timely_repair_rate, None);
        conn.fec.peer_delivery = Some(quinn_proto::FecDelivery {
            finalized_sources: 80,
            residual_sources: 8,
            recovered_stream_sources: 8,
            timely_stream_sources: 5,
        });
        registry.closed.add_conn(&conn);
        let prev = registry.build_snapshot().metrics;
        conn.fec.peer_delivery = Some(quinn_proto::FecDelivery {
            finalized_sources: 20,
            residual_sources: 0,
            recovered_stream_sources: 2,
            timely_stream_sources: 2,
        });
        conn.udp_tx.bytes = 300;
        conn.frame_tx.fec_overhead_bytes = 60;
        conn.frame_rx.fec_repair_bytes = 1000;
        conn.fec.useful_stream_bytes = 375;
        conn.fec.repair_backoffs = 2;
        conn.fec.plateau_backoffs = 1;
        conn.fec.rtt_brakes = 4;
        registry.closed.add_conn(&conn);
        let cur = registry.build_snapshot().metrics;
        assert_eq!(cur.peer.residual_loss_rate, Some(0.08));
        assert_eq!(cur.peer.timely_repair_rate, Some(0.7));
        assert_eq!(cur.overhead_rate, Some(0.16));
        let interval = cur.since(prev);
        assert_eq!(interval.peer.residual_loss_rate, Some(0.0));
        assert_eq!(interval.peer.timely_repair_rate, Some(1.0));
        assert_eq!(interval.overhead_rate, Some(0.2));
        assert_eq!(interval.local_repair_yield, Some(0.375));
        assert_eq!(interval.repair_loss_backoffs, 2);
        assert_eq!(interval.plateau_backoffs, 1);
        assert_eq!(interval.rtt_brakes, 4);
        assert_eq!(cur.since(cur).local_repair_yield, None);
        assert_eq!(interval.fec_repair_tx_bytes, 7);
        assert_eq!(cur.since(cur).overhead_rate, None);
        assert_eq!(cur.since(cur).peer.timely_repair_rate, None);
    }

    fn registry() -> &'static Mutex<RegistryState> {
        static REGISTRY: OnceLock<Mutex<RegistryState>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(RegistryState::default()))
    }

    /// RAII handle that folds a connection's final FEC counters into the global
    /// totals when the connection task finishes.
    pub struct FecConnGuard {
        id: u64,
    }

    impl Drop for FecConnGuard {
        fn drop(&mut self) {
            let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(conn) = guard.active.remove(&self.id) {
                guard.closed.add_conn(&conn.stats());
            }
        }
    }

    pub fn register_connection(conn: quinn::Connection) -> FecConnGuard {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        let id = guard.next_id;
        guard.next_id = guard.next_id.wrapping_add(1);
        guard.active.insert(id, conn);
        FecConnGuard { id }
    }

    pub fn snapshot() -> FecStatsSnapshot {
        registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .build_snapshot()
    }

    pub fn record_history_sample() {
        let mut guard = registry().lock().unwrap_or_else(|e| e.into_inner());
        let cur = guard.build_snapshot();
        let ts_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let sample = if let Some(prev) = &guard.prev_totals {
            FecHistorySample {
                ts_unix,
                active_connections: cur.active_connections,
                active_fec_connections: cur.active_fec_connections,
                max_loss_ewma: cur.max_loss_ewma,
                max_target_redundancy: cur.max_target_redundancy,
                metrics: cur.metrics.since(prev.metrics),
                fec_src_tx_delta: cur.fec_src_tx.saturating_sub(prev.fec_src_tx),
                fec_repair_tx_delta: cur.fec_repair_tx.saturating_sub(prev.fec_repair_tx),
                recovered_delta: cur.recovered_packets.saturating_sub(prev.recovered_packets),
                harq_cancelled_delta: cur
                    .harq_cancelled_streams
                    .saturating_sub(prev.harq_cancelled_streams),
                suppressed_congestion_delta: cur
                    .suppressed_congestion_events
                    .saturating_sub(prev.suppressed_congestion_events),
                policer_backoff_delta: cur
                    .policer_backoff_events
                    .saturating_sub(prev.policer_backoff_events),
                peer_recovered_delta: cur
                    .peer_recovered_packets
                    .saturating_sub(prev.peer_recovered_packets),
                burst_interleave_delta: cur
                    .burst_interleave_repairs
                    .saturating_sub(prev.burst_interleave_repairs),
                repair_lost_delta: cur
                    .repair_packets_lost
                    .saturating_sub(prev.repair_packets_lost),
                efficiency_backoff_delta: cur
                    .efficiency_backoff_events
                    .saturating_sub(prev.efficiency_backoff_events),
                total_goodput_bps: cur.total_goodput_bps,
                total_bbr_bandwidth_bps: cur.total_bbr_bandwidth_bps,
            }
        } else {
            FecHistorySample {
                ts_unix,
                active_connections: cur.active_connections,
                active_fec_connections: cur.active_fec_connections,
                max_loss_ewma: cur.max_loss_ewma,
                max_target_redundancy: cur.max_target_redundancy,
                total_goodput_bps: cur.total_goodput_bps,
                total_bbr_bandwidth_bps: cur.total_bbr_bandwidth_bps,
                ..FecHistorySample::default()
            }
        };
        guard.prev_totals = Some(cur);
        if guard.history.len() >= MAX_HISTORY_SAMPLES {
            guard.history.pop_front();
        }
        guard.history.push_back(sample);
    }

    pub fn history_snapshot() -> Vec<FecHistorySample> {
        registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .history
            .iter()
            .cloned()
            .collect()
    }
}

#[cfg(not(feature = "shadowquic-quinn"))]
mod inner {
    use super::{FecHistorySample, FecStatsSnapshot};

    pub struct FecConnGuard;

    pub fn snapshot() -> FecStatsSnapshot {
        FecStatsSnapshot::default()
    }

    pub fn record_history_sample() {}

    pub fn history_snapshot() -> Vec<FecHistorySample> {
        Vec::new()
    }
}

#[cfg(feature = "shadowquic-quinn")]
pub use inner::register_connection;
pub use inner::{FecConnGuard, history_snapshot, record_history_sample, snapshot};
