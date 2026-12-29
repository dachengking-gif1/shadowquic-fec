use std::time::{Duration, Instant};

use quinn_proto::congestion::SendTimingSnapshot;
use tokio::time::{MissedTickBehavior, interval, timeout};

use crate::{
    msgs::{
        SDecode, SEncode,
        squic::{ExtOpcodeConn, SQExtError, SQExtOpcode, SQReq, SpeedTestPeerTiming},
    },
    quic::{QuicConnection, STREAM_PRIORITY_INTERACTIVE},
    shadowquic::outbound::ShadowQuicConn,
    squic::speed_test::PROBE_TIMING_TIMEOUT,
};

const PROBE_DEADLINE_MS: f64 = 750.0;
const PROBE_OBSERVATION: Duration = Duration::from_secs(3);
pub(super) const PROBE_PERIOD: Duration = Duration::from_millis(25);

pub(super) struct ProbeSample {
    pub rtt_ms: Option<f64>,
    setup_ms: Option<f64>,
    write_ms: Option<f64>,
    local: Option<SendTimingSnapshot>,
    peer: Option<SpeedTestPeerTiming>,
}

impl ProbeSample {
    fn on_time(&self) -> bool {
        self.rtt_ms.is_some_and(|ms| ms <= PROBE_DEADLINE_MS)
    }

    fn residual_ms(&self) -> Option<f64> {
        let local = self.local?.first_transmit_us? as f64 / 1000.0;
        let peer = self.peer.as_ref()?;
        let peer_send = measured_us(peer.first_transmit_us)?;
        let accounted = self.setup_ms? + local + peer.processing_us as f64 / 1000.0 + peer_send;
        Some((self.rtt_ms? - accounted).max(0.0))
    }
}

#[derive(Default)]
pub(super) struct ProbeReport {
    samples: Vec<ProbeSample>,
    pub errors: usize,
}

impl ProbeReport {
    pub fn attempts(&self) -> usize {
        self.samples.len() + self.errors
    }

    pub fn timeouts(&self) -> usize {
        self.samples
            .iter()
            .filter(|sample| !sample.on_time())
            .count()
    }

    pub fn late(&self) -> usize {
        self.timeouts() - self.unanswered()
    }

    pub fn unanswered(&self) -> usize {
        self.samples
            .iter()
            .filter(|sample| sample.rtt_ms.is_none())
            .count()
    }

    pub fn timeout_percent(&self) -> f64 {
        self.timeouts() as f64 * 100.0 / self.attempts().max(1) as f64
    }

    #[cfg(test)]
    pub fn has_complete_timing(&self) -> bool {
        self.samples
            .iter()
            .any(|sample| sample.residual_ms().is_some())
    }

    pub fn on_time_p99_ms(&self) -> Option<f64> {
        let mut values = self
            .samples
            .iter()
            .filter(|sample| sample.on_time())
            .filter_map(|sample| sample.rtt_ms)
            .collect::<Vec<_>>();
        percentile(&mut values, 99)
    }
}

pub(super) async fn sample_loaded(
    conn: &ShadowQuicConn,
    duration: Duration,
    timed: bool,
) -> ProbeReport {
    let mut ticks = interval(PROBE_PERIOD);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let deadline = tokio::time::Instant::now() + duration;
    let mut report = ProbeReport::default();
    while ticks.tick().await < deadline {
        match probe(conn, timed).await {
            Ok(sample) => report.samples.push(sample),
            Err(error) => {
                tracing::debug!(%error, "speed test probe failed");
                report.errors += 1;
            }
        }
    }
    report
}

pub(super) async fn probe(conn: &ShadowQuicConn, timed: bool) -> Result<ProbeSample, String> {
    let token = 0x5351_5549_4350_494e;
    let opcode = if timed {
        ExtOpcodeConn::SpeedTestTimedPing(token)
    } else {
        ExtOpcodeConn::SpeedTestPing(token)
    };
    let mut request = Vec::new();
    SQReq::SQExtension(SQExtOpcode::Conn(opcode))
        .encode(&mut request)
        .await
        .map_err(|error| error.to_string())?;

    let started = Instant::now();
    let mut setup_ms = None;
    let mut write_ms = None;
    let mut trace = None;
    let result = timeout(PROBE_OBSERVATION, async {
        let (mut send, mut recv) = conn
            .conn
            .open_bi()
            .await
            .map_err(|error| error.to_string())?;
        conn.conn
            .set_send_priority(&send, STREAM_PRIORITY_INTERACTIVE);
        setup_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
        if timed {
            trace = conn.conn.trace_stream_send(&send);
        }
        let writing = Instant::now();
        send.write_all(&request)
            .await
            .map_err(|error| error.to_string())?;
        // This overlaps the transport trace; never subtract it again from the RTT.
        write_ms = Some(writing.elapsed().as_secs_f64() * 1000.0);
        let echo = Result::<u64, SQExtError>::decode(&mut recv)
            .await
            .map_err(|error| format!("speed test ping failed: {error}"))?
            .map_err(|error| format!("server rejected speed test ping: {error:?}"))?;
        if echo != token {
            return Err("speed test echo payload mismatch".into());
        }
        Ok((started.elapsed().as_secs_f64() * 1000.0, recv))
    })
    .await;
    let local = trace.map(|trace| trace.snapshot());
    let (rtt_ms, peer) = match result {
        Ok(Ok((ms, mut recv))) => {
            let peer = if timed {
                timeout(PROBE_TIMING_TIMEOUT, SpeedTestPeerTiming::decode(&mut recv))
                    .await
                    .ok()
                    .and_then(Result::ok)
            } else {
                None
            };
            (Some(ms), peer)
        }
        Ok(Err(error)) => return Err(error),
        Err(_) => (None, None),
    };
    Ok(ProbeSample {
        rtt_ms,
        setup_ms,
        write_ms,
        local,
        peer,
    })
}

pub(super) fn percentile(samples: &mut [f64], percent: usize) -> Option<f64> {
    samples.sort_by(f64::total_cmp);
    samples
        .get((samples.len() * percent).div_ceil(100).saturating_sub(1))
        .copied()
}

pub(super) fn print_timing(report: &ProbeReport) {
    for (label, timely) in [("On-time probes", true), ("Timed-out probes", false)] {
        let samples = report
            .samples
            .iter()
            .filter(|sample| sample.on_time() == timely)
            .collect::<Vec<_>>();
        if samples.is_empty() {
            continue;
        }
        println!("  {label} (independent p99 values; timing coverage can differ by stage)");
        print_stage("Client stream setup", &samples, |s| s.setup_ms);
        print_stage(
            "Client trace registration to first QUIC packet",
            &samples,
            |s| s.local?.first_transmit_us.map(ms),
        );
        print_stage("    Request write_all (overlaps trace)", &samples, |s| {
            s.write_ms
        });
        print_stage("    Registration to first pending poll", &samples, |s| {
            s.local?.queued_us.map(ms)
        });
        print_stage("    Congestion window wait", &samples, |s| {
            Some(ms(s.local?.congestion_us))
        });
        print_stage("    Local pacer wait", &samples, |s| {
            Some(ms(s.local?.pacing_us))
        });
        print_stage("    Shared budget wait", &samples, |s| {
            Some(ms(s.local?.shared_us))
        });
        print_stage("VPS request decoded to reply setup", &samples, |s| {
            Some(ms(s.peer.as_ref()?.processing_us))
        });
        print_stage(
            "VPS trace registration to first QUIC packet",
            &samples,
            |s| measured_us(s.peer.as_ref()?.first_transmit_us),
        );
        print_stage("    Registration to first pending poll", &samples, |s| {
            Some(ms(peer_transport(s)?.queued_us))
        });
        print_stage("    Congestion window wait", &samples, |s| {
            Some(ms(peer_transport(s)?.congestion_us))
        });
        print_stage("    Local pacer wait", &samples, |s| {
            Some(ms(peer_transport(s)?.pacing_us))
        });
        print_stage("    Shared budget wait", &samples, |s| {
            Some(ms(peer_transport(s)?.shared_us))
        });
        print_stage(
            "Remaining round trip (network, OS, and delivery)",
            &samples,
            ProbeSample::residual_ms,
        );
        let pending = samples
            .iter()
            .filter(|s| s.local.is_some_and(|t| t.first_transmit_us.is_none()))
            .count();
        if pending != 0 {
            println!("    No client QUIC packet observed for {pending} probe(s)");
        }
    }
}

fn peer_transport(sample: &ProbeSample) -> Option<&SpeedTestPeerTiming> {
    sample
        .peer
        .as_ref()
        .filter(|peer| peer.first_transmit_us != u64::MAX)
}

fn measured_us(us: u64) -> Option<f64> {
    (us != u64::MAX).then(|| ms(us))
}

fn ms(us: u64) -> f64 {
    us as f64 / 1000.0
}

fn print_stage(
    label: &str,
    samples: &[&ProbeSample],
    extract: impl Fn(&ProbeSample) -> Option<f64>,
) {
    let mut values = samples
        .iter()
        .filter_map(|sample| extract(sample))
        .collect::<Vec<_>>();
    if let Some(p99) = percentile(&mut values, 99) {
        println!(
            "    {label:<48} {p99:7.1} ms ({}/{})",
            values.len(),
            samples.len()
        );
    } else {
        println!("    {label:<48} unavailable (0/{})", samples.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_replies_count_as_timeouts_and_do_not_skew_on_time_p99() {
        let sample = |rtt_ms| ProbeSample {
            rtt_ms,
            setup_ms: None,
            write_ms: None,
            local: None,
            peer: None,
        };
        let report = ProbeReport {
            samples: vec![
                sample(Some(241.0)),
                sample(Some(750.0)),
                sample(Some(901.0)),
                sample(None),
            ],
            errors: 1,
        };
        assert_eq!(report.on_time_p99_ms(), Some(750.0));
        assert_eq!(report.late(), 1);
        assert_eq!(report.unanswered(), 1);
        assert_eq!(report.timeout_percent(), 40.0);
    }
}
