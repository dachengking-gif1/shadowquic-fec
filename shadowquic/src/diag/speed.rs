use std::{sync::Arc, time::Duration};

use tokio::{
    sync::Barrier,
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};

use crate::{
    config::Config,
    dns::ResolverManager,
    msgs::{
        SDecode, SEncode,
        squic::{
            ExtOpcodeConn, SQExtError, SQExtOpcode, SQReq, SpeedTestRequest, SpeedTestStats,
            SpeedTestTransfer,
        },
    },
    quic::{QuicConnection, STREAM_PRIORITY_BULK, STREAM_PRIORITY_INTERACTIVE},
    shadowquic::outbound::{ShadowQuicClient, ShadowQuicConn},
    squic::speed_test::{self, MAX_SECONDS, MIN_SECONDS},
};

use super::probe::{PROBE_PERIOD, ProbeReport, percentile, print_timing, probe, sample_loaded};

const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn run_speed_test(
    cfg: Config,
    outbound: Option<String>,
    seconds: u8,
) -> Result<(), String> {
    if !(MIN_SECONDS..=MAX_SECONDS).contains(&seconds) {
        return Err(format!(
            "speed test duration must be {MIN_SECONDS}–{MAX_SECONDS} seconds"
        ));
    }
    cfg.validate().map_err(|error| error.to_string())?;
    if outbound.is_none()
        && cfg
            .outbounds
            .iter()
            .filter(|outbound| matches!(outbound, crate::config::OutboundCfg::ShadowQuic(_)))
            .count()
            > 1
    {
        return Err("select the ShadowQUIC outbound with --outbound TAG".into());
    }
    let mut outbound = super::select_shadowquic_outbound(&cfg, outbound.as_deref())?.clone();
    outbound.max_connections = 2;
    outbound.session_cache = None;
    outbound.multi_addr_mode = crate::config::MultiAddrMode::Failover;
    // The standalone test uses system DNS without starting local DNS listeners or routing.
    #[cfg(feature = "dns-server")]
    {
        outbound.addr_resolver = None;
    }
    let client = ShadowQuicClient::new(outbound, Arc::new(ResolverManager::new()));
    let first = dial(&client, 0).await?;
    println!("ShadowQUIC speed test to {}", first.conn.remote_address());
    report_round(std::slice::from_ref(&first), seconds).await?;
    let second = dial(&client, 1).await?;
    if first.peer_id() == second.peer_id() {
        return Err("speed test requires two distinct QUIC connections".into());
    }
    if first.conn.remote_address() != second.conn.remote_address() {
        return Err("speed test connections resolved to different server addresses".into());
    }
    let conns = [first, second];
    let result = report_round(&conns, seconds).await;
    for conn in conns {
        conn.conn.close(0u32.into(), b"speed test complete");
    }
    result
}

async fn report_round(conns: &[ShadowQuicConn], seconds: u8) -> Result<(), String> {
    let probe_conn = conns.last().unwrap();
    let slots = conns.len();
    let timed = match probe(probe_conn, true).await {
        Ok(sample) if sample.rtt_ms.is_some() => true,
        _ => {
            let legacy = probe(probe_conn, false).await?;
            if legacy.rtt_ms.is_none() {
                return Err("speed test ping did not receive a reply".into());
            }
            if seconds > 30 {
                return Err("this server supports speed tests up to 30 seconds; update it for probe timing and longer tests".into());
            }
            println!("  Server uses legacy probes; per-stream timing is unavailable");
            false
        }
    };
    for upload in [true, false] {
        let phase = if upload { "upload" } else { "download" };
        let report = run_phase(conns, probe_conn, upload, seconds, timed)
            .await
            .map_err(|error| format!("{slots} connection(s) {phase}: {error}"))?;
        let bytes = report.bytes();
        let mbps = report.mbps();
        println!("{slots} connection(s) {phase}  {mbps:.2} Mbps  {bytes} payload bytes");
        for result in &report.transfers {
            let loss = if result.sent == 0 {
                0.0
            } else {
                result.lost as f64 * 100.0 / result.sent as f64
            };
            println!(
                "  #{} {:.2} Mbps  lost {}/{} ({loss:.2}%)  bandwidth wait {:.1} ms",
                result.slot,
                result.mbps(),
                result.lost,
                result.sent,
                result.bandwidth_wait_us as f64 / 1000.0
            );
            println!(
                "     QUIC RTT idle {:.1} ms  loaded median {}",
                result.idle_rtt_ms,
                show_ms(result.loaded_rtt_ms)
            );
        }
        let probes = &report.probes;
        println!(
            "  Small request RTT (slot {slots})  idle median {}  loaded on-time p99 {}",
            show_ms(report.idle_echo_ms),
            show_ms(probes.on_time_p99_ms())
        );
        println!(
            "  Over 750 ms: {}/{} ({:.1}%), including {} late replies and {} with no reply within 3 s. Probe errors: {}",
            probes.timeouts(),
            probes.attempts(),
            probes.timeout_percent(),
            probes.late(),
            probes.unanswered(),
            probes.errors
        );
        if timed {
            print_timing(probes);
        }
    }
    Ok(())
}

async fn dial(client: &ShadowQuicClient, slot: usize) -> Result<ShadowQuicConn, String> {
    timeout(
        Duration::from_secs(25),
        client.open_speed_test_connection(slot),
    )
    .await
    .map_err(|_| "speed test connection timed out".to_string())?
    .map_err(|error| error.to_string())
}

fn show_ms(ms: Option<f64>) -> String {
    ms.map_or_else(|| "unavailable".into(), |ms| format!("{ms:.1} ms"))
}

struct PhaseReport {
    transfers: Vec<TransferReport>,
    idle_echo_ms: Option<f64>,
    probes: ProbeReport,
}

impl PhaseReport {
    fn bytes(&self) -> u64 {
        self.transfers
            .iter()
            .map(|result| result.transfer.bytes)
            .sum()
    }

    fn mbps(&self) -> f64 {
        self.transfers.iter().map(TransferReport::mbps).sum()
    }
}

struct TransferReport {
    slot: usize,
    transfer: SpeedTestTransfer,
    idle_rtt_ms: f64,
    loaded_rtt_ms: Option<f64>,
    sent: u64,
    lost: u64,
    bandwidth_wait_us: u64,
}

impl TransferReport {
    fn mbps(&self) -> f64 {
        self.transfer.bytes as f64 * 8.0 / self.transfer.elapsed_us.max(1) as f64
    }
}

async fn run_phase(
    conns: &[ShadowQuicConn],
    probe_conn: &ShadowQuicConn,
    upload: bool,
    seconds: u8,
    timed: bool,
) -> Result<PhaseReport, String> {
    let mut idle_samples = Vec::new();
    for _ in 0..5 {
        if let Some(ms) = probe(probe_conn, timed).await?.rtt_ms {
            idle_samples.push(ms);
        }
        tokio::time::sleep(PROBE_PERIOD).await;
    }
    let duration = Duration::from_secs(seconds.into());
    let barrier = Arc::new(Barrier::new(conns.len() + 1));
    let payload_ready = Arc::new(Barrier::new(conns.len() + 1));
    let mut transfers = JoinSet::new();
    for (index, conn) in conns.iter().cloned().enumerate() {
        let barrier = barrier.clone();
        let payload_ready = payload_ready.clone();
        transfers.spawn(async move {
            let before = stats(&conn, upload).await?;
            let idle_rtt_ms = conn.conn.rtt().as_secs_f64() * 1000.0;
            barrier.wait().await;
            let mut rtt = interval(PROBE_PERIOD);
            rtt.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let mut rtt_samples = Vec::new();
            let transfer = transfer(&conn, upload, seconds, &payload_ready);
            tokio::pin!(transfer);
            let transfer = loop {
                tokio::select! {
                    result = &mut transfer => break result?,
                    _ = rtt.tick() => rtt_samples.push(conn.conn.rtt().as_secs_f64() * 1000.0),
                }
            };
            // Allow the last acknowledgments and loss detection to catch up.
            tokio::time::sleep(
                (conn.conn.rtt() * 2).clamp(Duration::from_millis(50), Duration::from_secs(1)),
            )
            .await;
            let after = stats(&conn, upload).await?;
            Ok::<_, String>(TransferReport {
                slot: index + 1,
                transfer,
                idle_rtt_ms,
                loaded_rtt_ms: percentile(&mut rtt_samples, 50),
                sent: after.sent_packets.saturating_sub(before.sent_packets),
                lost: after.lost_packets.saturating_sub(before.lost_packets),
                bandwidth_wait_us: after
                    .bandwidth_wait_us
                    .saturating_sub(before.bandwidth_wait_us),
            })
        });
    }
    timeout(CONTROL_TIMEOUT, async {
        // If a control request fails before the barrier, return its error immediately.
        tokio::select! {
            _ = barrier.wait() => Ok(()),
            result = transfers.join_next() => match result {
                Some(Ok(Err(error))) => Err(error),
                Some(Err(error)) => Err(error.to_string()),
                _ => Err("speed test worker stopped before start".into()),
            },
        }
    })
    .await
    .map_err(|_| "speed test setup timed out".to_string())??;
    let mut results = Vec::with_capacity(conns.len());
    let probes = timeout(duration + Duration::from_secs(15), async {
        let (samples, ()) = tokio::try_join!(
            async {
                payload_ready.wait().await;
                Ok(sample_loaded(probe_conn, duration, timed).await)
            },
            async {
                while let Some(result) = transfers.join_next().await {
                    results.push(result.map_err(|error| error.to_string())??);
                }
                Ok::<(), String>(())
            }
        )?;
        Ok::<_, String>(samples)
    })
    .await
    .map_err(|_| "speed test transfer timed out".to_string())??;
    results.sort_by_key(|result| result.slot);
    Ok(PhaseReport {
        transfers: results,
        idle_echo_ms: percentile(&mut idle_samples, 50),
        probes,
    })
}

async fn stats(conn: &ShadowQuicConn, upload: bool) -> Result<SpeedTestStats, String> {
    if upload {
        let stats = conn.conn.stats();
        return Ok(SpeedTestStats {
            sent_packets: stats.path.sent_packets,
            lost_packets: stats.path.lost_packets,
            bandwidth_wait_us: conn.conn.bandwidth_wait_us(),
        });
    }
    control(conn, ExtOpcodeConn::SpeedTestStats).await
}

async fn control<T: SDecode>(conn: &ShadowQuicConn, opcode: ExtOpcodeConn) -> Result<T, String> {
    timeout(CONTROL_TIMEOUT, async {
        let (mut send, mut recv) = conn
            .conn
            .open_bi()
            .await
            .map_err(|error| error.to_string())?;
        conn.conn
            .set_send_priority(&send, STREAM_PRIORITY_INTERACTIVE);
        SQReq::SQExtension(SQExtOpcode::Conn(opcode))
            .encode(&mut send)
            .await
            .map_err(|error| error.to_string())?;
        let response = Result::<T, SQExtError>::decode(&mut recv)
            .await
            .map_err(|error| error.to_string())?;
        response.map_err(|error| format!("server rejected speed test operation: {error:?}"))
    })
    .await
    .map_err(|_| "speed test control request timed out".to_string())?
}

async fn transfer(
    conn: &ShadowQuicConn,
    upload: bool,
    seconds: u8,
    payload_ready: &Barrier,
) -> Result<SpeedTestTransfer, String> {
    let (mut send, mut recv) = conn
        .conn
        .open_bi()
        .await
        .map_err(|error| error.to_string())?;
    conn.conn.set_send_priority(&send, STREAM_PRIORITY_BULK);
    SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::SpeedTest(
        SpeedTestRequest {
            upload: u8::from(upload),
            seconds,
        },
    )))
    .encode(&mut send)
    .await
    .map_err(|error| error.to_string())?;
    Result::<(), SQExtError>::decode(&mut recv)
        .await
        .map_err(|error| format!("server speed test handshake failed: {error}"))?
        .map_err(|error| format!("server rejected speed test: {error:?}"))?;
    payload_ready.wait().await;
    let duration = Duration::from_secs(seconds.into());
    if upload {
        let response = SpeedTestTransfer::decode(&mut recv);
        tokio::pin!(response);
        tokio::select! {
            result = &mut response => result,
            // The receiver may send STOP_SENDING before the result becomes readable.
            _ = speed_test::send_payload(&mut send) => response.await,
        }
        .map_err(|error| error.to_string())
    } else {
        speed_test::receive(&mut recv, duration)
            .await
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Inbound,
        config::{AuthUser, FecCfg, JlsUpstream, ShadowQuicClientCfg, ShadowQuicServerCfg},
        shadowquic::inbound::ShadowQuicServer,
    };

    #[tokio::test]
    async fn shared_speed_test_caps_both_directions_and_protects_probes() {
        const RATE_BPS: u64 = 4_000_000;
        let server = ShadowQuicServer::new(ShadowQuicServerCfg {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            // Larger than Quinn's default client send window: the upload can
            // exhaust local storage before the peer's per-stream credit.
            stream_receive_window: 12 * 1024 * 1024,
            fec: FecCfg {
                enabled: true,
                ..Default::default()
            },
            users: vec![AuthUser {
                username: "test".into(),
                password: "secret".into(),
            }],
            jls_upstream: JlsUpstream {
                addr: "localhost:443".into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
        server.init().await.unwrap();
        let client_config = ShadowQuicClientCfg {
            addr: server.endpoint.local_addr().unwrap().to_string(),
            server_name: "localhost".into(),
            username: "test".into(),
            password: "secret".into(),
            chrome_parrot: false,
            zero_rtt: true,
            fec: FecCfg {
                enabled: true,
                ..Default::default()
            },
            max_connections: 2,
            shared_bandwidth: true,
            max_upload_bandwidth: Some(RATE_BPS),
            max_download_bandwidth: Some(RATE_BPS),
            ..Default::default()
        };
        let resolver = Arc::new(ResolverManager::new());
        let client = ShadowQuicClient::new(client_config.clone(), resolver.clone());
        let other_device = ShadowQuicClient::new(client_config, resolver);
        let first = dial(&client, 0).await.unwrap();
        for upload in [true, false] {
            assert_phase(std::slice::from_ref(&first), &first, upload).await;
        }
        let second = dial(&client, 1).await.unwrap();
        assert_ne!(first.peer_id(), second.peer_id());
        for upload in [true, false] {
            assert_phase(&[first.clone()], &second, upload).await;
            assert_phase(&[first.clone(), second.clone()], &second, upload).await;
        }
        let replacement = dial(&client, 0).await.unwrap();
        assert_phase(
            &[first.clone(), replacement, second.clone()],
            &second,
            false,
        )
        .await;
        let other = dial(&other_device, 0).await.unwrap();
        let report = run_phase(&[first, other.clone()], &other, false, MIN_SECONDS, true)
            .await
            .unwrap();
        assert!((6.0..=8.4).contains(&report.mbps()));
    }

    async fn assert_phase(conns: &[ShadowQuicConn], probe_conn: &ShadowQuicConn, upload: bool) {
        let report = run_phase(conns, probe_conn, upload, MIN_SECONDS, true)
            .await
            .unwrap();
        let mbps = report.mbps();
        eprintln!(
            "{} transfer(s), upload {upload}: {mbps:.2} Mbps, echo p99 {:?}",
            conns.len(),
            report.probes.on_time_p99_ms()
        );
        assert!((3.0..=4.2).contains(&mbps));
        assert!(
            report
                .transfers
                .iter()
                .all(|transfer| transfer.mbps() >= mbps / 5.0)
        );
        assert!(
            report
                .transfers
                .iter()
                .any(|transfer| transfer.bandwidth_wait_us > 0)
        );
        assert!(report.probes.attempts() > 20);
        assert_eq!(report.probes.errors, 0);
        assert_eq!(report.probes.timeouts(), 0);
        assert!(report.probes.on_time_p99_ms().unwrap() < 150.0);
        assert!(report.probes.has_complete_timing());
    }
}
