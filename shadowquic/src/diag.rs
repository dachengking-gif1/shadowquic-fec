//! `shadowquic diag`: passive config inspection plus bounded active path probing.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::task::JoinSet;
use tracing::debug;

use crate::{
    config::{Config, OutboundCfg, ShadowQuicClientCfg, chrome_parrot_config_warnings},
    dns::ResolverManager,
    msgs::{
        SDecode, SEncode,
        squic::{ExtOpcodeConn, SQExtError, SQExtOpcode, SQReq},
    },
    shadowquic::outbound::ShadowQuicClient,
    squic::outbound::{get_peer_conn_stats, negotiate_fec},
};

mod probe;
mod speed;
pub use speed::run_speed_test;

const DIAG_MAX_PROBE_ADDRS: usize = 8;
const DIAG_MAX_PROBE_BYTES: usize = 4 * 1024 * 1024;
const DIAG_MIN_PROBE_BYTES: usize = 64 * 1024;
const DIAG_ECHO_CHUNK: usize = 16 * 1024;
const DIAG_MAX_REQUESTS: usize = 64;

#[derive(Debug, Clone)]
struct ProbeReport {
    addr: SocketAddr,
    rtt_ms: f64,
    fec_version: u8,
    current_mtu: u16,
    black_holes: u64,
    round_trip_echo_bytes: u64,
    elapsed_ms: f64,
    packets_sent: u64,
    packets_lost: u64,
    loss_rate: f64,
    fec_loss_ewma: f64,
    repair_rx_bytes: u64,
    useful_stream_rx_bytes: u64,
    bandwidth_estimate_bps: Option<u64>,
    peer_stats: Option<String>,
    echo_error: Option<String>,
}

impl ProbeReport {
    fn throughput_mbps(&self) -> f64 {
        if self.elapsed_ms <= 0.0 {
            return 0.0;
        }
        (self.round_trip_echo_bytes as f64 * 8.0) / (self.elapsed_ms / 1000.0) / 1_000_000.0
    }

    fn loss_percent(&self) -> f64 {
        self.loss_rate * 100.0
    }
}

fn select_shadowquic_outbound<'a>(
    cfg: &'a Config,
    tag: Option<&str>,
) -> Result<&'a ShadowQuicClientCfg, String> {
    match tag {
        Some(tag) => cfg
            .outbounds
            .iter()
            .find(|outbound| outbound.tag() == tag)
            .ok_or_else(|| format!("unknown outbound tag: {tag}"))
            .and_then(|outbound| match outbound {
                OutboundCfg::ShadowQuic(cfg) => Ok(cfg),
                _ => Err(format!(
                    "diag requires a shadowquic outbound; `{tag}` is not shadowquic"
                )),
            }),
        None => cfg
            .outbounds
            .iter()
            .find_map(|outbound| match outbound {
                OutboundCfg::ShadowQuic(cfg) => Some(cfg),
                _ => None,
            })
            .ok_or_else(|| "no shadowquic outbound configured".to_string()),
    }
}

async fn resolve_candidates(cfg: &ShadowQuicClientCfg) -> Vec<SocketAddr> {
    let mut specs = Vec::new();
    specs.push(cfg.addr.clone());
    specs.extend(cfg.extra_addrs.iter().cloned());
    let mut out = Vec::new();
    for spec in specs {
        match tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(&spec)).await {
            Ok(Ok(addrs)) => {
                for addr in addrs {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            }
            Ok(Err(error)) => {
                println!("  解析失败 {spec}: {error}");
            }
            Err(_) => {
                println!("  解析超时 {spec}");
            }
        }
    }
    out
}

async fn probe_address(
    base: &ShadowQuicClientCfg,
    addr: SocketAddr,
    probe_bytes: usize,
) -> Result<ProbeReport, String> {
    let mut cfg = base.clone();
    cfg.addr = addr.to_string();
    cfg.extra_addrs.clear();
    cfg.max_connections = 1;
    cfg.session_cache = None;

    let client = ShadowQuicClient::new(cfg.clone(), Arc::new(ResolverManager::new()));
    let conn = tokio::time::timeout(Duration::from_secs(15), client.get_conn())
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|error| format!("connect failed: {error}"))?;

    let fec_version = match tokio::time::timeout(Duration::from_secs(5), negotiate_fec(&conn)).await
    {
        Ok(Ok(version)) => version,
        Ok(Err(error)) => {
            debug!(%error, "diag FEC negotiation failed");
            0
        }
        Err(_) => 0,
    };

    let before = conn.conn.stats();
    let started = Instant::now();
    let target = probe_bytes.clamp(DIAG_MIN_PROBE_BYTES, DIAG_MAX_PROBE_BYTES);
    let request_count = target.div_ceil(DIAG_ECHO_CHUNK).clamp(1, DIAG_MAX_REQUESTS);
    let per_request = target.div_ceil(request_count);

    let mut tasks = JoinSet::new();
    for index in 0..request_count {
        let conn = conn.clone();
        tasks.spawn(async move {
            let (mut send, mut recv) = conn
                .conn
                .open_bi()
                .await
                .map_err(|error| format!("open stream: {error}"))?;
            let payload = vec![(index % 251) as u8; per_request];
            let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::DiagEcho(payload)));
            req.encode(&mut send)
                .await
                .map_err(|error| format!("encode echo: {error}"))?;
            let echoed = Result::<Vec<u8>, SQExtError>::decode(&mut recv)
                .await
                .map_err(|error| format!("decode echo: {error}"))?
                .map_err(|error| format!("server rejected echo: {error:?}"))?;
            if echoed.len() != per_request {
                return Err(format!(
                    "echo length mismatch: sent {per_request}, received {}",
                    echoed.len()
                ));
            }
            Ok::<u64, String>(per_request as u64)
        });
    }

    let mut echoed_bytes = 0u64;
    let mut echo_error = None;
    let echo_wait = async {
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(Ok(bytes)) => echoed_bytes = echoed_bytes.saturating_add(bytes),
                Ok(Err(error)) => {
                    if echo_error.is_none() {
                        echo_error = Some(error);
                    }
                }
                Err(error) => {
                    if echo_error.is_none() {
                        echo_error = Some(format!("echo task failed: {error}"));
                    }
                }
            }
        }
    };
    let echo_timed_out = tokio::time::timeout(Duration::from_secs(25), echo_wait)
        .await
        .is_err();
    if echo_timed_out && echo_error.is_none() {
        echo_error = Some("echo probe timeout".to_string());
    }
    let elapsed = started.elapsed();
    let after = conn.conn.stats();

    // Echo traffic is round-trip: the payload crosses the tunnel once in each direction.
    let round_trip_echo_bytes = echoed_bytes.saturating_mul(2);
    let sent_packets = after
        .path
        .sent_packets
        .saturating_sub(before.path.sent_packets);
    let lost_packets = after
        .path
        .lost_packets
        .saturating_sub(before.path.lost_packets);
    let loss_rate = if sent_packets > 0 {
        lost_packets as f64 / sent_packets as f64
    } else {
        0.0
    };
    let peer_stats =
        match tokio::time::timeout(Duration::from_secs(3), get_peer_conn_stats(&conn)).await {
            Ok(Ok(Ok(stats))) => Some(format!(
                "对端统计: lost {}/{} ({:.2}%), RTT {:.1} ms, MTU {}",
                stats.lost_packets,
                stats.sent_packets,
                if stats.sent_packets > 0 {
                    stats.lost_packets as f64 * 100.0 / stats.sent_packets as f64
                } else {
                    0.0
                },
                stats.rtt,
                stats.current_mtu
            )),
            _ => None,
        };

    let report = ProbeReport {
        addr,
        rtt_ms: after.path.rtt.as_secs_f64() * 1000.0,
        fec_version,
        current_mtu: after.path.current_mtu,
        black_holes: after.path.black_holes_detected,
        round_trip_echo_bytes,
        elapsed_ms: elapsed.as_secs_f64() * 1000.0,
        packets_sent: sent_packets,
        packets_lost: lost_packets,
        loss_rate,
        fec_loss_ewma: f64::from(after.fec.loss_ewma),
        repair_rx_bytes: after
            .frame_rx
            .fec_repair_bytes
            .saturating_sub(before.frame_rx.fec_repair_bytes),
        useful_stream_rx_bytes: after
            .fec
            .useful_stream_bytes
            .saturating_sub(before.fec.useful_stream_bytes),
        bandwidth_estimate_bps: after.path.bandwidth_estimate,
        peer_stats,
        echo_error,
    };
    conn.conn.close(0u32.into(), b"diag done");
    Ok(report)
}

fn print_report(report: &ProbeReport) {
    println!("  {}", report.addr);
    println!(
        "    握手: RTT {:.1} ms, MTU {}, FEC 协商版本 v{}",
        report.rtt_ms, report.current_mtu, report.fec_version
    );
    if let Some(error) = &report.echo_error {
        println!("    主动回显探测未完成: {error}（数据可能来自旧服务端或探测被中断）");
    }
    if report.round_trip_echo_bytes > 0 {
        println!(
            "    回显流量: {:.1} MiB (双向), {:.1} ms, ~{:.1} Mbps",
            report.round_trip_echo_bytes as f64 / (1024.0 * 1024.0),
            report.elapsed_ms,
            report.throughput_mbps()
        );
        println!(
            "    QUIC 路径统计: 发送 {} 包, 丢失 {} 包 ({:.2}%), FEC loss EWMA {:.2}%",
            report.packets_sent,
            report.packets_lost,
            report.loss_percent(),
            report.fec_loss_ewma * 100.0
        );
    }
    if report.repair_rx_bytes > 0 {
        println!(
            "    下行修复收益：新增 STREAM 数据 {} 字节 / 收到修复帧 {} 字节（{:.2}%）",
            report.useful_stream_rx_bytes,
            report.repair_rx_bytes,
            report.useful_stream_rx_bytes as f64 * 100.0 / report.repair_rx_bytes as f64
        );
    }
    if let Some(peer) = &report.peer_stats {
        println!("    {peer}");
    }
    if let Some(bw) = report.bandwidth_estimate_bps {
        println!("    本端 BBR 带宽估计: {:.1} Mbps", bw as f64 / 1_000_000.0);
    }
    if report.black_holes > 0 {
        println!("    MTU 黑洞事件: {}", report.black_holes);
    }
}

fn recommended_yaml(cfg: &ShadowQuicClientCfg, reports: &[ProbeReport]) -> String {
    let mut best_loss = f64::INFINITY;
    let mut max_fec_version = 0u8;
    let mut min_mtu = u16::MAX;
    let mut ipv4_loss: Option<f64> = None;
    let mut ipv6_loss: Option<f64> = None;
    let mut suspect_overshoot = false;

    for report in reports {
        if report.round_trip_echo_bytes > 0 {
            best_loss = best_loss.min(report.loss_rate);
            max_fec_version = max_fec_version.max(report.fec_version);
            min_mtu = min_mtu.min(report.current_mtu);
            if report.addr.is_ipv4() {
                ipv4_loss = Some(ipv4_loss.map_or(report.loss_rate, |v| v.min(report.loss_rate)));
            } else {
                ipv6_loss = Some(ipv6_loss.map_or(report.loss_rate, |v| v.min(report.loss_rate)));
            }
            if report.loss_rate >= 0.05
                && report
                    .bandwidth_estimate_bps
                    .is_some_and(|bw| bw as f64 > report.throughput_mbps() * 1_000_000.0 * 1.5)
            {
                suspect_overshoot = true;
            }
        } else {
            max_fec_version = max_fec_version.max(report.fec_version);
            min_mtu = min_mtu.min(report.current_mtu);
        }
    }

    let lossy = best_loss.is_finite() && best_loss >= 0.05;
    let max_redundancy = if lossy { "0.35" } else { "0.20" };
    let window_size = if lossy && max_fec_version >= 3 {
        32
    } else if lossy {
        24
    } else {
        16
    };
    let mut out = String::new();
    out.push_str("# 推荐片段：只列出建议调整的字段，可合并进现有 outbound 配置\n");
    out.push_str("# profile: balanced | speed | stealth\n");
    out.push_str("fec:\n");
    out.push_str("  enabled: true\n");
    out.push_str("  mode: adaptive\n");
    out.push_str(&format!("  max-redundancy: {max_redundancy}\n"));
    out.push_str(&format!("  window-size: {window_size}\n"));
    out.push_str("  tail-repair: true\n");
    out.push_str("  harq: true\n");
    out.push_str(&format!(
        "chrome-parrot: {}\n",
        if cfg.chrome_parrot { "true" } else { "false" }
    ));
    out.push_str(&format!("max-connections: {}\n", cfg.max_connections));
    out.push_str(&format!(
        "connection-rotate-secs: {}\n",
        cfg.connection_rotate_secs
    ));
    if cfg.max_mtu.is_none() && min_mtu != u16::MAX && min_mtu < 1400 {
        out.push_str(&format!("max-mtu: {min_mtu} # 探测到的路径 MTU 偏低\n"));
    }
    if let (Some(v4), Some(v6)) = (ipv4_loss, ipv6_loss)
        && v6 > v4 + 0.05
    {
        out.push_str(
            "multi-addr-mode: failover # IPv6 丢包明显更高，建议继续以 IPv4 为主、IPv6 热备\n",
        );
    }
    if suspect_overshoot {
        out.push_str(
            "# 注意：探测中高丢包伴随较高 BBR 估计，疑似链路限速/自我过冲；建议在 VPS 出口或路由器配置 SQM，并谨慎增加并发连接\n",
        );
    }
    out
}

/// Run diagnostics for the selected ShadowQUIC outbound. `probe_bytes == 0` skips active probes.
pub async fn run(
    cfg: Config,
    outbound_tag: Option<String>,
    probe_bytes: usize,
) -> Result<(), String> {
    cfg.validate().map_err(|error| error.to_string())?;
    let client_cfg = select_shadowquic_outbound(&cfg, outbound_tag.as_deref())?.clone();

    println!("ShadowQUIC 诊断");
    println!(
        "  配置校验: 通过; profile: {}",
        cfg.profile
            .map(|profile| profile.as_str())
            .unwrap_or("未设置（使用内置默认值）")
    );
    println!(
        "  目标出站: {} ({}), 用户 {}",
        client_cfg.tag, client_cfg.addr, client_cfg.username
    );
    println!(
        "  有效参数: chrome-parrot={}, max-connections={}, rotate={}s, fec.enabled={}, max-redundancy={:.2}, window={}",
        client_cfg.chrome_parrot,
        client_cfg.max_connections,
        client_cfg.connection_rotate_secs,
        client_cfg.fec.enabled,
        client_cfg.fec.max_redundancy,
        client_cfg.fec.window_size
    );
    for warning in chrome_parrot_config_warnings(&client_cfg) {
        println!("  配置提示: {warning}");
    }

    let addrs = resolve_candidates(&client_cfg).await;
    if addrs.is_empty() {
        return Err("unable to resolve any server address".into());
    }
    println!("  解析到 {} 个候选地址:", addrs.len());
    for addr in &addrs {
        println!("    {addr}");
    }

    let mut reports = Vec::new();
    if probe_bytes == 0 {
        println!("  已跳过主动探测（--no-active）");
    } else {
        println!(
            "  开始主动探测（每地址约 {} KiB 回显）...",
            probe_bytes / 1024
        );
        for addr in addrs.iter().take(DIAG_MAX_PROBE_ADDRS) {
            match tokio::time::timeout(
                Duration::from_secs(35),
                probe_address(&client_cfg, *addr, probe_bytes),
            )
            .await
            {
                Ok(Ok(report)) => {
                    print_report(&report);
                    reports.push(report);
                }
                Ok(Err(error)) => {
                    println!("  {addr}: 探测失败: {error}");
                }
                Err(_) => {
                    println!("  {addr}: 探测超时");
                }
            }
        }
    }

    if let Some(profile) = cfg.profile {
        println!("  当前策略预设: {}", profile.as_str());
    } else if reports.iter().any(|r| r.loss_rate >= 0.05) && client_cfg.max_connections > 1 {
        println!("  建议: 高丢包场景可尝试 profile: balanced 或 stealth");
    }
    println!("\n{}", recommended_yaml(&client_cfg, &reports));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(addr: &str, loss: f64, fec_version: u8, mtu: u16) -> ProbeReport {
        ProbeReport {
            addr: addr.parse().unwrap(),
            rtt_ms: 180.0,
            fec_version,
            current_mtu: mtu,
            black_holes: 0,
            round_trip_echo_bytes: 1024 * 1024,
            elapsed_ms: 100.0,
            packets_sent: 1000,
            packets_lost: (1000.0 * loss) as u64,
            loss_rate: loss,
            fec_loss_ewma: loss,
            repair_rx_bytes: 0,
            useful_stream_rx_bytes: 0,
            bandwidth_estimate_bps: Some(300_000_000),
            peer_stats: None,
            echo_error: None,
        }
    }

    fn test_client_cfg() -> ShadowQuicClientCfg {
        ShadowQuicClientCfg {
            tag: "proxy".into(),
            ..Default::default()
        }
    }

    #[test]
    fn recommendation_uses_v3_window_and_failover_for_lossy_ipv6() {
        let cfg = test_client_cfg();
        let reports = vec![
            report("1.1.1.1:443", 0.06, 3, 1420),
            report("[2001:db8::1]:443", 0.25, 3, 1360),
        ];
        let yaml = recommended_yaml(&cfg, &reports);
        assert!(yaml.contains("max-redundancy: 0.35"));
        assert!(yaml.contains("window-size: 32"));
        assert!(yaml.contains("multi-addr-mode: failover"));
        assert!(yaml.contains("max-mtu: 1360"));
    }

    #[test]
    fn recommendation_stays_lightweight_on_clean_links() {
        let cfg = test_client_cfg();
        let reports = vec![report("1.1.1.1:443", 0.0, 3, 1452)];
        let yaml = recommended_yaml(&cfg, &reports);
        assert!(yaml.contains("max-redundancy: 0.20"));
        assert!(yaml.contains("window-size: 16"));
        assert!(!yaml.contains("max-mtu:"));
    }
}
