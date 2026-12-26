use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use fast_socks5::client::Socks5Datagram;
use shadowquic::config::{
    AuthUser, CongestionControl, FecCfg, FecModeCfg, JlsUpstream, ShadowQuicClientCfg,
    ShadowQuicServerCfg, SocksServerCfg,
};
use shadowquic::direct::outbound::DirectOut;
use shadowquic::shadowquic::{inbound::ShadowQuicServer, outbound::ShadowQuicClient};
use shadowquic::socks::inbound::SocksServer;
use shadowquic::{Manager, dns::ResolverManager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{Duration, timeout};

async fn spawn_echo_udp() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

async fn spawn_echo_tcp() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_lossy_udp_relay(
    server_addr: SocketAddr,
    drop_every_n: u64,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
) {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let dropped_up = Arc::new(AtomicU64::new(0));
    let dropped_down = Arc::new(AtomicU64::new(0));
    let d_up = dropped_up.clone();
    let d_down = dropped_down.clone();

    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let mut client_addr: Option<SocketAddr> = None;
        let mut up_short = 0u64;
        let mut down_short = 0u64;
        while let Ok((n, src)) = relay.recv_from(&mut buf).await {
            let is_short_header = n > 0 && (buf[0] & 0x80) == 0;
            if src == server_addr {
                if let Some(caddr) = client_addr {
                    if drop_every_n > 0 && is_short_header {
                        down_short += 1;
                        if down_short.is_multiple_of(drop_every_n) {
                            d_down.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                    let _ = relay.send_to(&buf[..n], caddr).await;
                }
            } else {
                client_addr = Some(src);
                if drop_every_n > 0 && is_short_header {
                    up_short += 1;
                    if up_short.is_multiple_of(drop_every_n) {
                        d_up.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                let _ = relay.send_to(&buf[..n], server_addr).await;
            }
        }
    });
    (relay_addr, handle, dropped_up, dropped_down)
}

async fn free_udp_port() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap()
}

async fn free_tcp_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

async fn start_pair(
    client_fec: FecCfg,
    server_fec: FecCfg,
    drop_every_n: u64,
) -> (
    SocketAddr,
    Vec<tokio::task::AbortHandle>,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
) {
    start_pair_gso(client_fec, server_fec, drop_every_n, false).await
}

async fn start_pair_gso(
    client_fec: FecCfg,
    server_fec: FecCfg,
    drop_every_n: u64,
    gso: bool,
) -> (
    SocketAddr,
    Vec<tokio::task::AbortHandle>,
    Arc<AtomicU64>,
    Arc<AtomicU64>,
) {
    let server_bind = free_udp_port().await;
    let socks_bind = free_tcp_port().await;

    let server_cfg = ShadowQuicServerCfg {
        tag: "inbound".into(),
        bind_addr: server_bind,
        users: vec![AuthUser {
            username: "admin".into(),
            password: "secret".into(),
        }],
        jls_upstream: JlsUpstream::default(),
        server_name: Some("gateway.icloud.com".into()),
        alpn: vec!["h3".into()],
        zero_rtt: false,
        congestion_control: CongestionControl::Bbr,
        mtu_discovery: false,
        gso,
        fec: server_fec,
        ..Default::default()
    };
    let sq_server = ShadowQuicServer::new(server_cfg).await.unwrap();
    let real_server_addr = sq_server.endpoint.local_addr().unwrap();

    let (connect_addr, relay_handle, dropped_up, dropped_down) =
        spawn_lossy_udp_relay(real_server_addr, drop_every_n).await;

    let server_task =
        tokio::spawn(Manager::single(Box::new(sq_server), Arc::new(DirectOut::default())).run());

    let socks = SocksServer::new(SocksServerCfg {
        tag: "inbound".into(),
        default_outbound: None,
        bind_addr: socks_bind,
        users: vec![],
    })
    .await
    .unwrap();

    let client_cfg = ShadowQuicClientCfg {
        tag: "outbound".into(),
        addr: connect_addr.to_string(),
        server_name: "gateway.icloud.com".into(),
        username: "admin".into(),
        password: "secret".into(),
        alpn: vec!["h3".into()],
        chrome_parrot: true,
        zero_rtt: false,
        over_stream: false,
        max_connections: 1,
        connection_rotate_secs: 0,
        mtu_discovery: false,
        gso,
        congestion_control: CongestionControl::Bbr,
        fec: client_fec,
        ..Default::default()
    };
    let sq_client = ShadowQuicClient::new(client_cfg, Arc::new(ResolverManager::default()));
    let client_task = tokio::spawn(Manager::single(Box::new(socks), Arc::new(sq_client)).run());

    tokio::time::sleep(Duration::from_millis(120)).await;
    (
        socks_bind,
        vec![
            relay_handle.abort_handle(),
            server_task.abort_handle(),
            client_task.abort_handle(),
        ],
        dropped_up,
        dropped_down,
    )
}

async fn socks5_tcp_echo(socks_addr: SocketAddr, target: SocketAddr, payload: &[u8]) {
    let mut tcp = TcpStream::connect(socks_addr).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    let mut rep = [0u8; 2];
    tcp.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 0]);

    let IpAddr::V4(ip) = target.ip() else {
        panic!("expected ipv4");
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    tcp.write_all(&req).await.unwrap();
    let mut crep = [0u8; 10];
    tcp.read_exact(&mut crep).await.unwrap();
    assert_eq!(crep[1], 0);

    let payload_owned = payload.to_vec();
    let (mut r, mut w) = tcp.into_split();
    let writer = tokio::spawn(async move {
        w.write_all(&payload_owned).await.unwrap();
        let _ = w.shutdown().await;
    });
    let mut got = vec![0u8; payload.len()];
    timeout(Duration::from_secs(10), r.read_exact(&mut got))
        .await
        .expect("TCP echo timed out")
        .unwrap();
    writer.await.unwrap();
    assert_eq!(got, payload, "TCP echo payload corrupted");
}

async fn socks5_udp_probe(
    socks_addr: SocketAddr,
    target: SocketAddr,
    count: usize,
    gap_ms: u64,
) -> usize {
    let backing = TcpStream::connect(socks_addr).await.unwrap();
    let dgram = Socks5Datagram::bind(
        backing,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    )
    .await
    .unwrap();
    let target_tuple = (target.ip(), target.port());

    let mut received = HashSet::new();
    let mut recv_buf = vec![0u8; 2048];
    let mut sent = 0usize;
    let send_tick = async {
        for i in 0..count {
            let mut msg = Vec::with_capacity(96);
            msg.extend_from_slice(&(i as u32).to_be_bytes());
            msg.resize(96, (i & 0xff) as u8);
            dgram.send_to(&msg, target_tuple).await.unwrap();
            sent += 1;
            tokio::time::sleep(Duration::from_millis(gap_ms)).await;
        }
        let _ = sent;
    };
    tokio::pin!(send_tick);
    let mut send_done = false;
    let drain = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(drain);

    loop {
        tokio::select! {
            _ = &mut send_tick, if !send_done => {
                send_done = true;
                drain.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(500));
            }
            res = dgram.recv_from(&mut recv_buf) => {
                if let Ok((n, _)) = res && n == 96 {
                    let id = u32::from_be_bytes(recv_buf[..4].try_into().unwrap()) as usize;
                    received.insert(id);
                    if received.len() == count {
                        break;
                    }
                }
            }
            _ = &mut drain, if send_done => {
                break;
            }
        }
    }
    received.len()
}

#[tokio::test]
async fn fec_backward_compatibility_mixed_peers() {
    let udp_echo = spawn_echo_udp().await;
    let tcp_echo = spawn_echo_tcp().await;
    let fec_on = FecCfg {
        enabled: true,
        ..Default::default()
    };
    let fec_off = FecCfg {
        enabled: false,
        ..Default::default()
    };

    for (name, c_fec, s_fec) in [
        ("client_on_server_off", fec_on.clone(), fec_off.clone()),
        ("client_off_server_on", fec_off, fec_on),
    ] {
        let (socks_addr, tasks, _, _) = start_pair(c_fec, s_fec, 0).await;
        let payload = vec![0x42u8; 4096];
        socks5_tcp_echo(socks_addr, tcp_echo, &payload).await;
        let ok = socks5_udp_probe(socks_addr, udp_echo, 5, 5).await;
        assert_eq!(ok, 5, "{name}: expected 5/5 UDP packets without loss");
        for t in tasks {
            t.abort();
        }
    }
}

#[tokio::test]
async fn fec_recovers_udp_and_tcp_under_20_percent_1rtt_loss() {
    let udp_echo = spawn_echo_udp().await;
    let tcp_echo = spawn_echo_tcp().await;
    const PKTS: usize = 40;

    // Baseline without FEC
    let fec_off = FecCfg {
        enabled: false,
        ..Default::default()
    };
    let (socks_off, tasks_off, up_off, down_off) = start_pair(fec_off.clone(), fec_off, 5).await;
    socks5_tcp_echo(socks_off, tcp_echo, &vec![0x11u8; 2048]).await;
    let ok_off = socks5_udp_probe(socks_off, udp_echo, PKTS, 8).await;
    let d_off = (
        up_off.load(Ordering::Relaxed),
        down_off.load(Ordering::Relaxed),
    );
    for t in tasks_off {
        t.abort();
    }

    // With 1-RTT GF(256) Cauchy sliding-window FEC + HARQ + tail repair
    let fec_on = FecCfg {
        enabled: true,
        mode: FecModeCfg::Fixed,
        max_redundancy: 0.50,
        fixed_redundancy: 0.45,
        window_size: 8,
        tail_repair: true,
        harq: true,
    };
    let (socks_on, tasks_on, up_on, down_on) = start_pair(fec_on.clone(), fec_on, 5).await;
    // Warm up 1-RTT EnableFec negotiation before measuring UDP delivery.
    socks5_tcp_echo(socks_on, tcp_echo, &vec![0x22u8; 2048]).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let ok_on = socks5_udp_probe(socks_on, udp_echo, PKTS, 8).await;
    let big_tcp: Vec<u8> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
    socks5_tcp_echo(socks_on, tcp_echo, &big_tcp).await;
    let d_on = (
        up_on.load(Ordering::Relaxed),
        down_on.load(Ordering::Relaxed),
    );
    for t in tasks_on {
        t.abort();
    }

    println!(
        "20% loss UDP recovery: without_fec={ok_off}/{PKTS} (dropped up={} down={}), with_fec={ok_on}/{PKTS} (dropped up={} down={})",
        d_off.0, d_off.1, d_on.0, d_on.1
    );
    assert!(
        ok_on >= 38,
        "expected >= 38/{PKTS} UDP delivery with FEC under 20% loss, got {ok_on} (baseline {ok_off})"
    );
    assert!(
        ok_on > ok_off,
        "expected FEC ({ok_on}) to outperform baseline ({ok_off})"
    );
}

#[tokio::test]
async fn multi_stream_gso_with_varying_sizes_recovers_without_connection_close() {
    let tcp_echo = spawn_echo_tcp().await;
    let fec_on = FecCfg {
        enabled: true,
        mode: FecModeCfg::Fixed,
        max_redundancy: 0.40,
        fixed_redundancy: 0.30,
        window_size: 12,
        tail_repair: true,
        harq: true,
    };
    let (socks_addr, tasks, dropped_up, dropped_down) =
        start_pair_gso(fec_on.clone(), fec_on, 5, true).await;

    // Warm up 1-RTT EnableFec negotiation.
    socks5_tcp_echo(socks_addr, tcp_echo, &vec![0x33u8; 2048]).await;
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Launch 4 concurrent TCP streams with varying non-aligned sizes to trigger
    // mixed packet sizes inside GSO batches under 20% packet loss.
    let sizes = [137_000usize, 193_513, 251_007, 311_219];
    let mut handles = Vec::new();
    for (idx, len) in sizes.into_iter().enumerate() {
        let payload: Vec<u8> = (0..len)
            .map(|i| ((i.wrapping_mul(31) + idx * 17) % 251) as u8)
            .collect();
        handles.push(tokio::spawn(async move {
            socks5_tcp_echo(socks_addr, tcp_echo, &payload).await;
        }));
    }
    for h in handles {
        timeout(Duration::from_secs(20), h)
            .await
            .expect("multi-stream GSO FEC echo timed out")
            .unwrap();
    }
    println!(
        "multi_stream_gso_loss passed: dropped up={} down={}",
        dropped_up.load(Ordering::Relaxed),
        dropped_down.load(Ordering::Relaxed)
    );
    for t in tasks {
        t.abort();
    }
}
