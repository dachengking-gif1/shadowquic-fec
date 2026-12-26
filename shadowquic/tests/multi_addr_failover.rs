use std::net::SocketAddr;
use std::sync::Arc;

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
use tokio::time::{Duration, Instant, timeout};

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

async fn socks_tcp_echo_round_trip(socks_addr: SocketAddr, echo_addr: SocketAddr, payload: &[u8]) {
    let mut stream = TcpStream::connect(socks_addr).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [0x05, 0x00]);

    let SocketAddr::V4(v4) = echo_addr else {
        panic!("expected ipv4 echo addr");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();

    let mut resp = [0u8; 10];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp[1], 0x00);

    stream.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(got, payload);
}

#[tokio::test]
async fn blackholed_primary_addr_fails_over_to_extra_addrs_and_caches_cooldown() {
    let echo_addr = spawn_echo_tcp().await;

    // Bind a UDP socket that silently drops all packets to simulate a blackholed IPv6/backup path.
    let blackhole_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let blackhole_addr = blackhole_sock.local_addr().unwrap();
    let _blackhole_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while blackhole_sock.recv_from(&mut buf).await.is_ok() {}
    });

    // Reserve a real server UDP port on localhost.
    let server_bind: SocketAddr = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    };
    let socks_bind: SocketAddr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    let server_cfg = ShadowQuicServerCfg {
        tag: "inbound".into(),
        default_outbound: None,
        bind_addr: server_bind,
        users: vec![AuthUser {
            username: "u".into(),
            password: "p".into(),
        }],
        server_name: Some("example.com".into()),
        jls_upstream: JlsUpstream {
            addr: "127.0.0.1:9".into(),
            rate_limit: u64::MAX,
        },
        alpn: vec!["h3".into()],
        zero_rtt: true,
        congestion_control: CongestionControl::Bbr,
        initial_mtu: 1300,
        min_mtu: 1200,
        gso: true,
        mtu_discovery: false,
        blackhole_detection: false,
        blackhole_threshold: 15,
        user_store: None,
        store_flush_interval: 0,
        max_concurrent_bidi_streams: 100,
        max_concurrent_uni_streams: 100,
        stream_receive_window: 1_000_000,
        receive_window: None,
        send_window: None,
        fec: FecCfg {
            enabled: true,
            mode: FecModeCfg::Adaptive,
            max_redundancy: 0.35,
            fixed_redundancy: 0.20,
            window_size: 16,
            tail_repair: true,
            harq: true,
        },
    };

    let client_cfg = ShadowQuicClientCfg {
        tag: "outbound".into(),
        addr: blackhole_addr.to_string(),
        extra_addrs: vec![server_bind.to_string()],
        username: "u".into(),
        password: "p".into(),
        server_name: "example.com".into(),
        alpn: vec!["h3".into()],
        zero_rtt: true,
        congestion_control: CongestionControl::Bbr,
        initial_mtu: 1300,
        min_mtu: 1200,
        chrome_parrot: false,
        max_connections: 1,
        connection_rotate_secs: 0,
        fec: FecCfg {
            enabled: true,
            mode: FecModeCfg::Adaptive,
            max_redundancy: 0.35,
            fixed_redundancy: 0.20,
            window_size: 16,
            tail_repair: true,
            harq: true,
        },
        ..Default::default()
    };

    let socks_cfg = SocksServerCfg {
        tag: "inbound".into(),
        default_outbound: None,
        bind_addr: socks_bind,
        users: vec![],
    };

    let resolvers = Arc::new(ResolverManager::default());
    let server = ShadowQuicServer::new(server_cfg).await.unwrap();
    let real_server_addr = server.endpoint.local_addr().unwrap();
    let _ = real_server_addr;
    let client = ShadowQuicClient::new(client_cfg, resolvers);
    let socks = SocksServer::new(socks_cfg).await.unwrap();
    let direct = DirectOut::default();

    let srv_task = tokio::spawn(Manager::single(Box::new(server), Arc::new(direct)).run());
    let cli_task = tokio::spawn(Manager::single(Box::new(socks), Arc::new(client)).run());

    tokio::time::sleep(Duration::from_millis(200)).await;

    // First request hits the blackhole, fails over to `extra_addrs`, and succeeds transparently.
    timeout(
        Duration::from_secs(9),
        socks_tcp_echo_round_trip(socks_bind, echo_addr, b"hello-failover-1"),
    )
    .await
    .expect("first failover request timed out");

    // Second request must reuse the healthy fallback immediately (< 1s).
    let t1 = Instant::now();
    timeout(
        Duration::from_secs(2),
        socks_tcp_echo_round_trip(socks_bind, echo_addr, b"hello-failover-2"),
    )
    .await
    .expect("second request should reuse healthy fallback");
    assert!(t1.elapsed() < Duration::from_secs(1));

    srv_task.abort();
    cli_task.abort();
}
