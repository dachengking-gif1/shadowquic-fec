use std::{sync::Arc, time::Duration};

use shadowquic::{
    config::{
        AuthUser, CongestionControl, FecCfg, FecModeCfg, JlsUpstream, ShadowQuicClientCfg,
        ShadowQuicServerCfg,
    },
    direct::outbound::DirectOut,
    dns::ResolverManager,
    msgs::{
        SDecode, SEncode,
        squic::{ExtOpcodeConn, SQExtError, SQExtOpcode, SQReq},
    },
    shadowquic::{inbound::ShadowQuicServer, outbound::ShadowQuicClient},
    squic::outbound::negotiate_fec,
};
use tokio::net::UdpSocket;
use tokio::time::timeout;

async fn free_udp_port() -> std::net::SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap()
}

#[tokio::test]
async fn diag_echo_works_and_negotiates_fec_v4() {
    let server_bind = free_udp_port().await;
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
        gso: false,
        fec: FecCfg {
            enabled: true,
            mode: FecModeCfg::Adaptive,
            window_size: 32,
            ..Default::default()
        },
        ..Default::default()
    };
    let server = ShadowQuicServer::new(server_cfg).await.unwrap();
    let real_addr = server.endpoint.local_addr().unwrap();
    let server_task = tokio::spawn(
        shadowquic::Manager::single(Box::new(server), Arc::new(DirectOut::default())).run(),
    );

    let client_cfg = ShadowQuicClientCfg {
        tag: "outbound".into(),
        addr: real_addr.to_string(),
        server_name: "gateway.icloud.com".into(),
        username: "admin".into(),
        password: "secret".into(),
        alpn: vec!["h3".into()],
        chrome_parrot: false,
        zero_rtt: false,
        max_connections: 1,
        connection_rotate_secs: 0,
        mtu_discovery: false,
        gso: false,
        congestion_control: CongestionControl::Bbr,
        fec: FecCfg {
            enabled: true,
            mode: FecModeCfg::Adaptive,
            window_size: 32,
            ..Default::default()
        },
        ..Default::default()
    };
    let client = ShadowQuicClient::new(client_cfg, Arc::new(ResolverManager::default()));
    let conn = timeout(Duration::from_secs(10), client.get_conn())
        .await
        .expect("connect timed out")
        .expect("connect failed");

    let version = timeout(Duration::from_secs(5), negotiate_fec(&conn))
        .await
        .expect("FEC negotiation timed out")
        .expect("FEC negotiation failed");
    assert_eq!(
        version, 4,
        "both sides must negotiate FEC delivery telemetry"
    );

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let payload = vec![0x5au8; 16 * 1024];
    SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::DiagEcho(payload.clone())))
        .encode(&mut send)
        .await
        .unwrap();
    let echoed = Result::<Vec<u8>, SQExtError>::decode(&mut recv)
        .await
        .unwrap()
        .expect("diag echo rejected");
    assert_eq!(echoed, payload);

    drop(conn);
    server_task.abort();
}
