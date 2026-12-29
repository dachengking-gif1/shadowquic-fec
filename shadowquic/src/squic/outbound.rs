use bytes::Bytes;
use std::{
    io,
    pin::Pin,
    sync::{Arc, atomic::Ordering::Relaxed},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{Receiver, Sender, channel};

use tracing::Instrument;
use tracing::{Level, debug, error, info, span, trace};

use crate::config::AuthUser;
use crate::error::SResult;
use crate::msgs::squic::{
    ConnStats, ExtOpcodeConn, ExtOpcodeUser, SQExtError, SQExtOpcode, UserStats,
};
use crate::{
    AnyUdpRecv, ProxyRequest, UdpRecv,
    error::SError,
    msgs::{SDecode, SEncode, socks5::SocksAddr, squic::SQReq},
    quic::{QuicConnection, QuicErrorRepr},
    squic::{handle_udp_recv_ctrl, handle_udp_send},
};

use super::{SQConn, SQConnStats, inbound::Unsplit};

const EARLY_TCP_REPLAY_CAP: usize = 64 * 1024;
const EARLY_UDP_REPLAY_CAP: usize = 16;

/// Returns true when an error indicates that early 0-RTT data was rejected by the server
/// while the underlying QUIC connection itself falls back to 1-RTT.
pub(crate) fn is_zero_rtt_rejected(err: &SError) -> bool {
    match err {
        SError::Io(io_err) => {
            #[cfg(feature = "shadowquic-quinn")]
            if io_err.get_ref().is_some_and(|inner| {
                matches!(
                    inner.downcast_ref::<quinn::ReadError>(),
                    Some(quinn::ReadError::ZeroRttRejected)
                ) || matches!(
                    inner.downcast_ref::<quinn::WriteError>(),
                    Some(quinn::WriteError::ZeroRttRejected)
                )
            }) {
                return true;
            }
            io_err.to_string().contains("0-RTT rejected")
        }
        SError::QuicError(QuicErrorRepr::QuicReadExactError(msg))
        | SError::QuicError(QuicErrorRepr::QuicWrite(msg))
        | SError::QuicError(QuicErrorRepr::QuicConnection(msg)) => msg.contains("0-RTT rejected"),
        _ => false,
    }
}

struct EarlyReplayTcp<'a, S: ?Sized> {
    inner: &'a mut S,
    captured_tx: Vec<u8>,
    downstream_started: bool,
    cap_exceeded: bool,
    confirmed_flag: &'a std::sync::atomic::AtomicBool,
}

impl<S: AsyncRead + Unpin + ?Sized> AsyncRead for EarlyReplayTcp<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let new_bytes = &buf.filled()[before..];
            if !new_bytes.is_empty() && !self.downstream_started && !self.cap_exceeded {
                if self.captured_tx.len() + new_bytes.len() <= EARLY_TCP_REPLAY_CAP {
                    self.captured_tx.extend_from_slice(new_bytes);
                } else {
                    self.cap_exceeded = true;
                    self.captured_tx = Vec::new();
                }
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin + ?Sized> AsyncWrite for EarlyReplayTcp<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
            && !self.downstream_started
        {
            self.downstream_started = true;
            self.captured_tx = Vec::new();
            self.confirmed_flag.store(true, Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

struct ReplayUdpState {
    inner: AnyUdpRecv,
    captured: Vec<(Bytes, SocksAddr)>,
    replay_cursor: usize,
    cap_exceeded: bool,
}

struct EarlyReplayUdp(Arc<tokio::sync::Mutex<ReplayUdpState>>);

#[async_trait::async_trait]
impl UdpRecv for EarlyReplayUdp {
    async fn recv_from(&mut self) -> Result<(Bytes, SocksAddr), SError> {
        let mut guard = self.0.lock().await;
        if guard.replay_cursor < guard.captured.len() {
            let item = guard.captured[guard.replay_cursor].clone();
            guard.replay_cursor += 1;
            return Ok(item);
        }
        let item = guard.inner.recv_from().await?;
        if !guard.cap_exceeded {
            if guard.captured.len() < EARLY_UDP_REPLAY_CAP {
                guard.captured.push(item.clone());
                guard.replay_cursor = guard.captured.len();
            } else {
                guard.cap_exceeded = true;
                guard.captured = Vec::new();
                guard.replay_cursor = 0;
            }
        }
        Ok(item)
    }
}

/// Handling a proxy request and starting proxy task with given squic connection
pub async fn handle_request<C: QuicConnection>(
    req: ProxyRequest,
    conn: SQConn<C>,
    over_stream: bool,
    half_close_timeout: u64,
) -> Result<(), SError> {
    if conn.collect_stats.load(Relaxed) || tracing::enabled!(Level::INFO) {
        let conn_clone = conn.clone();
        tokio::spawn(
            async move {
                let _ = print_stats(&conn_clone).await;
            }
            .in_current_span(),
        );
    }

    match req {
        crate::ProxyRequest::Tcp(mut tcp_session) => {
            if conn.zero_rtt_confirmed.load(Relaxed) {
                let (mut send, recv, id) = QuicConnection::open_bi(&conn.conn).await?;
                let _span = span!(Level::INFO, "bistream", id = id);
                info!(dst = %tcp_session.dst, "bistream opened for tcp");
                let req_hdr = SQReq::SQConnect(tcp_session.dst.clone());
                req_hdr.encode(&mut send).await?;
                trace!(dst = %tcp_session.dst, "tcp connect req header sent");

                let u: (u64, u64) = crate::utils::copy::copy_bidirectional(
                    &mut Unsplit {
                        s: crate::quic::PrioritySendStream::new(conn.conn.clone(), send),
                        r: recv,
                    },
                    &mut tcp_session.stream,
                    8 * 1024,
                    8 * 1024,
                    half_close_timeout,
                )
                .await?;
                info!(
                    "request:{} finished, upload:{}bytes,download:{}bytes",
                    tcp_session.dst, u.1, u.0
                );
                return Ok(());
            }

            let mut captured_tx = Vec::new();
            let mut downstream_started = false;
            let mut cap_exceeded = false;
            let first_attempt: Result<(u64, u64), SError> = async {
                let (mut send, recv, id) = QuicConnection::open_bi(&conn.conn).await?;
                let _span = span!(Level::INFO, "bistream", id = id);
                info!(dst = %tcp_session.dst, "bistream opened for tcp");
                let req_hdr = SQReq::SQConnect(tcp_session.dst.clone());
                req_hdr.encode(&mut send).await?;
                trace!(dst = %tcp_session.dst, "tcp connect req header sent");

                let mut replay_local = EarlyReplayTcp {
                    inner: &mut *tcp_session.stream,
                    captured_tx: Vec::new(),
                    downstream_started: false,
                    cap_exceeded: false,
                    confirmed_flag: &conn.zero_rtt_confirmed,
                };
                let copy_res = crate::utils::copy::copy_bidirectional(
                    &mut Unsplit {
                        s: crate::quic::PrioritySendStream::new(conn.conn.clone(), send),
                        r: recv,
                    },
                    &mut replay_local,
                    8 * 1024,
                    8 * 1024,
                    half_close_timeout,
                )
                .await;
                captured_tx = replay_local.captured_tx;
                downstream_started = replay_local.downstream_started;
                cap_exceeded = replay_local.cap_exceeded;
                Ok(copy_res?)
            }
            .await;

            match first_attempt {
                Ok(u) => {
                    conn.zero_rtt_confirmed.store(true, Relaxed);
                    info!(
                        "request:{} finished, upload:{}bytes,download:{}bytes",
                        tcp_session.dst, u.1, u.0
                    );
                }
                Err(err) if is_zero_rtt_rejected(&err) && !downstream_started && !cap_exceeded => {
                    conn.zero_rtt_rejected.store(true, Relaxed);
                    debug!(
                        dst = %tcp_session.dst,
                        replayed_bytes = captured_tx.len(),
                        "0-RTT rejected by server, seamlessly retrying TCP request on 1-RTT stream"
                    );
                    conn.conn.wait_0rtt_accepted().await?;
                    conn.zero_rtt_confirmed.store(true, Relaxed);

                    let (mut send, recv, id) = QuicConnection::open_bi(&conn.conn).await?;
                    let _span = span!(Level::INFO, "bistream", id = id);
                    let req_hdr = SQReq::SQConnect(tcp_session.dst.clone());
                    req_hdr.encode(&mut send).await?;
                    let pre_sent = captured_tx.len() as u64;
                    if !captured_tx.is_empty() {
                        send.write_all(&captured_tx)
                            .await
                            .map_err(|e| QuicErrorRepr::QuicWrite(format!("{}", e)))?;
                        captured_tx = Vec::new();
                    }
                    drop(captured_tx);

                    let u: (u64, u64) = crate::utils::copy::copy_bidirectional(
                        &mut Unsplit {
                            s: crate::quic::PrioritySendStream::new(conn.conn.clone(), send),
                            r: recv,
                        },
                        &mut tcp_session.stream,
                        8 * 1024,
                        8 * 1024,
                        half_close_timeout,
                    )
                    .await?;
                    info!(
                        "request:{} finished, upload:{}bytes,download:{}bytes",
                        tcp_session.dst,
                        u.1 + pre_sent,
                        u.0
                    );
                }
                Err(err) => return Err(err),
            }
        }

        crate::ProxyRequest::Udp(udp_session) => {
            if conn.zero_rtt_confirmed.load(Relaxed) {
                let (mut send, recv, id) = QuicConnection::open_bi(&conn.conn).await?;
                let _span = span!(Level::INFO, "bistream", id = id);
                info!(bind_addr = %udp_session.bind_addr, "bistream opened for udp association");
                let req_hdr = if over_stream {
                    SQReq::SQAssociatOverStream(udp_session.bind_addr.clone())
                } else {
                    SQReq::SQAssociatOverDatagram(udp_session.bind_addr.clone())
                };
                req_hdr.encode(&mut send).await?;
                trace!("udp associate req header sent");

                let fut2 = handle_udp_recv_ctrl(recv, udp_session.send.clone(), conn.clone());
                let fut1 = handle_udp_send(send, udp_session.recv, conn, over_stream);
                let fut3 = async {
                    let Some(mut ctrl) = udp_session.stream else {
                        return Ok(());
                    };
                    let mut buf = [0u8];
                    ctrl.read_exact(&mut buf)
                        .await
                        .map_err(|x| SError::UDPSessionClosed(x.to_string()))?;
                    error!("unexpected data received from socks control stream");
                    Err(SError::UDPSessionClosed(
                        "unexpected data received from socks control stream".into(),
                    )) as Result<(), SError>
                };
                tokio::try_join!(fut1, fut2, fut3)?;
                info!("udp association to {} ended", udp_session.bind_addr);
                return Ok(());
            }

            let state = Arc::new(tokio::sync::Mutex::new(ReplayUdpState {
                inner: udp_session.recv,
                captured: Vec::new(),
                replay_cursor: 0,
                cap_exceeded: false,
            }));
            let mut ctrl_stream = udp_session.stream;

            for attempt in 0..2 {
                let run_res: Result<(), SError> = async {
                    let (mut send, recv, id) = QuicConnection::open_bi(&conn.conn).await?;
                    let _span = span!(Level::INFO, "bistream", id = id);
                    info!(bind_addr = %udp_session.bind_addr, "bistream opened for udp association");
                    let req_hdr = if over_stream {
                        SQReq::SQAssociatOverStream(udp_session.bind_addr.clone())
                    } else {
                        SQReq::SQAssociatOverDatagram(udp_session.bind_addr.clone())
                    };
                    req_hdr.encode(&mut send).await?;
                    trace!("udp associate req header sent");

                    let fut2 = handle_udp_recv_ctrl(recv, udp_session.send.clone(), conn.clone());
                    let fut1 = handle_udp_send(
                        send,
                        Box::new(EarlyReplayUdp(state.clone())),
                        conn.clone(),
                        over_stream,
                    );
                    let fut3 = async {
                        let Some(ctrl) = ctrl_stream.as_mut() else {
                            return Ok(());
                        };
                        let mut buf = [0u8];
                        ctrl.read_exact(&mut buf)
                            .await
                            .map_err(|x| SError::UDPSessionClosed(x.to_string()))?;
                        error!("unexpected data received from socks control stream");
                        Err(SError::UDPSessionClosed(
                            "unexpected data received from socks control stream".into(),
                        )) as Result<(), SError>
                    };
                    tokio::try_join!(fut1, fut2, fut3)?;
                    Ok(())
                }
                .await;

                match run_res {
                    Ok(()) => {
                        conn.zero_rtt_confirmed.store(true, Relaxed);
                        info!("udp association to {} ended", udp_session.bind_addr);
                        return Ok(());
                    }
                    Err(err)
                        if attempt == 0
                            && is_zero_rtt_rejected(&err)
                            && !state.lock().await.cap_exceeded =>
                    {
                        conn.zero_rtt_rejected.store(true, Relaxed);
                        debug!(
                            bind_addr = %udp_session.bind_addr,
                            "0-RTT rejected by server, seamlessly retrying UDP association on 1-RTT stream"
                        );
                        conn.conn.wait_0rtt_accepted().await?;
                        conn.zero_rtt_confirmed.store(true, Relaxed);
                        conn.send_id_store.inner.write().await.clear();
                        state.lock().await.replay_cursor = 0;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(())
}

/// Helper function to create new stream for proxy dstination
#[allow(dead_code)]
pub async fn connect_tcp<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    dst: SocksAddr,
) -> Result<Unsplit<crate::quic::PrioritySendStream<C>, C::RecvStream>, crate::error::SError> {
    let conn = sq_conn;

    let (mut send, recv, _id) = conn.open_bi().await?;

    info!(dst = %dst, "bistream opened for tcp");
    let req = SQReq::SQConnect(dst.clone());
    req.encode(&mut send).await?;
    trace!("tcp connect req header sent");

    Ok(Unsplit {
        s: crate::quic::PrioritySendStream::new(conn.conn.clone(), send),
        r: recv,
    })
}

pub async fn get_peer_conn_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
) -> SResult<Result<ConnStats, SQExtError>> {
    let (mut send, mut recv, _id) = sq_conn.open_bi().await?;
    let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::GetConnStats));
    req.encode(&mut send).await?;
    let response = Result::<ConnStats, SQExtError>::decode(&mut recv).await?;
    Ok(response)
}

/// Exchange an HTTP/3-shaped SETTINGS preface over the new connection so early 1-RTT packet
/// timing and frame sizes resemble Chrome opening HTTP/3 control/QPACK streams.
pub async fn send_h3_preface<C: QuicConnection>(sq_conn: &SQConn<C>) -> SResult<()> {
    let (mut send, mut recv, _id) = sq_conn.open_bi().await?;
    // Chrome H3 SETTINGS payload shape: QPACK_MAX_TABLE_CAPACITY(1)=65536,
    // MAX_FIELD_SECTION_SIZE(6)=262144, QPACK_BLOCKED_STREAMS(7)=100, H3_DATAGRAM(0x33)=1 + QPACK streams
    let client_settings: Vec<u8> = vec![
        0x00, 0x04, 0x13, 0x01, 0x80, 0x01, 0x00, 0x00, 0x06, 0x80, 0x04, 0x00, 0x00, 0x07, 0x40,
        0x64, 0x33, 0x01, 0xc0, 0x00, 0x00, 0x02, 0x03,
    ];
    let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::H3SettingsPreface(
        client_settings,
    )));
    req.encode(&mut send).await?;
    let _ = Vec::<u8>::decode(&mut recv).await;
    Ok(())
}

/// Negotiate 1-RTT GF(256) FEC + HARQ over an encrypted bistream so handshake
/// Transport Parameters stay identical to Chrome 155.
///
/// Returns the negotiated FEC protocol version (`0` = declined, `1` = baseline v1,
/// `2` = interleaved burst FEC + bidirectional `FEC_TELEMETRY`,
/// `3` = stride 2/3/4 interleaving + window 32, `4` = receiver delivery reports).
pub async fn negotiate_fec<C: QuicConnection>(sq_conn: &SQConn<C>) -> SResult<u8> {
    let (mut send, mut recv, _id) = sq_conn.open_bi().await?;
    let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::EnableFec(
        crate::msgs::squic::FEC_PROTO_V4,
    )));
    req.encode(&mut send).await?;
    let resp = Result::<u8, SQExtError>::decode(&mut recv).await?;
    match resp {
        Ok(ver) if ver >= crate::msgs::squic::FEC_PROTO_V1 => {
            Ok(ver.min(crate::msgs::squic::FEC_PROTO_V4))
        }
        Err(SQExtError::NotAvailable) => {
            // Backward-compatible fallback for v0.4.9-fec.1 servers supporting only version 1.
            let (mut send_v1, mut recv_v1, _id) = sq_conn.open_bi().await?;
            let req_v1 = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::EnableFec(
                crate::msgs::squic::FEC_PROTO_V1,
            )));
            req_v1.encode(&mut send_v1).await?;
            let resp_v1 = Result::<u8, SQExtError>::decode(&mut recv_v1).await?;
            match resp_v1 {
                Ok(crate::msgs::squic::FEC_PROTO_V1) => Ok(crate::msgs::squic::FEC_PROTO_V1),
                _ => Ok(0),
            }
        }
        _ => Ok(0),
    }
}

/// Ask the server to cap its send rate on this connection.
pub(crate) async fn request_download_bandwidth<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    bps: u64,
) -> SResult<Result<(), SQExtError>> {
    let (mut send, mut recv, _id) = sq_conn.open_bi().await?;
    let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::SetDownloadBandwidth(bps)));
    req.encode(&mut send).await?;
    Result::<(), SQExtError>::decode(&mut recv).await
}

pub(crate) async fn join_download_budget<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    group: u128,
    bits_per_second: u64,
) -> SResult<Result<(), SQExtError>> {
    let (mut send, mut recv, _id) = sq_conn.open_bi().await?;
    let req = SQReq::SQExtension(SQExtOpcode::Conn(ExtOpcodeConn::JoinDownloadBudget(
        crate::msgs::squic::DownloadBudget {
            group,
            bits_per_second,
        },
    )));
    req.encode(&mut send).await?;
    Result::<(), SQExtError>::decode(&mut recv).await
}

pub async fn add_user<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
    password: &str,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(
        sq_conn,
        ExtOpcodeUser::AddUser(AuthUser {
            username: username.to_owned(),
            password: password.to_owned(),
        }),
    )
    .await
}

pub async fn remove_user<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::RemoveUser(username.to_owned())).await
}

pub async fn list_users<C: QuicConnection>(
    sq_conn: &SQConn<C>,
) -> SResult<Result<Vec<String>, SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::ListUsers).await
}

pub async fn get_user_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
) -> SResult<Result<UserStats, SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::GetUserStats(username.to_owned())).await
}

pub async fn get_all_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
) -> SResult<Result<Vec<UserStats>, SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::GetAllStats).await
}

pub async fn kill_user_conns<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::KillUserConn(username.to_owned())).await
}

pub async fn clear_user_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    username: &str,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::ClearUserStats(username.to_owned())).await
}

pub async fn clear_all_stats<C: QuicConnection>(
    sq_conn: &SQConn<C>,
) -> SResult<Result<(), SQExtError>> {
    send_user_extension(sq_conn, ExtOpcodeUser::ClearAllStats).await
}

async fn send_user_extension<C: QuicConnection, R: SDecode>(
    sq_conn: &SQConn<C>,
    opcode: ExtOpcodeUser,
) -> SResult<Result<R, SQExtError>> {
    let (mut send, mut recv, _id) = sq_conn.open_bi().await?;
    let req = SQReq::SQExtension(SQExtOpcode::User(opcode));
    req.encode(&mut send).await?;
    let response = Result::<R, SQExtError>::decode(&mut recv).await?;
    Ok(response)
}

async fn print_stats<C: QuicConnection>(sq_conn: &SQConn<C>) -> SResult<()> {
    let Ok(_refresh) = sq_conn.stats_refresh.try_lock() else {
        return Ok(()); // if we can't get the lock, it means another task is already printing stats, so we skip this one.
    };
    if sq_conn
        .stats
        .lock()
        .await
        .as_ref()
        .is_some_and(|stats| stats.time.elapsed() < Duration::from_secs(10))
    {
        return Ok(());
    }

    let uplink = sq_conn.get_conn_stats().ok_or(SError::ProtocolUnimpl)?;
    log_conn_stats(&uplink, "uplink");

    let downlink =
        match tokio::time::timeout(Duration::from_secs(10), get_peer_conn_stats(sq_conn)).await {
            Ok(Ok(Ok(stats))) => stats,
            _ => {
                trace!("failed to get peer conn stats. Api may not be implemented");
                return Err(SError::ProtocolUnimpl);
            }
        };
    log_conn_stats(&downlink, "downlink");

    *sq_conn.stats.lock().await = Some(SQConnStats {
        uplink,
        downlink,
        time: Instant::now(),
        birth_time: sq_conn.birth_time,
    });
    Ok(())
}

fn log_conn_stats(stats: &ConnStats, direction: &'static str) {
    info!(
        packet_loss_rate=%format!("{:.2}%", stats.lost_packets as f32 / (stats.sent_packets + 1) as f32 * 100.0),
        rtt = %format!("{:.1}ms", stats.rtt),
        mtu = stats.current_mtu,
        "{} connection stats",
        direction
    );
}

/// associate a udp socket in the remote server
/// return a socket-like send, recv handle.
#[allow(dead_code)]
pub async fn associate_udp<C: QuicConnection>(
    sq_conn: &SQConn<C>,
    dst: SocksAddr,
    over_stream: bool,
) -> Result<(Sender<(Bytes, SocksAddr)>, Receiver<(Bytes, SocksAddr)>), SError> {
    let conn = sq_conn;

    let (mut send, recv, _id) = conn.open_bi().await?;

    info!(bind_addr = %dst, "bistream opened for udp association");

    let req = if over_stream {
        SQReq::SQAssociatOverStream(dst.clone())
    } else {
        SQReq::SQAssociatOverDatagram(dst.clone())
    };
    req.encode(&mut send).await?;
    let (local_send, udp_recv) = channel::<(Bytes, SocksAddr)>(512);
    let (udp_send, local_recv) = channel::<(Bytes, SocksAddr)>(512);
    let local_send = Arc::new(local_send);
    let fut2 = handle_udp_recv_ctrl(recv, local_send, conn.clone());
    let fut1 = handle_udp_send(send, Box::new(local_recv), conn.clone(), over_stream);

    tokio::spawn(
        async {
            match tokio::try_join!(fut1, fut2) {
                Err(e) => error!("udp association ended due to {}", e),
                Ok(_) => trace!("udp association ended"),
            }
        }
        .in_current_span(),
    );

    Ok((udp_send, udp_recv))
}
