use bytes::Bytes;
use std::{collections::HashMap, pin::Pin, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    select,
    sync::mpsc::{Sender, channel},
};
use tracing::{Instrument, info, info_span, trace};

use crate::{
    AnyUdpRecv, AnyUdpSend, ProxyRequest, StatsContext, Stoppable, TcpSession, TcpTrait,
    UdpSession, UserContext,
    config::AuthUser,
    error::{SError, SResult},
    msgs::{
        SEncode,
        socks5::SocksAddr,
        squic::{
            ExtOpcodeConn, ExtOpcodeUser, SQ_REQ_AUTHENTICATE, SQExtError, SQExtOpcode, SQReq,
            SunnyCredential, UserStats,
        },
    },
    quic::QuicConnection,
    squic::wait_sunny_auth,
    utils::dual_socket::ToCanonical,
};

use super::{SQConn, handle_udp_packet_recv, handle_udp_recv_ctrl, handle_udp_send};

pub type SunnyQuicUsers = Arc<HashMap<SunnyCredential, String>>;

use quinn_proto::congestion::SharedPacer;

/// Lookup is scoped to the authenticated account on this server inbound.
#[derive(Default)]
pub(crate) struct DownloadGroups {
    groups: std::sync::Mutex<HashMap<(String, u128), std::sync::Weak<SharedPacer>>>,
}

impl DownloadGroups {
    fn join(
        &self,
        conn: &impl QuicConnection,
        user: String,
        request: crate::msgs::squic::DownloadBudget,
    ) -> Result<(), SQExtError> {
        let mut groups = self.groups.lock().unwrap();
        let key = (user, request.group);
        if let Some(group) = groups.get(&key).and_then(std::sync::Weak::upgrade) {
            if group.rate_bps() != request.bits_per_second {
                return Err(SQExtError::Other(
                    "download budget differs from existing group".into(),
                ));
            }
            return conn
                .set_shared_pacer(group)
                .then_some(())
                .ok_or(SQExtError::NotAvailable);
        }
        let group = Arc::new(
            SharedPacer::new(request.bits_per_second)
                .ok_or_else(|| SQExtError::Other("download bandwidth must be positive".into()))?,
        );
        if !conn.set_shared_pacer(group.clone()) {
            return Err(SQExtError::NotAvailable);
        }
        groups.retain(|_, group| group.strong_count() != 0);
        groups.insert(key, Arc::downgrade(&group));
        Ok(())
    }
}

#[async_trait::async_trait]
pub trait UserManager: Send + Sync {
    async fn add_user(&self, user: AuthUser) -> Result<(), SQExtError>;
    async fn remove_user(&self, username: &str) -> Result<(), SQExtError>;
    async fn list_users(&self) -> Result<Vec<String>, SQExtError>;
    async fn get_user_stats(&self, username: &str) -> Result<UserStats, SQExtError>;
    async fn get_all_stats(&self) -> Result<Vec<UserStats>, SQExtError>;
    async fn kill_user_conns(&self, username: &str) -> Result<(), SQExtError>;
    async fn clear_user_stats(&self, username: &str) -> Result<(), SQExtError>;
    async fn clear_all_stats(&self) -> Result<(), SQExtError>;
}

#[derive(Clone)]
pub struct SQServerConn<C: QuicConnection> {
    pub inner: SQConn<C>,
    pub users: SunnyQuicUsers,
    pub user_manager: Option<Arc<dyn UserManager>>,
    pub fec_enabled: bool,
}
impl<C: QuicConnection> SQServerConn<C> {
    pub async fn handle_connection(
        self: Arc<Self>,
        req_send: Sender<ProxyRequest>,
    ) -> Result<(), SError> {
        let conn_clone = self.inner.clone();
        let fut1 = async move { handle_udp_packet_recv(conn_clone).await };

        let fut2 = async move {
            let conn = &self.inner;
            while conn.close_reason().is_none() {
                select! {
                        bi = conn.accept_bi() => {
                            let (send, recv, id) = bi?;
                            let span = info_span!("bistream", id = id);
                            trace!("bistream accepted");
                let self_clone = self.clone();
                            tokio::spawn(
                                    self_clone.handle_bistream(send, recv, req_send.clone(), tracing::Span::current())
                                    .instrument(span),
                            );
                        },
                    }
            }
            Ok(())
        };
        tokio::try_join!(fut1, fut2)?;
        Ok(())
    }
    async fn handle_bistream(
        self: Arc<Self>,
        send: C::SendStream,
        mut recv: C::RecvStream,
        req_send: Sender<ProxyRequest>,
        inbound_span: tracing::Span,
    ) -> Result<(), SError> {
        // We can direct decode the whole SQReq.
        // Attackers may create malicious extention with long vector
        // to exhaust server memory
        let cmd = SQReq::decode_tag(&mut recv).await?;
        let mut user = None;
        if cmd != SQ_REQ_AUTHENTICATE {
            user = Some(wait_sunny_auth(&self.inner).await?);
        }

        let req = SQReq::decode_with_tag(cmd, &mut recv).await?;

        // let rate: f32 = (self.0.conn.stats().path.lost_packets as f32)
        //     / ((self.0.conn.stats().path.sent_packets + 1) as f32);
        // info!(
        //     "packet_loss_rate:{:.2}%, rtt:{:?}, mtu:{}",
        //     rate * 100.0,
        //     self.0.conn.rtt(),
        //     self.0.conn.stats().path.current_mtu,
        // );
        match req {
            SQReq::SQConnect(dst) => {
                let user = user.unwrap();
                info!(dst = %dst, "tcp connect request accepted");
                let tcp: TcpSession = TcpSession {
                    stream: Box::new(Unsplit {
                        s: crate::quic::PrioritySendStream::new(self.inner.conn.clone(), send),
                        r: recv,
                    }),
                    dst,
                    src_addr: Some(self.inner.conn.remote_address().to_canonical()),
                    user_context: UserContext {
                        inbound_tag: String::new(),
                        preferred_outbound: None,
                        dns_query: Vec::new(),
                        stats: Some(StatsContext {
                            username: user,
                            conn_handle: Arc::downgrade(&(self.clone() as Arc<dyn Stoppable>)),
                            conn_id: self.inner.conn.peer_id(),
                        }),
                        ..Default::default()
                    },
                };
                req_send
                    .send(ProxyRequest::Tcp(tcp))
                    .await
                    .map_err(|_| SError::OutboundUnavailable)?;
            }
            ref req @ (SQReq::SQAssociatOverDatagram(ref dst)
            | SQReq::SQAssociatOverStream(ref dst)) => {
                let user = user.unwrap();
                info!(bind_addr = %dst, "udp associate request accepted");
                let (local_send, udp_recv) = channel::<(Bytes, SocksAddr)>(512);
                let (udp_send, local_recv) = channel::<(Bytes, SocksAddr)>(512);
                let publish_request = async {
                    let udp = UdpSession::<AnyUdpRecv, AnyUdpSend> {
                        recv: Box::new(udp_recv),
                        send: Arc::new(udp_send),
                        stream: None,
                        bind_addr: dst.clone(),
                        dst: dst.clone(),
                        src_addr: Some(self.inner.conn.remote_address().to_canonical()),
                        user_context: UserContext {
                            inbound_tag: String::new(),
                            preferred_outbound: None,
                            dns_query: Vec::new(),
                            stats: Some(StatsContext {
                                username: user,
                                conn_handle: Arc::downgrade(&(self.clone() as Arc<dyn Stoppable>)),
                                conn_id: self.inner.conn.peer_id(),
                            }),
                            ..Default::default()
                        },
                    }
                    .wait_first_packet()
                    .await?;
                    tracing::trace!(dst = %udp.dst,"udp request accepted");
                    req_send
                        .send(ProxyRequest::Udp(udp))
                        .await
                        .map_err(|_| SError::OutboundUnavailable)
                };
                let local_send = Arc::new(local_send);
                let fut1 = handle_udp_send(
                    send,
                    Box::new(local_recv),
                    self.inner.clone(),
                    req == &SQReq::SQAssociatOverStream(dst.clone()),
                );
                let fut2 = handle_udp_recv_ctrl(recv, local_send, self.inner.clone());
                tokio::try_join!(fut1, fut2, publish_request)?;
            }
            SQReq::SQAuthenticate(passwd_hash) => {
                if let Some(name) = self.users.get(passwd_hash.as_ref()) {
                    inbound_span.record("user", name.as_str());
                    tracing::debug!("sunnyquic authentication succeeded");
                    self.inner
                        .authed
                        .set(Ok(name.clone()))
                        .expect("repeated authentication!");
                } else {
                    tracing::error!("authentication failed");
                    // 263 is tested result by connecting with sunnyquic client to
                    // cloudflare.com:443
                    self.inner.close(263, &[]);
                    return Err(SError::SunnyAuthError("Wrong password/username".into()));
                }
            }
            SQReq::SQExtension(ext_opcode) => {
                self.handle_extension(ext_opcode, send, recv).await?;
            }
            SQReq::SQBind(_) => {
                tracing::error!("bind cmd is not implemented");
                return Err(SError::ProtocolUnimpl);
            }
        }
        Ok(())
    }
    pub(crate) async fn handle_extension(
        &self,
        ext_opcode: SQExtOpcode,
        mut send: C::SendStream,
        recv: C::RecvStream,
    ) -> SResult<()> {
        match ext_opcode {
            SQExtOpcode::Conn(conn_opcode) => match conn_opcode {
                ExtOpcodeConn::GetConnStats => {
                    let stats = self.inner.get_conn_stats().ok_or(SQExtError::NotAvailable);
                    stats.encode(&mut send).await?;
                }
                ExtOpcodeConn::H3SettingsPreface(_client_settings) => {
                    // Standard HTTP/3 server SETTINGS frame shape (type=0x04, QPACK + H3_DATAGRAM + Extended CONNECT)
                    let server_settings: Vec<u8> = vec![
                        0x00, 0x04, 0x0f, 0x01, 0x80, 0x01, 0x00, 0x00, 0x06, 0x80, 0x04, 0x00,
                        0x00, 0x07, 0x40, 0x64, 0x08, 0x01, 0x33, 0x01,
                    ];
                    server_settings.encode(&mut send).await?;
                }
                ExtOpcodeConn::DiagEcho(payload) => {
                    // Echo a bounded payload for the client-side diagnostic probe.
                    let resp: Result<Vec<u8>, SQExtError> = if payload.len() > 64 * 1024 {
                        Err(SQExtError::Other("diag payload too large".into()))
                    } else {
                        Ok(payload)
                    };
                    resp.encode(&mut send).await?;
                }
                ExtOpcodeConn::SetDownloadBandwidth(bps) => {
                    let resp: Result<(), SQExtError> = if bps == 0 {
                        Err(SQExtError::Other(
                            "download bandwidth must be positive".into(),
                        ))
                    } else if self.inner.conn.set_outgoing_bandwidth_cap(bps) {
                        Ok(())
                    } else {
                        Err(SQExtError::NotAvailable)
                    };
                    resp.encode(&mut send).await?;
                }
                ExtOpcodeConn::JoinDownloadBudget(request) => {
                    self.inner.conn.wait_0rtt_accepted().await?;
                    self.inner
                        .conn
                        .set_send_priority(&send, crate::quic::STREAM_PRIORITY_INTERACTIVE);
                    let user = wait_sunny_auth(&self.inner).await?;
                    let result = self
                        .inner
                        .download_groups
                        .get()
                        .ok_or(SQExtError::NotAvailable)
                        .and_then(|groups| groups.join(&self.inner.conn, user, request));
                    result.encode(&mut send).await?;
                }
                ExtOpcodeConn::SpeedTest(req) => {
                    self.inner.conn.wait_0rtt_accepted().await?;
                    super::speed_test::serve(
                        &self.inner.conn,
                        &self.inner.speed_test_permit,
                        req,
                        send,
                        recv,
                    )
                    .await?;
                }
                ExtOpcodeConn::SpeedTestStats => {
                    self.inner.conn.wait_0rtt_accepted().await?;
                    self.inner
                        .conn
                        .set_send_priority(&send, crate::quic::STREAM_PRIORITY_INTERACTIVE);
                    let result = self
                        .inner
                        .conn
                        .get_conn_stats()
                        .map(|stats| crate::msgs::squic::SpeedTestStats {
                            sent_packets: stats.sent_packets,
                            lost_packets: stats.lost_packets,
                            bandwidth_wait_us: self.inner.conn.bandwidth_wait_us(),
                        })
                        .ok_or(SQExtError::NotAvailable);
                    result.encode(&mut send).await?;
                }
                ExtOpcodeConn::SpeedTestTimedPing(token) => {
                    super::speed_test::timed_ping(
                        &self.inner.conn,
                        std::time::Instant::now(),
                        token,
                        send,
                    )
                    .await?;
                }
                ExtOpcodeConn::SpeedTestPing(token) => {
                    self.inner.conn.wait_0rtt_accepted().await?;
                    self.inner
                        .conn
                        .set_send_priority(&send, crate::quic::STREAM_PRIORITY_INTERACTIVE);
                    Ok::<_, SQExtError>(token).encode(&mut send).await?;
                }
                ExtOpcodeConn::EnableFec(version) => {
                    let resp: Result<u8, SQExtError> = if !self.fec_enabled {
                        Err(SQExtError::NotAvailable)
                    } else if version >= crate::msgs::squic::FEC_PROTO_V4 {
                        Ok(crate::msgs::squic::FEC_PROTO_V4)
                    } else if version >= crate::msgs::squic::FEC_PROTO_V3 {
                        Ok(crate::msgs::squic::FEC_PROTO_V3)
                    } else if version >= crate::msgs::squic::FEC_PROTO_V2 {
                        Ok(crate::msgs::squic::FEC_PROTO_V2)
                    } else if version == crate::msgs::squic::FEC_PROTO_V1 {
                        Ok(crate::msgs::squic::FEC_PROTO_V1)
                    } else {
                        Err(SQExtError::NotAvailable)
                    };
                    resp.encode(&mut send).await?;
                }
            },
            SQExtOpcode::User(user_opcode) => {
                self.handle_user_extension(user_opcode, &mut send).await?;
            }
        }
        Ok(())
    }

    async fn handle_user_extension(
        &self,
        user_opcode: ExtOpcodeUser,
        send: &mut C::SendStream,
    ) -> SResult<()> {
        let authed_user = wait_sunny_auth(&self.inner).await?;
        if !authed_user.starts_with("admin") {
            (Err::<(), SQExtError>(SQExtError::PermissionDenied))
                .encode(send)
                .await?;
            return Ok(());
        }

        let user_manager = match self.user_manager.as_ref() {
            Some(user_manager) => user_manager,
            None => {
                (Err::<(), SQExtError>(SQExtError::NotAvailable))
                    .encode(send)
                    .await?;
                return Ok(());
            }
        };
        match user_opcode {
            ExtOpcodeUser::AddUser(user) => {
                info!(username = %user.username, "adding user");
                user_manager.add_user(user).await.encode(send).await?;
            }
            ExtOpcodeUser::RemoveUser(username) => {
                info!(username = %username, "removing user");
                user_manager
                    .remove_user(&username)
                    .await
                    .encode(send)
                    .await?;
            }
            ExtOpcodeUser::ListUsers => {
                user_manager.list_users().await.encode(send).await?;
            }
            ExtOpcodeUser::GetUserStats(username) => {
                info!(username = %username, "getting user stats");
                user_manager
                    .get_user_stats(&username)
                    .await
                    .encode(send)
                    .await?;
            }
            ExtOpcodeUser::GetAllStats => {
                info!("getting all user stats");
                user_manager.get_all_stats().await.encode(send).await?;
            }
            ExtOpcodeUser::KillUserConn(username) => {
                info!(username = %username, "killing user connections");
                user_manager
                    .kill_user_conns(&username)
                    .await
                    .encode(send)
                    .await?;
            }
            ExtOpcodeUser::ClearUserStats(username) => {
                info!(username = %username, "clearing user stats");
                user_manager
                    .clear_user_stats(&username)
                    .await
                    .encode(send)
                    .await?;
            }
            ExtOpcodeUser::ClearAllStats => {
                info!("clearing all user stats");
                user_manager.clear_all_stats().await.encode(send).await?;
            }
        }
        Ok(())
    }
}

impl<C: QuicConnection> Stoppable for SQServerConn<C> {
    fn stop(&self) {
        self.inner.conn.close(0, &[]);
    }
}
#[derive(Debug)]
pub struct Unsplit<S, R> {
    pub s: S,
    pub r: R,
}
impl<S: AsyncWrite + Unpin + Sync + Send, R: AsyncRead + Unpin + Sync + Send> TcpTrait
    for Unsplit<S, R>
{
}

impl<S: AsyncWrite + Unpin, R: AsyncRead + Unpin> AsyncRead for Unsplit<S, R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.as_mut().r).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, R: AsyncRead + Unpin> AsyncWrite for Unsplit<S, R> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.as_mut().s).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.as_mut().s).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.as_mut().s).poll_shutdown(cx)
    }
}
