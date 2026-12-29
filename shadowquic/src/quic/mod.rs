use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use crate::{Stoppable, error::SResult, msgs::squic::ConnStats, utils::socket_opt::SocketFactory};
use async_trait::async_trait;
use bytes::Bytes;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

/// Stream priorities used by the proxy to separate interactive and bulk traffic.
pub const STREAM_PRIORITY_INTERACTIVE: i32 = 10;
pub const STREAM_PRIORITY_BULK: i32 = -10;
/// New proxied streams stay interactive until they have sent this many bytes.
pub const INTERACTIVE_STREAM_DEMOTE_BYTES: u64 = 64 * 1024;

// 4 times larger than quinn default value
// Better decrease the size for portable device
pub const MAX_WINDOW_BASE: u64 = 4 * 12_500_000 * 100 / 1000; // 100ms RTT
pub const MAX_STREAM_WINDOW: u64 = MAX_WINDOW_BASE;
pub const MAX_SEND_WINDOW: u64 = MAX_WINDOW_BASE * 8;
pub const MAX_DATAGRAM_WINDOW: u64 = MAX_WINDOW_BASE * 2;

// #[cfg(feature = "gm-quic")]
// mod gm_quic_wrapper;
// #[cfg(feature = "gm-quic")]
// pub use gm_quic_wrapper::{Connection, EndClient, EndServer, QuicErrorRepr};

#[async_trait]
pub trait QuicClient: Send + Sync {
    type C: QuicConnection;
    type SC: Clone + Send + Sync + 'static;
    async fn new(cfg: &Self::SC) -> SResult<Self>
    where
        Self: Sized;
    async fn new_with_socket_factory(
        cfg: &Self::SC,
        socket_factory: Arc<dyn SocketFactory>,
    ) -> SResult<Self>
    where
        Self: Sized;
    async fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Self::C, QuicErrorRepr>;
}
#[async_trait]
pub trait QuicServer: Send + Sync {
    type C: QuicConnection;
    type SC: Clone + Send + Sync + 'static;
    async fn new(cfg: &Self::SC) -> SResult<Self>
    where
        Self: Sized;
    async fn accept(&self) -> Result<Self::C, QuicErrorRepr>;
    async fn update_config(&self, cfg: &Self::SC) -> SResult<()>;
}

#[async_trait]
pub trait QuicConnection: Send + Sync + Clone + 'static {
    type SendStream: AsyncWrite + Unpin + Send + Sync + 'static;
    type RecvStream: AsyncRead + Unpin + Send + Sync + 'static;
    async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr>;
    async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream, u64), QuicErrorRepr>;
    async fn open_uni(&self) -> Result<(Self::SendStream, u64), QuicErrorRepr>;
    async fn accept_uni(&self) -> Result<(Self::RecvStream, u64), QuicErrorRepr>;
    async fn read_datagram(&self) -> Result<Bytes, QuicErrorRepr>;
    async fn send_datagram(&self, bytes: Bytes) -> Result<(), QuicErrorRepr>;
    fn close(&self, error_code: u64, reason: &[u8]);
    fn close_reason(&self) -> Option<QuicErrorRepr>;
    fn remote_address(&self) -> SocketAddr;
    fn peer_id(&self) -> u64;
    fn get_conn_stats(&self) -> Option<ConnStats> {
        None
    }
    /// Apply a soft cap in bits per second to this connection's outgoing traffic.
    /// Returns whether the active congestion controller supports the cap.
    fn set_outgoing_bandwidth_cap(&self, _bps: u64) -> bool {
        false
    }
    /// Attach the connection to a shared outgoing budget for its lifetime.
    fn set_shared_pacer(
        &self,
        _pacer: std::sync::Arc<quinn_proto::congestion::SharedPacer>,
    ) -> bool {
        false
    }
    /// Time already spent waiting for the configured outgoing budget, in microseconds.
    fn bandwidth_wait_us(&self) -> u64 {
        0
    }
    /// Observe the transport queue and first packet of a diagnostic send stream.
    fn trace_stream_send(
        &self,
        _stream: &Self::SendStream,
    ) -> Option<Arc<quinn_proto::congestion::SendTiming>> {
        None
    }
    fn register_fec_observer(&self) -> Option<crate::observe::fec::FecConnGuard> {
        None
    }
    /// Set the QUIC stream priority for an outgoing stream. Backends without stream
    /// priority support keep the default behavior.
    fn set_send_priority(&self, _stream: &Self::SendStream, _priority: i32) {}
    async fn wait_0rtt_accepted(&self) -> Result<(), QuicErrorRepr> {
        Ok(())
    }
}

/// AsyncWrite wrapper that marks new proxied streams interactive, then demotes
/// long-lived bulk streams once they exceed [`INTERACTIVE_STREAM_DEMOTE_BYTES`].
pub struct PrioritySendStream<C: QuicConnection> {
    conn: C,
    stream: C::SendStream,
    sent: u64,
    demoted: bool,
}

impl<C: QuicConnection> Unpin for PrioritySendStream<C> {}

impl<C: QuicConnection> PrioritySendStream<C> {
    pub fn new(conn: C, stream: C::SendStream) -> Self {
        conn.set_send_priority(&stream, STREAM_PRIORITY_INTERACTIVE);
        Self {
            conn,
            stream,
            sent: 0,
            demoted: false,
        }
    }
}

impl<C: QuicConnection> AsyncWrite for PrioritySendStream<C> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result
            && *n > 0
        {
            self.sent = self.sent.saturating_add(*n as u64);
            if !self.demoted && self.sent >= INTERACTIVE_STREAM_DEMOTE_BYTES {
                self.conn
                    .set_send_priority(&self.stream, STREAM_PRIORITY_BULK);
                self.demoted = true;
            }
        }
        result
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl<T: QuicConnection> Stoppable for T {
    fn stop(&self) {
        self.close(0, b"stopped by user");
    }
}

pub trait AuthedConn {
    fn authed_user(&self) -> Option<String>;
}

#[derive(Error, Debug)]
#[error(transparent)]
pub enum QuicErrorRepr {
    // gm-quic errors
    #[error("QUIC IO Error:{0}")]
    QuicIoError(String),
    #[error("QUIC Error:{0}")]
    QuicBaseError(String),
    #[error("Failed to build Quic Listener:{0}")]
    QuicListenerBuilderError(String),

    // quinn errors
    #[error("QUIC Connect Error:{0}")]
    QuicConnect(String),
    #[error("QUIC Connection Error:{0}")]
    QuicConnection(String),
    #[error("QUIC Write Error:{0}")]
    QuicWrite(String),
    #[error("QUIC ReadExact Error:{0}")]
    QuicReadExactError(String),
    #[error("QUIC SendDatagramError:{0}")]
    QuicSendDatagramError(String),
    #[error("JLS Authentication failed")]
    JlsAuthFailed,
    #[error("Quic Endpoint Closed")]
    QuicEndpointClosed,
}
