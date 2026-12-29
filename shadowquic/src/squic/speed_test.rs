use std::time::{Duration, Instant};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
    time::timeout,
};

use crate::{
    error::SResult,
    msgs::{
        SEncode,
        squic::{SQExtError, SpeedTestPeerTiming, SpeedTestRequest, SpeedTestTransfer},
    },
    quic::{QuicConnection, STREAM_PRIORITY_BULK, STREAM_PRIORITY_INTERACTIVE},
};

pub const MIN_SECONDS: u8 = 2;
pub const MAX_SECONDS: u8 = 60;
pub const PROBE_TIMING_TIMEOUT: Duration = Duration::from_secs(2);
const BUFFER_SIZE: usize = 32 * 1024;
static SPEED_TEST_SLOTS: Semaphore = Semaphore::const_new(8);

pub async fn serve<C: QuicConnection>(
    conn: &C,
    in_progress: &Semaphore,
    req: SpeedTestRequest,
    mut send: C::SendStream,
    mut recv: C::RecvStream,
) -> SResult<()> {
    if req.upload > 1 || !(MIN_SECONDS..=MAX_SECONDS).contains(&req.seconds) {
        return Err::<(), _>(SQExtError::Other("invalid speed test parameters".into()))
            .encode(&mut send)
            .await;
    }
    let Ok((_conn_permit, _server_permit)) = in_progress.try_acquire().and_then(|permit| {
        SPEED_TEST_SLOTS
            .try_acquire()
            .map(|server| (permit, server))
    }) else {
        return Err::<(), _>(SQExtError::Other("all speed test slots are in use".into()))
            .encode(&mut send)
            .await;
    };
    let duration = Duration::from_secs(req.seconds.into());
    let priority = if req.upload == 1 {
        STREAM_PRIORITY_INTERACTIVE
    } else {
        STREAM_PRIORITY_BULK
    };
    conn.set_send_priority(&send, priority);
    timeout(duration + Duration::from_secs(10), async {
        Ok::<(), SQExtError>(()).encode(&mut send).await?;
        if req.upload == 1 {
            let report = receive(&mut recv, duration).await?;
            // Dropping the receiver stops the sender at the end of the measurement window.
            drop(recv);
            report.encode(&mut send).await?;
            send.shutdown().await?;
        } else {
            // A normal download ends with STOP_SENDING from the measured receiver.
            let _ = send_payload(&mut send).await;
        }
        Ok(())
    })
    .await
    .map_err(std::io::Error::from)?
}

pub async fn timed_ping<C: QuicConnection>(
    conn: &C,
    received_at: Instant,
    token: u64,
    mut send: C::SendStream,
) -> SResult<()> {
    conn.wait_0rtt_accepted().await?;
    conn.set_send_priority(&send, STREAM_PRIORITY_INTERACTIVE);
    let mut echo = Vec::new();
    Ok::<_, SQExtError>(token).encode(&mut echo).await?;
    let trace = conn.trace_stream_send(&send);
    let processing_us = received_at.elapsed().as_micros() as u64;
    timeout(PROBE_TIMING_TIMEOUT, send.write_all(&echo))
        .await
        .map_err(std::io::Error::from)??;
    let mut report = SpeedTestPeerTiming {
        processing_us,
        first_transmit_us: u64::MAX,
        queued_us: 0,
        congestion_us: 0,
        pacing_us: 0,
        shared_us: 0,
    };
    if let Some(trace) = trace
        && let Ok(sample) = timeout(PROBE_TIMING_TIMEOUT, trace.first_transmit()).await
    {
        report.first_transmit_us = sample.first_transmit_us.unwrap_or(u64::MAX);
        report.queued_us = sample.queued_us.unwrap_or(0);
        report.congestion_us = sample.congestion_us;
        report.pacing_us = sample.pacing_us;
        report.shared_us = sample.shared_us;
    }
    timeout(PROBE_TIMING_TIMEOUT, report.encode(&mut send))
        .await
        .map_err(std::io::Error::from)?
}

pub async fn send_payload(send: &mut (impl AsyncWrite + Unpin)) -> std::io::Result<()> {
    let buffer = [0; BUFFER_SIZE];
    loop {
        send.write_all(&buffer).await?;
        tokio::task::consume_budget().await;
    }
}

pub async fn receive(
    recv: &mut (impl AsyncRead + Unpin),
    duration: Duration,
) -> std::io::Result<SpeedTestTransfer> {
    let mut buffer = [0; BUFFER_SIZE];
    let started = Instant::now();
    let mut bytes = 0;
    if let Ok(result) = timeout(duration, async {
        loop {
            let count = recv.read(&mut buffer).await?;
            if count == 0 {
                break Err::<(), _>(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "speed test ended early",
                ));
            }
            bytes += count as u64;
            tokio::task::consume_budget().await;
        }
    })
    .await
    {
        result?;
    }
    if bytes == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "speed test received no payload",
        ));
    }
    Ok(SpeedTestTransfer {
        bytes,
        elapsed_us: started.elapsed().as_micros() as u64,
    })
}
