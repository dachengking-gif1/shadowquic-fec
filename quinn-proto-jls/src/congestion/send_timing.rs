use std::{
    future::poll_fn,
    sync::Mutex,
    task::{Poll, Waker},
};

use crate::{Duration, Instant, StreamId};

/// Timing for a single diagnostic stream up to its first STREAM frame.
#[derive(Debug)]
pub struct SendTiming {
    pub(crate) stream: StreamId,
    started: Instant,
    state: Mutex<State>,
}

/// Time in microseconds on the local monotonic clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SendTimingSnapshot {
    /// From registration to the first transmit poll that saw queued stream data.
    pub queued_us: Option<u64>,
    /// From registration to the first packet built with stream data.
    pub first_transmit_us: Option<u64>,
    /// Time between transmit polls after the congestion window blocked sending.
    pub congestion_us: u64,
    /// Time between transmit polls after the local pacer blocked sending.
    pub pacing_us: u64,
    /// Time between transmit polls after the shared budget blocked sending.
    pub shared_us: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum SendBlock {
    Congestion,
    Pacing,
    SharedBudget,
}

#[derive(Debug, Default)]
struct State {
    snapshot: SendTimingSnapshot,
    blocked: Option<(Instant, SendBlock)>,
    waker: Option<Waker>,
}

impl SendTiming {
    pub(super) fn new(stream: StreamId) -> Self {
        Self {
            stream,
            started: Instant::now(),
            state: Mutex::default(),
        }
    }

    /// Return the current record, including the elapsed part of any ongoing wait.
    pub fn snapshot(&self) -> SendTimingSnapshot {
        let state = self.state.lock().unwrap();
        let mut snapshot = state.snapshot;
        snapshot.record_wait(state.blocked, Instant::now());
        snapshot
    }

    /// Wait until the transport builds the first packet carrying stream data.
    pub async fn first_transmit(&self) -> SendTimingSnapshot {
        poll_fn(|cx| {
            let mut state = self.state.lock().unwrap();
            if state.snapshot.first_transmit_us.is_some() {
                Poll::Ready(state.snapshot)
            } else {
                state.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }

    pub(crate) fn poll_transmit(&self, now: Instant, pending: bool) {
        let mut state = self.state.lock().unwrap();
        state.finish_wait(now);
        if pending {
            state
                .snapshot
                .queued_us
                .get_or_insert_with(|| micros(now.saturating_duration_since(self.started)));
        }
    }

    pub(crate) fn blocked(&self, now: Instant, reason: SendBlock) {
        let mut state = self.state.lock().unwrap();
        if state.snapshot.first_transmit_us.is_none() {
            state.blocked = Some((now, reason));
        }
    }

    pub(crate) fn transmitted(&self, now: Instant) {
        let mut state = self.state.lock().unwrap();
        if state.snapshot.first_transmit_us.is_some() {
            return;
        }
        state.finish_wait(now);
        let elapsed = micros(now.saturating_duration_since(self.started));
        state.snapshot.queued_us.get_or_insert(elapsed);
        state.snapshot.first_transmit_us = Some(elapsed);
        if let Some(waker) = state.waker.take() {
            drop(state);
            waker.wake();
        }
    }
}

impl State {
    fn finish_wait(&mut self, now: Instant) {
        self.snapshot.record_wait(self.blocked.take(), now);
    }
}

impl SendTimingSnapshot {
    fn record_wait(&mut self, blocked: Option<(Instant, SendBlock)>, now: Instant) {
        let Some((began, reason)) = blocked else {
            return;
        };
        let elapsed = micros(now.saturating_duration_since(began));
        let bucket = match reason {
            SendBlock::Congestion => &mut self.congestion_us,
            SendBlock::Pacing => &mut self.pacing_us,
            SendBlock::SharedBudget => &mut self.shared_us,
        };
        *bucket = bucket.saturating_add(elapsed);
    }
}

fn micros(elapsed: Duration) -> u64 {
    elapsed.as_micros().try_into().unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_transmit_records_disjoint_waits_and_ignores_later_packets() {
        let timing = SendTiming::new(StreamId(0));
        let start = timing.started;
        let at = |ms| start + Duration::from_millis(ms);
        timing.poll_transmit(at(1), true);
        timing.blocked(at(1), SendBlock::Congestion);
        timing.poll_transmit(at(4), true);
        timing.blocked(at(4), SendBlock::Pacing);
        timing.poll_transmit(at(6), true);
        timing.blocked(at(6), SendBlock::SharedBudget);
        timing.poll_transmit(at(10), true);
        timing.transmitted(at(10));
        timing.blocked(at(11), SendBlock::Congestion);
        timing.transmitted(at(12));
        let result = timing.snapshot();
        assert_eq!(result.queued_us, Some(1000));
        assert_eq!(result.first_transmit_us, Some(10_000));
        assert_eq!(result.congestion_us, 3000);
        assert_eq!(result.pacing_us, 2000);
        assert_eq!(result.shared_us, 4000);
    }
}
