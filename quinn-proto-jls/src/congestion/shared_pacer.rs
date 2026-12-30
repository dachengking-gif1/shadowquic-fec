use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{Duration, Instant};

// Keep credit across a timer tick. Windows can deliver timers at the system's
// roughly 16 ms default tick even when the requested interval is shorter.
const BULK_BURST: Duration = if cfg!(windows) {
    Duration::from_millis(24)
} else {
    Duration::from_millis(4)
};
const BULK_TURN: Duration = if cfg!(windows) {
    Duration::from_millis(8)
} else {
    Duration::from_millis(1)
};

/// A sending budget shared by multiple QUIC connections in the same process.
#[derive(Debug)]
pub struct SharedPacer {
    rate_bps: u64,
    next_id: AtomicU64,
    // ACKed non-repair bytes, sampled independently by each member's FEC epochs.
    delivered: AtomicU64,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    next: Option<Instant>,
    bulk_waiters: VecDeque<(u64, Instant)>,
    bulk_turn_used: Duration,
}

/// Connection membership, retained across path changes.
#[derive(Debug)]
pub struct SharedPacerMember {
    group: Arc<SharedPacer>,
    id: u64,
}

impl SharedPacer {
    /// Create a sending budget for a positive rate in bits per second.
    pub fn new(rate_bps: u64) -> Option<Self> {
        (rate_bps > 0).then(|| Self {
            rate_bps,
            next_id: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            state: Mutex::default(),
        })
    }

    /// The configured rate in bits per second.
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps
    }

    pub(super) fn join(self: &Arc<Self>) -> SharedPacerMember {
        SharedPacerMember {
            group: self.clone(),
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
        }
    }
}

impl SharedPacerMember {
    /// Publish non-repair delivery without taking the pacing lock or consuming credit.
    pub(crate) fn record_delivery(&self, bytes: u64) -> u64 {
        if bytes == 0 {
            self.group.delivered.load(Ordering::Relaxed)
        } else {
            self.group
                .delivered
                .fetch_add(bytes, Ordering::Relaxed)
                .wrapping_add(bytes)
        }
    }

    pub(super) fn belongs_to(&self, group: &Arc<SharedPacer>) -> bool {
        Arc::ptr_eq(&self.group, group)
    }

    /// Charge the reserved datagram space, or return when to retry. Bulk leaves room
    /// for an interactive datagram. Waiting bulk senders take turns at refill time.
    pub(crate) fn acquire(&self, now: Instant, bytes: usize, interactive: bool) -> Option<Instant> {
        const RETRY: Duration = Duration::from_millis(1);
        const WAITER_GRACE: Duration = Duration::from_millis(20);
        let cost = self.cost(bytes);
        // Keep one full-sized datagram available to the interactive lane. Use
        // capacity sufficient for both lanes even at rates below one MTU per tick.
        let reserve = self.cost(1500.max(bytes));
        let burst = BULK_BURST.max(cost) + reserve;
        let earliest = now.checked_sub(burst).unwrap_or(now);
        let mut state = self.group.state.lock().unwrap();
        let front = state.bulk_waiters.front().map(|&(id, _)| id);
        state.bulk_waiters.retain(|&(_, expires)| expires > now);
        if front != state.bulk_waiters.front().map(|&(id, _)| id) {
            state.bulk_turn_used = Duration::ZERO;
        }
        let end = state.next.unwrap_or(earliest).max(earliest) + cost;
        let ready = if interactive { end } else { end + reserve };
        if interactive {
            if ready > now {
                return Some(ready);
            }
            state.next = Some(end);
            return None;
        }

        let front = state.bulk_waiters.front().map(|&(id, _)| id);
        let other_waiting = front.is_some_and(|id| id != self.id);
        if ready > now || other_waiting {
            let retry = if other_waiting {
                ready.max(now + RETRY)
            } else {
                ready
            };
            let expires = retry + WAITER_GRACE;
            if front == Some(self.id)
                && state.bulk_waiters.len() > 1
                && !state.bulk_turn_used.is_zero()
            {
                state.bulk_waiters.pop_front();
                state.bulk_turn_used = Duration::ZERO;
                state.bulk_waiters.push_back((self.id, expires));
            } else if let Some((_, deadline)) =
                state.bulk_waiters.iter_mut().find(|(id, _)| *id == self.id)
            {
                *deadline = expires;
            } else {
                state.bulk_waiters.push_back((self.id, expires));
            }
            return Some(retry);
        }

        if front == Some(self.id) {
            // Let a ready sender fill a short batch before yielding. A turn for
            // each individual datagram would make timer granularity limit throughput.
            state.bulk_turn_used += cost;
            if state.bulk_waiters.len() == 1 || state.bulk_turn_used >= BULK_TURN {
                state.bulk_waiters.pop_front();
                state.bulk_turn_used = Duration::ZERO;
            }
        }
        state.next = Some(end);
        None
    }

    /// Return credit for the unused space in a successfully constructed datagram.
    pub(crate) fn refund(&self, bytes: usize) {
        if bytes != 0 {
            let mut state = self.group.state.lock().unwrap();
            state.next = state
                .next
                .and_then(|next| next.checked_sub(self.cost(bytes)));
        }
    }

    fn cost(&self, bytes: usize) -> Duration {
        Duration::from_secs_f64(bytes as f64 * 8.0 / self.group.rate_bps as f64)
    }
}

impl Drop for SharedPacerMember {
    fn drop(&mut self) {
        let mut state = self.group.state.lock().unwrap();
        if state
            .bulk_waiters
            .front()
            .is_some_and(|&(id, _)| id == self.id)
        {
            state.bulk_turn_used = Duration::ZERO;
        }
        state.bulk_waiters.retain(|&(id, _)| id != self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivered_bytes_are_shared_only_within_one_budget() {
        let pacer = Arc::new(SharedPacer::new(8_000_000).unwrap());
        let a = pacer.join();
        let b = pacer.join();
        let other = Arc::new(SharedPacer::new(8_000_000).unwrap()).join();
        assert_eq!(a.record_delivery(1200), 1200);
        assert_eq!(b.record_delivery(800), 2000);
        assert_eq!(a.record_delivery(0), 2000);
        assert_eq!(other.record_delivery(0), 0);
    }

    #[test]
    fn bulk_senders_share_refills_and_leave_credit_for_interactive_packets() {
        let pacer = Arc::new(SharedPacer::new(8_000_000).unwrap());
        let first = pacer.join();
        let second = pacer.join();
        let interactive = pacer.join();
        let now = Instant::now() + Duration::from_secs(1);
        let packets = BULK_BURST.as_millis() as usize;
        for _ in 0..packets {
            assert_eq!(first.acquire(now, 1000, false), None);
        }
        assert!(second.acquire(now, 1000, false).is_some());
        assert!(first.acquire(now, 1000, false).is_some());
        assert_eq!(interactive.acquire(now, 1200, true), None);
        interactive.refund(1000);
        let refill = now + Duration::from_micros(1200);
        assert!(first.acquire(refill, 1000, false).is_some());
        assert_eq!(second.acquire(refill, 1000, false), None);
        assert!(second.acquire(refill, 1000, false).is_some());
        let refill = refill + Duration::from_millis(1);
        assert_eq!(first.acquire(refill, 1000, false), None);
        let idle = now + Duration::from_secs(30);
        for _ in 0..packets {
            assert_eq!(first.acquire(idle, 1000, false), None);
        }
        assert!(first.acquire(idle, 1000, false).is_some());
    }
}
