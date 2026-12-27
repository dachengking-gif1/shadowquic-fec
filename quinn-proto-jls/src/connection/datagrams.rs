use std::collections::VecDeque;

use bytes::Bytes;
use thiserror::Error;
use tracing::{debug, trace};

use super::{Connection, Event};
use crate::{
    TransportError,
    frame::{Datagram, FrameStruct},
};

/// API to control datagram traffic
pub struct Datagrams<'a> {
    pub(super) conn: &'a mut Connection,
}

impl Datagrams<'_> {
    /// Queue an unreliable, unordered datagram for immediate transmission
    ///
    /// If `drop` is true, previously queued datagrams which are still unsent may be discarded to
    /// make space for this datagram, in order of oldest to newest. If `drop` is false, and there
    /// isn't enough space due to previously queued datagrams, this function will return
    /// `SendDatagramError::Blocked`. `Event::DatagramsUnblocked` will be emitted once datagrams
    /// have been sent.
    ///
    /// Returns `Err` iff a `len`-byte datagram cannot currently be sent.
    pub fn send(&mut self, data: Bytes, drop: bool) -> Result<(), SendDatagramError> {
        if self.conn.config.datagram_receive_buffer_size.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        let max = self
            .max_size()
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        let send_buffer_size = self.conn.config.datagram_send_buffer_size;
        if data.len() > Ord::min(max, send_buffer_size) {
            return Err(SendDatagramError::TooLarge);
        }
        let interactive = data.len() <= INTERACTIVE_DATAGRAM_MAX_LEN;
        if drop {
            self.conn
                .datagrams
                .make_space_for_priority(data.len(), send_buffer_size, interactive);
        } else if !self
            .conn
            .datagrams
            .has_send_buffer_space(data.len(), send_buffer_size)
        {
            self.conn.datagrams.send_blocked = true;
            return Err(SendDatagramError::Blocked(data));
        }
        self.conn.datagrams.push_outgoing(data, interactive);
        Ok(())
    }

    /// Discard queued datagrams that no longer fit the active path, waking blocked senders.
    pub(super) fn drop_oversized(&mut self) {
        let Some(max_datagram_size) = self.max_size() else {
            return;
        };
        if !self.conn.datagrams.drop_oversized(max_datagram_size)
            || !self.conn.datagrams.send_blocked
        {
            return;
        }

        self.conn.datagrams.send_blocked = false;
        self.conn.events.push_back(Event::DatagramsUnblocked);
    }

    /// Compute the maximum size of datagrams that may passed to `send_datagram`
    ///
    /// Returns `None` if datagrams are unsupported by the peer or disabled locally.
    ///
    /// This may change over the lifetime of a connection according to variation in the path MTU
    /// estimate. The peer can also enforce an arbitrarily small fixed limit, but if the peer's
    /// limit is large this is guaranteed to be a little over a kilobyte at minimum.
    ///
    /// Not necessarily the maximum size of received datagrams.
    pub fn max_size(&self) -> Option<usize> {
        // We use the conservative overhead bound for any packet number, reducing the budget by at
        // most 3 bytes, so that PN size fluctuations don't cause users sending maximum-size
        // datagrams to suffer avoidable packet loss.
        let max_size = self.conn.path.current_mtu() as usize
            - self.conn.predict_1rtt_overhead(None)
            - Datagram::SIZE_BOUND;
        let limit = self
            .conn
            .peer_params
            .max_datagram_frame_size?
            .into_inner()
            .saturating_sub(Datagram::SIZE_BOUND as u64);
        Some(limit.min(max_size as u64) as usize)
    }

    /// Receive an unreliable, unordered datagram
    pub fn recv(&mut self) -> Option<Bytes> {
        self.conn.datagrams.recv()
    }

    /// Bytes available in the outgoing datagram buffer
    ///
    /// When greater than zero, [`send`](Self::send)ing a datagram of at most this size is
    /// guaranteed not to cause older datagrams to be dropped.
    pub fn send_buffer_space(&self) -> usize {
        self.conn
            .config
            .datagram_send_buffer_size
            .saturating_sub(self.conn.datagrams.outgoing_payload_bytes())
            .saturating_sub(size_of::<Datagram>())
    }
}

/// Datagrams at or below this size (including proxy headers) are scheduled in the
/// interactive lane: DNS queries, game/voice packets and small control payloads.
pub(super) const INTERACTIVE_DATAGRAM_MAX_LEN: usize = 600;

#[derive(Default)]
pub(super) struct DatagramState {
    pub(super) incoming: DatagramBuffer,
    /// Bulk datagrams (large UDP payloads), scheduled after interactive traffic.
    pub(super) outgoing: DatagramBuffer,
    /// Small interactive datagrams, scheduled ahead of bulk traffic.
    pub(super) outgoing_interactive: DatagramBuffer,
    pub(super) send_blocked: bool,
}

impl DatagramState {
    pub(super) fn any_outgoing(&self) -> bool {
        !self.outgoing.is_empty() || !self.outgoing_interactive.is_empty()
    }

    pub(super) fn outgoing_payload_bytes(&self) -> usize {
        self.outgoing
            .payload_bytes
            .saturating_add(self.outgoing_interactive.payload_bytes)
    }

    pub(super) fn memory_used(&self) -> usize {
        self.outgoing
            .memory_used()
            .saturating_add(self.outgoing_interactive.memory_used())
    }

    pub(super) fn has_sendable(&self, max_size: usize) -> bool {
        self.outgoing_interactive.can_send_1rtt(max_size) || self.outgoing.can_send_1rtt(max_size)
    }

    fn push_outgoing(&mut self, data: Bytes, interactive: bool) {
        let datagram = Datagram { data };
        if interactive {
            self.outgoing_interactive.push_back(datagram);
        } else {
            self.outgoing.push_back(datagram);
        }
    }

    pub(super) fn write(&mut self, buf: &mut Vec<u8>, max_size: usize, interactive: bool) -> bool {
        let lane = if interactive {
            &mut self.outgoing_interactive
        } else {
            &mut self.outgoing
        };
        let Some(datagram) = lane.pop_front() else {
            return false;
        };

        if buf.len() + datagram.size(true) > max_size {
            // Future work: we could be more clever about cramming small datagrams into
            // mostly-full packets when a larger one is queued first
            lane.push_front(datagram);
            return false;
        }

        trace!(len = datagram.data.len(), "DATAGRAM");
        datagram.encode(true, buf);
        true
    }

    pub(super) fn received(
        &mut self,
        datagram: Datagram,
        window: &Option<usize>,
    ) -> Result<bool, TransportError> {
        let window = match window {
            None => {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "unexpected DATAGRAM frame",
                ));
            }
            Some(x) => *x,
        };

        let size_with_overhead = datagram.data.len() + size_of::<Datagram>();

        if size_with_overhead > window {
            // A valid frame can still exceed the local memory budget because of queue metadata.
            debug!("dropping datagram exceeding receive memory budget");
            return Ok(false);
        }

        let was_empty = self.incoming.is_empty();
        while self.incoming.memory_used() + size_with_overhead > window {
            debug!("dropping stale datagram");
            self.recv();
        }

        self.incoming.push_back(datagram);
        Ok(was_empty)
    }

    #[cfg(test)]
    fn make_space_for(&mut self, datagram_len: usize, send_buffer_size: usize) {
        self.make_space_for_priority(datagram_len, send_buffer_size, false);
    }

    fn make_space_for_priority(
        &mut self,
        datagram_len: usize,
        send_buffer_size: usize,
        interactive: bool,
    ) {
        // Always evict bulk datagrams first; interactive datagrams only lose data when
        // the interactive lane alone cannot satisfy the new datagram.
        while !self.has_send_buffer_space(datagram_len, send_buffer_size) {
            let popped = if !self.outgoing.is_empty() {
                self.outgoing.pop_front()
            } else if !self.outgoing_interactive.is_empty() {
                self.outgoing_interactive.pop_front()
            } else {
                None
            };
            let Some(prev) = popped else {
                break;
            };
            trace!(
                len = prev.data.len(),
                interactive, "dropping outgoing datagram"
            );
        }
    }

    fn has_send_buffer_space(&self, datagram_len: usize, send_buffer_size: usize) -> bool {
        let Some(total) = self.memory_used().checked_add(datagram_len) else {
            return false;
        };

        total <= send_buffer_size
    }

    /// Discard outgoing datagrams with a payload larger than `max_payload` bytes
    ///
    /// Returns whether any datagrams were dropped.
    ///
    /// Used to ensure that reductions in MTU don't get us stuck in a state where we have a datagram
    /// queued but can't send it.
    pub(super) fn drop_oversized(&mut self, max_payload: usize) -> bool {
        let mut dropped_any = false;
        for buffer in [&mut self.outgoing, &mut self.outgoing_interactive] {
            let before = buffer.queue.len();
            buffer.queue.retain(|datagram| {
                let result = datagram.data.len() <= max_payload;
                if !result {
                    trace!(
                        "dropping {} byte datagram violating {} byte limit",
                        datagram.data.len(),
                        max_payload
                    );
                    buffer.payload_bytes -= datagram.data.len();
                }
                result
            });
            dropped_any |= buffer.queue.len() != before;
        }
        dropped_any
    }

    pub(super) fn recv(&mut self) -> Option<Bytes> {
        let x = self.incoming.pop_front()?.data;
        Some(x)
    }
}

#[derive(Default)]
pub(super) struct DatagramBuffer {
    queue: VecDeque<Datagram>,
    payload_bytes: usize,
}

impl DatagramBuffer {
    fn push_back(&mut self, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.queue.push_back(datagram);
    }

    fn pop_front(&mut self) -> Option<Datagram> {
        let datagram = self.queue.pop_front()?;
        self.payload_bytes -= datagram.data.len();
        Some(datagram)
    }

    fn push_front(&mut self, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.queue.push_front(datagram);
    }

    fn memory_used(&self) -> usize {
        self.payload_bytes
            .saturating_add(self.queue.len() * size_of::<Datagram>())
    }

    pub(super) fn can_send_1rtt(&self, max_size: usize) -> bool {
        self.queue.front().is_some_and(|x| x.size(true) <= max_size)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_space_for_accounts_for_new_datagram() {
        let mut state = DatagramState::default();
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(&[0; 7]),
        });
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(&[0; 2]),
        });

        state.make_space_for(4, 10 + 2 * size_of::<Datagram>());

        assert_eq!(state.outgoing.queue.len(), 1);
        assert_eq!(state.outgoing.queue[0].data.len(), 2);
        assert_eq!(state.outgoing.payload_bytes, 2);
    }

    #[test]
    fn make_space_for_handles_overflowing_capacity_check() {
        let mut state = DatagramState::default();
        state.outgoing.queue.push_back(Datagram {
            data: Bytes::from_static(&[0]),
        });
        state.outgoing.payload_bytes = usize::MAX - 1;

        state.make_space_for(2, usize::MAX);

        assert!(state.outgoing.is_empty());
        assert_eq!(state.outgoing.payload_bytes, usize::MAX - 2);
    }

    #[test]
    fn empty_frame_flood_limit() {
        let mut state = DatagramState::default();
        let datagram = Datagram { data: Bytes::new() };
        let window = 100;
        loop {
            let initial_count = state.incoming.queue.len();
            state.received(datagram.clone(), &Some(window)).unwrap();
            assert!(state.incoming.queue.len() * size_of::<Datagram>() <= window);
            if state.incoming.queue.len() == initial_count {
                // Datagrams are getting dropped
                break;
            }
        }
    }

    #[test]
    fn drop_oversized_keeps_datagrams_at_limit() {
        let mut state = DatagramState::default();
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(&[0; 10]),
        });
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(&[0; 11]),
        });

        assert!(state.drop_oversized(10));

        assert_eq!(state.outgoing.queue.len(), 1);
        assert_eq!(state.outgoing.queue[0].data.len(), 10);
        assert_eq!(state.outgoing.payload_bytes, 10);
    }

    #[test]
    fn interactive_lane_evicts_bulk_first_under_pressure() {
        let mut state = DatagramState::default();
        let meta = size_of::<Datagram>();
        // Capacity for three datagrams + metadata, then push two bulk and one small.
        let capacity = 1_500 + 3 * meta;
        state.push_outgoing(Bytes::from(vec![1u8; 800]), false);
        state.push_outgoing(Bytes::from(vec![2u8; 40]), true);
        state.push_outgoing(Bytes::from(vec![3u8; 800]), false);

        // A new interactive datagram forces out the oldest bulk datagram, keeping interactive.
        state.make_space_for_priority(100, capacity, true);
        assert_eq!(state.outgoing.queue.len(), 1);
        assert_eq!(state.outgoing.payload_bytes, 800);
        assert_eq!(state.outgoing_interactive.queue.len(), 1);
        assert_eq!(state.outgoing_interactive.payload_bytes, 40);
    }

    #[test]
    fn datagram_write_drains_only_selected_priority_lane() {
        let mut state = DatagramState::default();
        state.push_outgoing(Bytes::from(vec![1u8; 1200]), false);
        state.push_outgoing(Bytes::from(vec![2u8; 60]), true);

        let mut buf = Vec::new();
        assert!(state.write(&mut buf, 2000, true));
        assert!(state.outgoing_interactive.is_empty());
        assert_eq!(state.outgoing.queue.len(), 1, "bulk lane untouched");

        buf.clear();
        assert!(!state.write(&mut buf, 2000, true));
        assert!(state.write(&mut buf, 2000, false));
        assert!(state.outgoing.is_empty());
    }
}

/// Errors that can arise when sending a datagram
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SendDatagramError {
    /// The peer does not support receiving datagram frames
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagram support is disabled locally
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can currently accommodate
    ///
    /// Indicates that the path MTU minus overhead or the limit advertised by the peer has been
    /// exceeded.
    #[error("datagram too large")]
    TooLarge,
    /// Send would block
    #[error("datagram send blocked")]
    Blocked(Bytes),
}
