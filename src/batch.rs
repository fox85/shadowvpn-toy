//! Batch plumbing for the data plane.
//!
//! ## Why this exists
//!
//! After the buffer pool removed the per-packet allocations, what is left on
//! the hot path is **per-packet synchronisation**: every packet costs one
//! channel send (atomic op + possible wakeup) on the reader side and one
//! channel receive on the worker side, plus one trip through the tokio reactor
//! per `recv`/`send` await.
//!
//! At ~45k packets/s those per-packet costs dominate: they are not doing work,
//! they are coordinating. Batching amortises them over a group of packets —
//! the reader hands over up to [`BATCH_MAX`] packets in one channel send, and
//! the worker drains several batches per wakeup with `recv_many`.
//!
//! ## What batching cannot do
//!
//! It does **not** reduce syscalls. A TUN device delivers exactly one packet
//! per `read`, and `writev` on TUN concatenates its iovecs into *one* packet
//! rather than writing several — so there is no way to move multiple packets
//! with one syscall on that device. What batching removes is the tokio-level
//! coordination around those syscalls.

use std::time::Duration;

/// Packets per hand-off batch.
///
/// Large enough to amortise the channel wakeup, small enough that a batch is
/// drained well within a scheduling tick (~32 x 1400 B ≈ 45 KB).
pub const BATCH_MAX: usize = 32;

/// How long the reader waits for a further packet before shipping a partial
/// batch.
///
/// **Zero, deliberately.** This is a *non-blocking drain*, not a spin:
/// `tokio::time::timeout` polls the future first, so a packet that is already
/// queued is taken immediately, while an empty source returns `Elapsed` on the
/// very first poll. A burst therefore fills a whole batch at no cost, and a
/// lone interactive packet (QUIC handshake, ACK, DNS, keystroke) ships with
/// **no added latency at all**.
///
/// An earlier implementation used 50 µs and gated the drain behind an
/// adaptive `Batcher` that started in the "idle" state. That was a self-locking
/// bug: with the gate closed, every batch contained exactly one packet, which
/// kept the gate closed forever — so batching never actually ran, and a
/// 50 µs tax was never paid nor earned. Do not reintroduce a conditional gate:
/// a non-blocking drain needs no heuristic, because trying costs nothing when
/// there is nothing to read.
pub const BATCH_DRAIN_TIMEOUT: Duration = Duration::ZERO;

/// Batches a worker takes per wakeup.
///
/// Multiplying by [`BATCH_MAX`], one wakeup can retire ~256 packets.
pub const BATCH_RECV: usize = 8;

/// Packets a processor may handle before yielding the Tokio worker.
///
/// A `recv_many(BATCH_RECV)` wake-up can flatten into `BATCH_RECV * BATCH_MAX`
/// packets. If the destination fd (TUN, or the carrier's bounded channel) is
/// immediately ready, that whole run is a sequence of ready awaits: the task
/// never yields, and the keepalive ticker, ACK sends and carrier readers starve
/// until it finishes. The result is an ON/OFF traffic shape — a multi-megabyte
/// dump followed by a long quiet — which destroys QUIC's ACK clock. Yielding
/// after one batch's worth of packets costs one scheduler hop per ~45 KB and
/// adds no latency when traffic is sparse.
pub const PACE_YIELD_FRAMES: usize = BATCH_MAX;

/// Fan a batch out into `slots` per-destination batches, preserving order
/// within each slot.
///
/// The reader decides the destination per packet (by shard, or by inner-flow
/// hash); this regroups them so each downstream worker receives one batch
/// instead of a stream of single packets.
pub fn fan_out<T>(slots: usize, batch: Vec<(usize, T)>) -> Vec<Vec<T>> {
    let mut out: Vec<Vec<T>> = (0..slots).map(|_| Vec::new()).collect();
    for (slot, item) in batch {
        out[slot % slots].push(item);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The drain must be free for sparse traffic: a zero timeout cannot add a
    /// scheduling delay to a lone packet.
    #[test]
    fn drain_timeout_is_zero() {
        assert!(BATCH_DRAIN_TIMEOUT.is_zero());
    }

    #[test]
    fn fan_out_preserves_order_within_each_slot() {
        let out = fan_out(3, vec![(0, 'a'), (1, 'b'), (0, 'c'), (4, 'd'), (1, 'e')]);
        assert_eq!(out[0], vec!['a', 'c']);
        // slot 4 wraps to 1 with three slots, and keeps its input position
        assert_eq!(out[1], vec!['b', 'd', 'e']);
        assert!(out[2].is_empty());
    }

    #[test]
    fn fan_out_handles_empty_and_wrapped_slots() {
        let out: Vec<Vec<u8>> = fan_out(2, vec![]);
        assert_eq!(out.len(), 2);
        assert!(out[0].is_empty() && out[1].is_empty());
        let out = fan_out(2, vec![(7, 1u8)]);
        assert_eq!(out[1], vec![1]);
    }
}
