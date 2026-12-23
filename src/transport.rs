//! Carrier transport: UDP (original) or TCP, selected by configuration.
//!
//! ShadowVPN's data plane was built around **UDP datagram boundaries**: one IP
//! packet from the TUN device becomes one datagram, and the datagram *is* the
//! frame. TCP has no such boundaries — it is a byte stream — so a TCP carrier
//! needs explicit framing. This module supplies it, and hides the difference
//! behind a single [`Transport`] enum so the relay loops in `bin/server.rs` and
//! `bin/client.rs` stay carrier-agnostic.
//!
//! # TCP framing
//!
//! ```text
//! [ len: u16 big-endian ] ++ [ payload: len bytes ]
//! ```
//!
//! where `payload` is byte-for-byte what UDP would have carried in one datagram:
//! the obfuscated (optional) shadowsocks-AEAD envelope `salt ++ AEAD(ct ++ tag)`
//! — or, with `cipher = "none"`, the raw IP packet. The 2-byte prefix bounds a
//! frame at [`MAX_TCP_FRAME`] payload bytes; larger packets cannot be carried
//! and are dropped with a warning (`FrameReader` skips them rather than
//! desynchronising the stream).
//!
//! # Why one TCP connection is slow, and what to do about it
//!
//! A single TCP connection's throughput is capped by its window, not by the
//! link: `throughput ≈ window / RTT`. With a 64 KiB window and a 30 ms RTT that
//! is ~17 Mbit/s no matter how fast the path is — which is exactly the symptom
//! of a "correct but slow" TCP tunnel. Three things fix it, and this module
//! implements all three:
//!
//! 1. **Big socket buffers** — [`crate::net::connect_tcp_stream`] raises
//!    `SO_RCVBUF`/`SO_SNDBUF` on the *client* side too (an earlier version set
//!    them only on the listener, leaving dialled sockets at the OS default and
//!    pinning throughput at the default window).
//! 2. **Multiple parallel subflows** — `N` TCP connections aggregate `N`
//!    congestion windows and spread the load over `N` cores. Packets are
//!    assigned to a subflow by [`flow_hash`], so all packets of one inner
//!    connection take the same path and stay **in order**, while different
//!    inner connections spread out. This is the same trick ECMP/LAG and
//!    multipath VPNs use: parallel in aggregate, serial per flow.
//! 3. **Batched I/O** — [`FrameReader`] parses every frame available in one
//!    `read(2)` instead of issuing a syscall per frame, and the writer coalesces
//!    whatever is queued into one `write(2)`. At 500 Mbit/s and a 1400-byte MTU
//!    (~45 k packets/s) a syscall per packet is the difference between a busy
//!    core and an idle one.
//!
//! # Peer identity
//!
//! TCP is connection-oriented, but the relay loops identify peers by
//! [`SocketAddr`] (that is what NAT / lease / route tables are keyed on). A TCP
//! connection's remote `SocketAddr` is unique while the connection lives — the
//! OS never hands the same local ephemeral port to two live sockets to the same
//! destination — so `accept()`'s peer address is a safe per-connection key.
//!
//! One client's subflows are therefore *distinct* `SocketAddr`s. The server
//! groups them back into one client in its routing table (see
//! `Learned::learn`), so a client with 4 subflows is one tunnel IP reachable
//! via 4 endpoints, not four clients.
//!
//! # Layout
//!
//! * [`Transport::Udp`] — wraps the original `Arc<UdpSocket>`; unchanged
//!   behaviour (including the connected-socket fast path used by the client).
//! * [`Transport::TcpServer`] — a [`TcpHub`]: one accept loop, one reader task
//!   and one writer task per connection. All connections' frames are funnelled
//!   into a single inbound channel, so the existing "reader → processor"
//!   pipeline keeps working unchanged.
//! * [`Transport::TcpClient`] — a [`TcpClient`] holding `subflows` connections
//!   to the server, each supervised and reconnected independently.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

use log::{debug, info, warn};
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex, Notify, RwLock};

use crate::bufpool::{Buf, BufPool};
use crate::net::{bind_tcp_listener, connect_tcp_stream};

/// Number of bytes in the TCP length prefix (a big-endian `u16`).
pub const TCP_LEN_PREFIX: usize = 2;

/// Largest payload a single TCP frame can carry, in bytes (the `u16` limit).
///
/// A frame must hold a full tunnel datagram: obfuscation header (if any) +
/// crypto envelope + IP packet. With the default 1400-byte TUN MTU this is never
/// approached; a TUN MTU near 64 KiB plus crypto overhead can exceed it, in
/// which case the packet is dropped (see [`FrameReader`]).
pub const MAX_TCP_FRAME: usize = u16::MAX as usize;

/// Bytes in the padding-length field that follows the length prefix, in bytes.
///
/// Present only when padding is enabled. The field is a plain `u8`, so a frame
/// carries at most 255 padding bytes — far more than is useful, since padding
/// only needs to break up the length pattern, not to add bandwidth.
///
/// ## Frame format
///
/// ```text
/// padding off:  [ u16 payload_len ][ payload ]
/// padding on :  [ u16 payload_len ][ u8 pad_len ][ payload ][ pad bytes ]
/// ```
///
/// The length prefix always counts the **payload only**. Note that the two
/// modes are *not* wire-compatible with each other: both ends must agree,
/// exactly as they must on `transport` and `cipher`.
pub const TCP_PAD_LEN: usize = 1;

/// Largest number of padding bytes one frame may carry (the `u8` field's range).
pub const MAX_PADDING: usize = u8::MAX as usize;

/// How long a fresh TCP connection has to deliver its **first** frame before we
/// reset it.
///
/// A real client sends a keepalive the moment it connects (its keepalive ticker
/// fires immediately), so a connection that stays silent this long is not one
/// of ours — typically a port scanner completing a handshake and then waiting.
/// Resetting keeps the probe from holding a connection open indefinitely.
pub const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest frame a peer may declare before we conclude it is not speaking our
/// protocol, derived from the tunnel MTU.
///
/// The `u16` length prefix permits up to 65535, but a real frame is bounded by
/// the tunnel MTU plus the crypto envelope and any obfs header. Anything well
/// beyond that cannot have come from a ShadowVPN peer, and recognising it
/// **immediately** — rather than waiting for bytes that will never arrive — is
/// what turns a probe into an instant reset:
///
/// * `curl http://host:port/` starts with `"GE"`, which reads as **18245**;
/// * a TLS `ClientHello` starts `0x16 0x03`, which reads as **5635**;
/// * an SSH banner `SSH-2.0-...` starts `0x53 0x53`, which reads as **21331**.
///
/// All are an order of magnitude past any plausible frame at a normal MTU.
///
/// The bound is derived from the MTU rather than hard-coded because a tunnel
/// with a large MTU legitimately produces large frames, and a fixed ceiling
/// would reject them. [`MAX_TCP_FRAME`] disables the check (nothing can exceed
/// it), which is what the client — which trusts the server it dialled — uses.
pub fn plausible_frame_limit(mtu: u16) -> usize {
    // MTU + crypto envelope + obfs header + headroom. 512 bytes of slack is
    // generous: the envelope is well under 100 bytes for every cipher.
    mtu as usize + 512
}

/// Default upper bound on the random padding appended to each TCP frame, in
/// bytes.
///
/// This exists because a TCP tunnel leaks the **length** of what it carries,
/// and the handshake is the worst offender: a keepalive, an assignment request
/// and a DNS lookup each have a distinctive, fixed size, so a passive observer
/// sees the same few frame sizes at the same points in every session. That is a
/// fingerprint even though the contents are encrypted.
///
/// Appending a random 0..=N bytes per frame smears each size across a range, so
/// the observable sequence stops being constant. Cost is a few percent of
/// bandwidth at N=64 given ~1400-byte frames; 0 disables it.
///
/// The length prefix still counts the payload only, so this is pure obfuscation
/// — it adds nothing to security, it just removes the length side channel.
pub const DEFAULT_PADDING_MAX: usize = 64;

/// How long a **partially received** frame may stay incomplete before we reset.
///
/// This is what catches the common probes. `curl` to the port sends
/// `GET / HTTP/1.1...`; read as a length prefix, `"GE"` means 18245 bytes, so
/// the reader waits for 18245 bytes that never come. A TLS `ClientHello`
/// (`0x16 0x03`...) asks for 5635. Neither ever completes, and without this
/// deadline the connection just sits there until the peer gives up — the
/// "silently waits until timeout" behaviour.
///
/// A legitimate sender never leaves a partial frame: our writer emits whole
/// frames, and ordinary TCP segmentation is resolved in milliseconds. Several
/// seconds of a stalled partial frame is unambiguous.
///
/// This applies at any point in a connection's life, not just at the start —
/// an established peer that starts sending garbage is dropped the same way.
pub const STALLED_FRAME_TIMEOUT: Duration = Duration::from_secs(3);

/// Same as [`STALLED_FRAME_TIMEOUT`] but for a connection that has already
/// authenticated. A probe must fail fast; an established carrier must not be
/// reset because outer TCP is retransmitting a lost segment. Resetting it would
/// drop a whole subflow and force every flow bound to it to re-decide at once —
/// a burst of reordering on top of the loss that caused the stall, which is how
/// a recoverable blip turns into a long QUIC throughput collapse.
pub const VERIFIED_STALLED_FRAME_TIMEOUT: Duration = Duration::from_secs(15);

/// Accept-queue backlog for the server's TCP listener.
pub const TCP_BACKLOG: u32 = 1024;

/// Depth of each of a connection's two outbound channels (`hi` and `lo`, see
/// [`Outbound`]), and of the hub's aggregated inbound channel. Bounded so a
/// stalled peer applies backpressure instead of growing the heap without
/// limit.
///
/// ## Depth is a burst budget, not a latency budget
///
/// The `lo` queue is only *used* when the writer cannot keep up;
/// `tcp_write_loop` drains `hi` first and up to 64 `lo` frames per round, so
/// in steady state the channels are empty and their depth adds no delay. What depth buys is room
/// for a burst: a video seek produces hundreds of frames at once, and a
/// 128-frame (~190 KB) queue was only ~15% of the bandwidth-delay product on
/// a 150 Mbit/s / 66 ms path. It filled instantly, the worker blocked in
/// `send().await`, the TUN reader backed up, and packets were really dropped —
/// QUIC answered by collapsing cwnd, which is the "seek drops to 10 Mbit/s
/// and takes forever to recover" symptom.
///
/// 512 frames (~700 KB) clears the BDP. The old 1024-frame value that cost
/// 122 ms of queueing was paired with a **512 KiB** `TCP_NOTSENT_LOWAT`; that
/// is gone, and the writer's aggressive drain keeps this queue near empty.
///
/// It is also the signal [`backlog`] feeds to the subflow scheduler. The
/// spill thresholds are deliberately a large fraction of this depth: a
/// healthy writer at high rate legitimately queues hundreds of frames here,
/// so a low threshold would misread normal operation as a stall — see
/// [`UNORDERED_SPILL_BACKLOG`].
pub const TCP_CHANNEL_DEPTH: usize = 512;

/// Depth of the **inbound** channel, measured in batches.
///
/// The inbound channel used to be 128 *frames* (~180 KB) — about 15% of the
/// bandwidth-delay product on a 150 Mbit/s / 66 ms path. A seek produces a
/// burst that fills it instantly; the reader then blocks in `send().await`,
/// stops reading the socket, and TCP shrinks its advertised window. Raising
/// this to 64 batches of up to 32 frames (~2.9 MB) puts the queue above the
/// BDP so a burst drains without stalling the socket reader.
pub const TCP_INBOUND_DEPTH: usize = 64;

/// Frames parsed from one socket read before a batch is handed downstream.
/// Bounded so one large `read(2)` cannot monopolise a reader task.
const READ_BATCH_FRAMES: usize = 32;

/// Size of a connection's read buffer.
///
/// Larger than one maximum-size frame (64 KiB + prefix) so a single `read(2)`
/// typically yields *several* frames at tunnel MTU — that is the whole point of
/// batching, and it is what turns a syscall-per-packet loop into a
/// syscall-per-burst loop.
const READ_BUF_BYTES: usize = 128 * 1024;

/// Maximum frames coalesced into one `write(2)`.
///
/// Bounded so a burst cannot grow the write buffer without limit; the writer
/// drains whatever is queued *now* and never waits to fill the batch, so this
/// adds no latency when traffic is sparse.
const WRITE_BATCH_FRAMES: usize = 64;

/// Frames at or below this on-wire size are treated as **latency-sensitive**.
///
/// At the tunnel MTU a full data frame is ~1300–1400 bytes (IP packet + AEAD
/// envelope + optional obfuscation header + framing). QUIC ACK-only packets,
/// ICMP echo/reply, TCP pure ACKs and all control frames are far smaller —
/// even with the maximum 255-byte random padding and obfuscation they stay
/// well under 512 bytes. So this threshold cleanly separates "ack/control"
/// from "bulk data" without parsing the (encrypted) payload.
pub const SMALL_FRAME_MAX: usize = 512;

/// How long the accept loop backs off after a transient `accept()` failure.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);

/// How long to wait between client reconnect attempts when the config does not
/// say otherwise.
///
/// Reconnects are rare (a dropped tunnel, a server restart), so a slow cadence
/// is fine and avoids hammering a server that is down.
pub const DEFAULT_RECONNECT_INTERVAL: Duration = Duration::from_secs(5);

/// How many consecutive reconnect attempts a subflow makes before giving up
/// when the config does not say otherwise. `0` retries forever.
pub const DEFAULT_RECONNECT_MAX: u32 = 0;

/// Resolve the reconnect policy from config: `(delay between attempts, attempt
/// cap)`.
///
/// The two `0`s mean different things and must not be conflated: an unset
/// interval falls back to the default, while a `0` cap means *retry forever*
/// (which is also the default, since a client on an unattended device should
/// wait for its server rather than exit).
fn reconnect_policy(opts: &TcpOptions) -> (Duration, u32) {
    let delay = if opts.reconnect_interval == 0 {
        DEFAULT_RECONNECT_INTERVAL
    } else {
        Duration::from_secs(opts.reconnect_interval)
    };
    let cap = if opts.reconnect_max == 0 {
        DEFAULT_RECONNECT_MAX
    } else {
        opts.reconnect_max
    };
    (delay, cap)
}

/// One successful dial: outbound sender, local address, reader task.
type Dialled = (
    Outbound,
    Option<SocketAddr>,
    tokio::task::JoinHandle<std::io::Result<()>>,
);

/// Dial one subflow, retrying per the configured policy.
///
/// Shared by the initial connect and by [`supervise_subflow`] so **a server
/// that is down when the client starts is not fatal** — it is simply the first
/// of the attempts. `attempts` is caller-owned so it survives across
/// reconnects of the same subflow and resets on success.
///
/// Returns `None` once the cap is reached; `0` means it never returns `None`.
async fn dial_retrying(
    server: SocketAddr,
    idx: usize,
    inbound_tx: &mpsc::Sender<Vec<(usize, Buf)>>,
    opts: &TcpOptions,
    attempts: &mut u32,
) -> Option<Dialled> {
    let (delay, cap) = reconnect_policy(opts);
    loop {
        *attempts += 1;
        match TcpClient::dial(server, idx, inbound_tx, opts.clone()).await {
            Ok(v) => return Some(v),
            Err(e) => {
                if cap != 0 && *attempts >= cap {
                    warn!(
                        "tcp: subflow {idx} giving up on {server} after {attempts} attempt(s): {e}"
                    );
                    return None;
                }
                if cap == 0 {
                    warn!(
                        "tcp: subflow {idx} connect to {server} failed (attempt {attempts}, retrying in {}s): {e}",
                        delay.as_secs()
                    );
                } else {
                    warn!(
                        "tcp: subflow {idx} connect to {server} failed ({attempts}/{cap}, retrying in {}s): {e}",
                        delay.as_secs()
                    );
                }
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Choose which subflow carries one frame, given each subflow's current queue.
///
/// **This is the whole reason UDP-inside-TCP stops being slow once you have
/// several subflows.**
///
/// A single TCP connection stalls as a unit: lose one segment and everything
/// behind it waits for the retransmit — a head-of-line block lasting an RTT or,
/// after a timeout, much longer.
///
/// * Inner **TCP** copes with a stall better than UDP does — it is already
///   ordered and loss-recovering, so an outer stall just looks like a slow
///   link. That used to mean it was **pinned** to one subflow, but pinning
///   caps a single inner connection at one subflow's `window / RTT`, which is
///   exactly the ceiling extra subflows were supposed to remove. So inner TCP
///   now rotates too — in *runs*, so that reordering (which would produce
///   duplicate ACKs and spurious fast retransmits) only happens at run
///   boundaries. See [`TCP_ROTATE_EVERY`].
/// * Inner **UDP** (QUIC, video, VoIP, games) is *also* pinned by default,
///   but for a different reason: **reordering**, not blackout avoidance. An
///   earlier version scattered one UDP flow across all subflows every 4
///   packets. Each subflow has its own congestion window, RTT and retransmit
///   queue, so the receiver (which dispatches inbound frames to workers by
///   subflow index) delivered them from several workers concurrently — the
///   packets arrived systematically out of order. QUIC's loss detector treats
///   a 3-packet reordering as loss, collapses its congestion window and
///   re-probes for many RTTs; a video stream then oscillates between bitrates
///   and stutters. Pinning removes the reordering we were creating ourselves.
///
///   The stall that scattering was meant to avoid is still handled, just
///   *reactively*: when the pinned subflow's queue exceeds
///   [`UNORDERED_SPILL_BACKLOG`] (or the connection is down), the flow moves
///   to the least-loaded live subflow. A real stall is already a loss event,
///   so the extra reordering then costs nothing; a healthy flow never pays it.
///
/// Different flows still spread across subflows by their inner 5-tuple hash,
/// so `--subflows` keeps its aggregate benefit. Neither end needs to agree on
/// the choice: UDP has no ordering requirement across connections.
fn pick_subflow(backlogs: &[usize], hash: u32, spin: u32, ordered: bool) -> usize {
    let n = backlogs.len();
    if n == 0 {
        return 0;
    }
    /// A subflow with no live connection (reconnecting) reports this backlog.
    const DEAD: usize = usize::MAX;

    if ordered {
        // Rotate in *runs*: `spin` only advances every TCP_ROTATE_EVERY packets
        // (see `rotation_epoch`), so the flow holds one subflow for a whole run
        // and reordering is confined to run boundaries. With TCP_ROTATE_EVERY ==
        // 0 the epoch is a constant 0 and this degenerates to the old strict
        // pinning.
        let target = ((hash ^ spin) % n as u32) as usize;
        // `spin` is constant 0 exactly when rotation is disabled, so it doubles
        // as the "rotation on" flag without threading another argument through
        // this hot function. Pinned (spin==0): only move on death/queue.
        // Rotating: a whole run sits on one subflow, staying in order inside the
        // run while all N subflows stay in flight across runs.
        if spin == 0 {
            if backlogs[target] != DEAD {
                return target;
            }
        } else if backlogs[target] != DEAD && backlogs[target] <= ORDERED_SPILL_BACKLOG {
            return target;
        }
        // Dead, or queueing. Prefer *a* working subflow over none: the
        // alternative is dropping every packet until the reconnect completes,
        // and a reconnect already reorders everything (the whole connection's
        // packets were lost).
        return (0..n)
            .filter(|i| backlogs[*i] != DEAD)
            .min_by_key(|i| backlogs[*i])
            .unwrap_or(target);
    }
    // With the default 64, `spin` advances once per run: one UDP/QUIC flow
    // holds a subflow for 64 packets (one shard, one inbound worker, strict
    // order) and then moves on, so all N subflows carry it and their windows
    // add up. `rotate_unordered == 0` makes `spin` a constant 0 and pins the
    // flow to one subflow.
    //
    // A value of 4-16 restores the old high-frequency scattering; that made
    // video worse (see DEFAULT_UNORDERED_ROTATE), which is why the default
    // is a long run rather than a short one.
    //
    // "Eligible" means *below a backlog threshold* rather than "exactly the
    // minimum": a subflow that is congested yet still draining slowly would
    // otherwise stay tied-for-least and keep receiving packets that all arrive
    // late. The threshold is close to the channel depth (see
    // UNORDERED_SPILL_BACKLOG) because queue depth here is a local signal,
    // not evidence of a path failure. The caller caches this decision for a
    // whole epoch, so the fallback below runs at most once per 64 packets.
    let target = ((hash ^ spin) % n as u32) as usize;
    if spin == 0 {
        // Pinned (the default): never migrate on queue depth. Moving a datagram
        // flow off its subflow reorders everything already queued behind the
        // old one, which QUIC reads as loss. Only a dead connection justifies
        // the move, and that is already a loss event.
        if backlogs[target] != DEAD {
            return target;
        }
    } else if backlogs[target] != DEAD && backlogs[target] <= UNORDERED_SPILL_BACKLOG {
        return target;
    }
    (0..n)
        .filter(|i| backlogs[*i] != DEAD)
        .min_by_key(|i| backlogs[*i])
        .unwrap_or(target)
}

/// Default rotation period for **unordered** (inner UDP / QUIC / video) flows.
///
/// `64` packets per run. This is the setting that lets a **single** QUIC
/// stream aggregate every subflow's congestion window: with `N` subflows the
/// flow walks all of them, so its ceiling is `N x window / RTT` instead of
/// one connection's. With `subflows = 4` that is the difference between the
/// observed ~60 Mbit/s plateau and the ~200 Mbit/s target.
///
/// ## Why previous values failed
///
/// * `16`, then `4`: the flow changed subflow every few packets. Each
///   subflow has its own cwnd/RTT/retransmit queue, and the inbound side
///   dispatches frames to workers **by subflow index**, so several workers
///   wrote the same TUN concurrently. Reordering was continuous and landed
///   right on QUIC's 3-packet loss threshold — cwnd collapsed and video
///   stuttered. Shrinking the run made it *worse*.
/// * `0` (strict pinning): removes that reordering, and does improve
///   smoothness — but it also pins the flow to **one** subflow. The other
///   `N-1` connections stay idle except for keepalives, so the flow is
///   capped at a single TCP connection's throughput. That is the 60 Mbit/s
///   plateau and the reason adding subflows changed nothing.
///
/// ## Why 64 works
///
/// A run of 64 x 1400-byte frames is ~90 KB, i.e. ~4.7 ms at 150 Mbit/s.
/// All 64 frames go down one subflow, arrive with one shard, and are written
/// by **one** worker: strictly ordered, no reordering inside the run. Only
/// the boundary between runs can interleave, and that is a single bulk
/// reorder per 64 packets rather than one every 4. QUIC's loss detection
/// (RFC 9002: packet threshold 3 plus a **time** threshold) treats a short
/// out-of-order run as normal reordering; it is the sustained, high-frequency
/// kind that it mistakes for loss. All `N` subflows stay in flight, so their
/// windows add up.
///
/// Set `0` to restore strict pinning (zero reordering, single-subflow
/// ceiling) — useful when `window / RTT` is already far above the target.
/// Raise it if a specific path shows boundary reordering. Configurable per
/// end as `udp_rotate_every` / `--udp-rotate-every`.
pub const DEFAULT_UNORDERED_ROTATE: u32 = 0;

/// Run length to use when a path *does* need a single QUIC flow to draw on
/// several subflow windows (set `udp_rotate_every` to this). Kept as a named
/// constant so the run-based scattering stays tested and opt-in-able, while
/// the default is zero reordering.
pub const RECOMMENDED_UNORDERED_ROTATE: u32 = 64;

/// Legacy name for the unordered rotation default, kept as a public alias for
/// downstream code that referenced the old constant. The scheduler reads the
/// per-end configurable `rotate_unordered` value instead, which defaults to
/// [`DEFAULT_UNORDERED_ROTATE`].
pub const UDP_ROTATE_EVERY: u32 = DEFAULT_UNORDERED_ROTATE;

/// How many consecutive packets an **ordered** flow (inner TCP) keeps on one
/// subflow before rotating to the next. `0` restores strict pinning.
///
/// ## Why this is no longer `0`
///
/// Pinning caps a single inner TCP connection at **one subflow's congestion
/// window**, i.e. roughly `window / RTT`. With 4 MiB windows and a 180 ms path
/// that is about 180 Mbit/s — and adding subflows changes nothing, because an
/// ordered flow only ever uses one of them. That is the ceiling this constant
/// exists to break: rotating in runs lets one inner connection draw on every
/// subflow's window at once.
///
/// ## Why runs, and not per-packet rotation
///
/// Inner TCP treats out-of-order arrival as loss: three duplicate ACKs trigger a
/// fast retransmit and halve the window. So the flow stays on one subflow for a
/// whole run and reordering can only occur at a run boundary. At 1500-byte
/// packets, 64 packets is ~96 KB — about 1.5 ms at 500 Mbit/s — so there are
/// still hundreds of rotations per RTT and all subflows stay in flight.
///
/// Raise it if an application is unusually reorder-sensitive (or set `0` to
/// pin, accepting the single-subflow ceiling). It is deliberately independent
/// of [`DEFAULT_UNORDERED_ROTATE`]: QUIC/video flows have a different
/// reordering budget than inner TCP.
/// Legacy alias kept at 0 to preserve strict-pinning semantics for downstream
/// code; the configured default is [`DEFAULT_ORDERED_ROTATE`]. Only enable
/// rotation when `window / RTT` is actually the binding constraint.
pub const TCP_ROTATE_EVERY: u32 = 0;

/// Default configured value for ordered-flow rotation.
///
/// Rotation exists to lift the `window / RTT` ceiling that a single subflow
/// imposes on one inner TCP connection. It costs reordering, which inner TCP
/// reads as loss. So it is only worth paying when the window really is the
/// limiter:
///
/// * `tcp_window_mb = 4`, RTT 180 ms → ceiling ~186 Mbit/s → rotation helps.
/// * `tcp_window_mb = 32`, RTT 66 ms → ceiling ~4 Gbit/s → rotation is pure
///   cost, and is the usual cause of "peaks at 500 Mbit/s then falls back to
///   200".
///
/// Default 0 (pinned) therefore gives the *stable* behaviour: no reordering,
/// and the ceiling is set by the window you configured. Raise it (64 is a
/// reasonable start) only if you are window/RTT-limited and cannot enlarge the
/// window further.
pub const DEFAULT_ORDERED_ROTATE: u32 = 256;

/// Backlog (queued frames) at which an ordered flow abandons its current
/// subflow for the least loaded one.
///
/// An ordered flow normally stays put for a whole run even if another subflow
/// is freer, because moving means reordering. Only a subflow that is nearly
/// saturated justifies the move.
///
/// **Why this is close to the channel depth, not a small number.** These are
/// frames sitting in *our own* outbound channel, not bytes in flight on the
/// network. At high throughput a healthy writer routinely has tens or a
/// couple of hundred frames queued. An earlier value of 32/64 (on a 512-deep
/// channel) was therefore tripped on almost every packet, making
/// `pick_subflow` re-run `min_by_key` per packet and scatter one QUIC flow
/// across subflows continuously — the exact "speed collapses and never comes
/// back" symptom. With epoch-level binding the damage is contained, but a
/// realistic threshold also keeps the normal rotation pattern intact.
pub const ORDERED_SPILL_BACKLOG: usize = 384;

/// Backlog at which an **unordered** flow skips a backed-up subflow.
///
/// Same reasoning as [`ORDERED_SPILL_BACKLOG`]: queue depth is a local,
/// instantaneous signal, not evidence of a path failure. Only treat a nearly
/// full channel as a stall. The real fault signal is a dead connection
/// (`usize::MAX`), which is handled separately.
///
/// 384 of 512 frames is ~75% full — a real stall about to add an RTT of
/// latency, not a normal burst. Combined with one decision per epoch, a
/// momentary flap can no longer move a flow mid-run.
pub const UNORDERED_SPILL_BACKLOG: usize = 384;

/// Rotation epoch for subflow selection: `counter / every`.
///
/// `every == 0` means "never rotate" (a `0` divisor would trap), which is
/// distinct from "rotate every packet".
fn rotation_epoch(counter: u32, every: u32) -> u32 {
    if every == 0 {
        0
    } else {
        counter / every
    }
}

/// Rotation period for one packet, given whether it needs ordering.
fn rotate_every(ordered_every: u32, unordered_every: u32, ordered: bool) -> u32 {
    if ordered {
        ordered_every
    } else {
        unordered_every
    }
}

/// Number of shards in the per-flow scheduler table.
///
/// Sharding keeps the lock cheap: unrelated flows rarely contend, while the
/// map inside each shard is keyed by the **full** `flow_hash`, so a shard
/// collision cannot make two flows share state.
const SPIN_SHARDS: usize = 64;

/// Cap on entries per shard. A long-lived client sees many short-lived inner
/// connections (DNS, HTTP/3 control, per-tab QUIC); without a bound the map
/// would grow for the life of the process. The least-recently-used entry is
/// evicted, which only costs that flow one extra decision.
const SPIN_MAX_PER_SHARD: usize = 1024;

/// Scheduler state belonging to exactly one inner 5-tuple.
#[derive(Default)]
struct FlowSpin {
    /// Packet counter for this flow alone.
    counter: u32,
    /// Epoch for which `bound` is valid.
    epoch: u32,
    /// Chosen subflow index + 1; `0` means "not decided for this epoch yet".
    bound: u32,
    /// Monotonic last-use stamp, for bounded eviction.
    used: u64,
}

/// Per-flow rotation counters and epoch bindings.
///
/// ## Why not one global counter
///
/// A single global `fetch_add` advances once per packet *across all flows*, so
/// any individual flow's epoch changes far more often than `every` — with a
/// hundred concurrent flows a flow nominally rotating every 64 packets actually
/// rotates almost every packet. That is precisely the continuous reordering
/// QUIC/inner TCP punish, and it is why enabling rotation could make throughput
/// worse.
///
/// ## Why not a `hash % N` array of atomics
///
/// That was the previous implementation and it had two failure modes which both
/// produced the "video collapses to a few Mbit/s and only recovers when the tab
/// is closed" symptom:
///
/// 1. **Collisions leak state.** `classify()` uses FNV-1a, whose low bits are
///    weak for related 5-tuples (same client IP, nearby source ports — exactly
///    what a browser opening several HTTP/3 connections produces). With 64 slots
///    and a few dozen flows, collisions are near-certain. Colliding flows shared
///    the counter (so each rotated faster than configured) *and* the cached
///    `epoch`/`bound` pair (so one flow read the other's subflow choice, and
///    each `epoch` store wiped the other's binding mid-run). A healthy flow was
///    therefore continuously re-decided against fluctuating queue depths —
///    sustained reordering, QUIC loss detection, exponential PTO backoff, and
///    throughput tending to zero. Closing the tab destroyed the QUIC connection;
///    the fresh source port produced a new hash and escaped the collision.
/// 2. **Check-reset-decide was not atomic.** The epoch reset and the binding
///    store were two separate atomic operations. Several workers send packets of
///    one connection concurrently, so one packet could clear the binding another
///    had just installed; both then ran `pick_subflow` against different
///    instantaneous backlogs and the run broke in the middle.
///
/// A sharded map keyed by the full hash fixes both: state is per-flow, and the
/// whole check-reset-decide sequence happens in one short critical section.
///
/// The table also caches the **chosen subflow for the current rotation epoch**.
/// `pick_subflow` consults each subflow's instantaneous queue depth, which at
/// high rate flaps above and below the spill threshold every packet; one
/// decision per epoch, reused for the whole run, removes that hysteresis.
pub struct SpinTable {
    shards: [StdMutex<HashMap<u32, FlowSpin>>; SPIN_SHARDS],
    stamp: AtomicU64,
}

/// Pick a shard. Mix first: FNV-1a's low bits are correlated for related
/// 5-tuples, so `hash % SPIN_SHARDS` would pile a browser's connections onto a
/// handful of shards. This only affects lock contention, never correctness —
/// the map key is the full hash.
fn shard_index(hash: u32) -> usize {
    (hash.wrapping_mul(0x9e37_79b9).rotate_left(16) as usize) % SPIN_SHARDS
}

impl SpinTable {
    /// Create a table with no flows recorded yet.
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| StdMutex::new(HashMap::new())),
            stamp: AtomicU64::new(0),
        }
    }

    /// Return a mutable entry, evicting the least-recently-used flow when the
    /// shard is at capacity. `map` must be the shard for `hash`.
    fn entry<'a>(
        &self,
        map: &'a mut HashMap<u32, FlowSpin>,
        hash: u32,
    ) -> &'a mut FlowSpin {
        let stamp = self.stamp.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if map.len() >= SPIN_MAX_PER_SHARD && !map.contains_key(&hash) {
            if let Some(old) = map.iter().min_by_key(|(_, v)| v.used).map(|(k, _)| *k) {
                map.remove(&old);
            }
        }
        let e = map.entry(hash).or_insert_with(FlowSpin::default);
        e.used = stamp;
        e
    }

    /// Advance `flow_hash`'s counter by one and return the value to use.
    pub fn next(&self, flow_hash: u32) -> u32 {
        let mut map = self.shards[shard_index(flow_hash)].lock().unwrap();
        let fs = self.entry(&mut *map, flow_hash);
        fs.counter = fs.counter.wrapping_add(1);
        fs.counter
    }

    /// Return the subflow chosen for `epoch`, computing it **at most once per
    /// epoch** even when many packets race on the same flow.
    ///
    /// `compute` is only called when no decision exists yet. The entire
    /// check-reset-decide sequence is under one lock, so concurrent packets of
    /// the same flow cannot clear each other's decision.
    pub fn binding_or_compute(
        &self,
        flow_hash: u32,
        epoch: u32,
        compute: impl FnOnce() -> usize,
    ) -> usize {
        let mut map = self.shards[shard_index(flow_hash)].lock().unwrap();
        let fs = self.entry(&mut *map, flow_hash);
        if fs.epoch != epoch {
            fs.epoch = epoch;
            fs.bound = 0;
        }
        if fs.bound != 0 {
            return (fs.bound - 1) as usize;
        }
        let idx = compute();
        fs.bound = (idx + 1) as u32;
        idx
    }

    /// Force a new subflow for the rest of `epoch`. Used only when a bound
    /// subflow dies mid-run (reconnect/reset): that is already a loss event,
    /// and re-deciding once keeps the remaining packets in order instead of
    /// flapping per packet while the replacement comes up.
    pub fn rebind(&self, flow_hash: u32, epoch: u32, idx: usize) {
        let mut map = self.shards[shard_index(flow_hash)].lock().unwrap();
        let fs = self.entry(&mut *map, flow_hash);
        fs.epoch = epoch;
        fs.bound = (idx + 1) as u32;
    }
}

impl Default for SpinTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Checks whether a received frame is well-formed ShadowVPN traffic.
///
/// Used only for the **first** frame of a connection: that is enough to catch
/// every probe (a scanner cannot produce a frame that authenticates), and it
/// keeps the cost off the steady-state path — validating every frame would
/// double the per-packet AEAD work at exactly the rates we care about.
///
/// Once a connection has produced one valid frame it is treated as established
/// and is no longer re-validated; a peer that holds the shared key is not a
/// probe, and corruption beyond that point is handled by the processor.
pub type Validator = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Per-connection settings shared by both ends of the TCP carrier.
///
/// Bundled because every connection needs all of them, and passing them one by
/// one had grown to the point of being error-prone.
#[derive(Clone)]
pub struct TcpOptions {
    /// Buffer size for one frame, in bytes.
    pub buf_len: usize,
    /// Applied to a connection's first frame; see [`Validator`].
    pub validator: Option<Validator>,
    /// Declared payload lengths beyond this are rejected outright; see
    /// [`plausible_frame_limit`].
    pub plausible: usize,
    /// Upper bound on random padding per frame; 0 disables it. See
    /// [`DEFAULT_PADDING_MAX`].
    pub padding: usize,
    /// Socket buffer size per subflow, in bytes. With `subflows = 1` this is
    /// the single setting that caps throughput, because
    /// `rate <= window / RTT`; see [`crate::net::DEFAULT_TCP_WINDOW_MB`].
    pub window: usize,
    /// Packets per rotation run for **ordered** (inner TCP) flows. `0` pins.
    /// See [`DEFAULT_ORDERED_ROTATE`] for when rotation is worth its cost.
    pub rotate_ordered: u32,
    /// Packets per in-order run for **unordered** (inner UDP / QUIC / video)
    /// flows. Defaults to [`DEFAULT_UNORDERED_ROTATE`] (64): long enough for
    /// one worker to deliver a whole run in order, short enough that a single
    /// stream still draws on every subflow's window. `0` pins to one subflow.
    pub rotate_unordered: u32,
    /// Seconds to wait between reconnect attempts. `0` means
    /// [`DEFAULT_RECONNECT_INTERVAL`].
    pub reconnect_interval: u64,
    /// Consecutive failed attempts before a subflow gives up; `0` means retry
    /// forever (see [`DEFAULT_RECONNECT_MAX`]).
    pub reconnect_max: u32,
}

/// How a packet should be placed on the subflows.
///
/// Returned by [`classify`] and passed down to the send path, because **the
/// scheduling decision depends on the inner protocol**:
///
/// * an inner **TCP** stream needs its packets delivered in order, so it is
///   pinned to one subflow no matter what;
/// * an inner **UDP** flow (QUIC, WireGuard, games, VoIP, DNS) tolerates
///   reordering — UDP has never promised ordering, and QUIC numbers its
///   packets precisely so it can handle out-of-order arrival. Pinning it to
///   one subflow exposes it to that connection's head-of-line stalls *in
///   full*: one lost outer segment blackholes the whole inner flow for the
///   duration. Spreading it over every healthy subflow means a stall catches
///   only `1/N` of the packets, which is the difference between a modest
///   delay blip and a congestion-window collapse (see [`pick_subflow`]).
#[derive(Clone, Copy, Debug)]
pub struct FlowHint {
    /// Stable hash of the inner 5-tuple; selects the *preferred* subflow.
    pub hash: u32,
    /// `true` for inner protocols that must not be reordered (TCP).
    pub ordered: bool,
}

/// Stable shard key for a peer address, used to spread connections across
/// worker tasks.
///
/// Any stable function of the peer works: the only requirement is that every
/// packet from one peer maps to the same shard, so a peer's packets stay on one
/// worker and keep their order while different peers spread out.
fn shard_of(peer: &SocketAddr) -> usize {
    // FNV-1a. Mixed inline rather than collecting the address bytes first:
    // `Ipv4Addr::octets()` is `[u8; 4]` but `Ipv6Addr::octets()` is `[u8; 16]`,
    // so a `match` returning the bytes would not type-check — and the mixed
    // version tag also keeps a V4 and a V6 address from ever colliding.
    let mut h: u64 = 0xcbf29ce484222325;
    match peer {
        SocketAddr::V4(a) => {
            h = (h ^ 4).wrapping_mul(0x100000001b3);
            for b in a.ip().octets() {
                h = (h ^ b as u64).wrapping_mul(0x100000001b3);
            }
        }
        SocketAddr::V6(a) => {
            h = (h ^ 6).wrapping_mul(0x100000001b3);
            for b in a.ip().octets() {
                h = (h ^ b as u64).wrapping_mul(0x100000001b3);
            }
        }
    }
    h = (h ^ peer.port() as u64).wrapping_mul(0x100000001b3);
    h as usize
}

/// Classify an IP packet for subflow scheduling: hash its 5-tuple and say
/// whether it needs ordered delivery.
///
/// The hash is **direction-independent**: a connection's forward and reverse
/// packets produce the same value. This matters for QUIC, whose ACKs travel in
/// the opposite direction from the data they acknowledge. With a directional
/// hash the ACKs were treated as a separate flow, landed on a different
/// subflow, and could be held behind that subflow's own retransmission — the
/// receiver then declared perfectly delivered packets lost. Canonicalising the
/// endpoint pair (addresses and ports sorted) puts both directions on the same
/// subflow choice and keeps QUIC's RTT/PTO estimate honest.
///
/// Ordered traffic is pinned to the subflow the hash selects; unordered
/// traffic spreads across the healthy ones, using the same hash to keep the
/// spread even.
///
/// Non-TCP/UDP traffic (ICMP, SCTP, …) hashes on addresses + protocol only —
/// still stable per flow. Anything unparseable hashes on the whole packet,
/// which is stable for a given sender; it is treated as unordered because a
/// protocol we cannot parse is one we cannot claim ordering requirements for.
pub fn classify(packet: &[u8]) -> FlowHint {
    // FNV-1a: cheap, no table, no dependencies, good enough spread for
    // spreading flows over a handful of subflows.
    let mut h: u32 = 0x811c9dc5;
    let mut absorb = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
    };

    // Default to unordered: only a protocol we positively identify as
    // stream-oriented gets pinned.
    let mut ordered = false;

    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let proto = packet[9];
            // Canonicalise the endpoint pair so forward/reverse agree.
            let a = &packet[12..16];
            let b = &packet[16..20];
            if a <= b {
                absorb(a);
                absorb(b);
            } else {
                absorb(b);
                absorb(a);
            }
            absorb(&[proto]);
            // Transport ports sit just past the IP header (IHL is in words).
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if matches!(proto, 6 | 17) && packet.len() >= ihl + 4 {
                let p = &packet[ihl..ihl + 2];
                let q = &packet[ihl + 2..ihl + 4];
                if p <= q {
                    absorb(p);
                    absorb(q);
                } else {
                    absorb(q);
                    absorb(p);
                }
            }
            ordered = proto == 6; // TCP (6) only; UDP (17) may be spread
        }
        Some(6) if packet.len() >= 40 => {
            let proto = packet[6];
            let a = &packet[8..24];
            let b = &packet[24..40];
            if a <= b {
                absorb(a);
                absorb(b);
            } else {
                absorb(b);
                absorb(a);
            }
            absorb(&[proto]);
            // Ignore extension headers: a given flow's header chain is stable,
            // so the hash stays stable even if the ports are misread.
            if matches!(proto, 6 | 17) && packet.len() >= 44 {
                let p = &packet[40..42];
                let q = &packet[42..44];
                if p <= q {
                    absorb(p);
                    absorb(q);
                } else {
                    absorb(q);
                    absorb(p);
                }
            }
            ordered = proto == 6;
        }
        _ => absorb(packet),
    }
    FlowHint { hash: h, ordered }
}

/// Hash an IP packet to a subflow index (the [`FlowHint::hash`] alone).
///
/// Kept for callers that only need the preferred subflow and do not care about
/// ordering — e.g. the server side when the client has a single endpoint.
pub fn flow_hash(packet: &[u8]) -> u32 {
    classify(packet).hash
}

/// Outbound queue for one TCP subflow: **two channels, two priorities**.
///
/// This is the fix for the "ACK / ICMP behind bulk data" problem. A single
/// bounded `mpsc::channel` is a FIFO: when 512 bulk frames are queued, a QUIC
/// ACK or an ICMP reply `send().await`s at the tail and waits for the whole
/// backlog to drain — several RTTs on a 163 ms path, which is exactly the
/// 170 / 340 / 510 ms RTT ladder seen in the captures. Prioritising *inside*
/// the writer cannot help, because the small frame has not been dequeued yet.
///
/// Small frames (≤ [`SMALL_FRAME_MAX`], i.e. ACKs, ICMP, pure TCP ACKs and
/// control messages) go to `hi`; bulk data goes to `lo`. The writer drains
/// `hi` first on every round and emits it ahead of that round's `lo` batch,
/// so small frames never wait behind bulk data at either the enqueue or the
/// dequeue stage. Bulk frames still keep their FIFO order in `lo`.
#[derive(Clone)]
struct Outbound {
    hi: mpsc::Sender<Buf>,
    lo: mpsc::Sender<Buf>,
}

impl Outbound {
    /// Create the queue and the two receivers its writer task needs.
    fn new_pair() -> (Self, mpsc::Receiver<Buf>, mpsc::Receiver<Buf>) {
        let (hi_tx, hi_rx) = mpsc::channel(TCP_CHANNEL_DEPTH);
        let (lo_tx, lo_rx) = mpsc::channel(TCP_CHANNEL_DEPTH);
        (Self { hi: hi_tx, lo: lo_tx }, hi_rx, lo_rx)
    }

    /// Enqueue by size class. Called from the relay loops; `await`s only when
    /// that class's bounded channel is full, so a bulk backlog can no longer
    /// hold up an ACK.
    async fn send(&self, wire: Buf) -> Result<(), mpsc::error::SendError<Buf>> {
        if wire.len() <= SMALL_FRAME_MAX {
            self.hi.send(wire).await
        } else {
            self.lo.send(wire).await
        }
    }

    /// Enqueue **without ever awaiting** on a full channel.
    ///
    /// The relay processors use this. `send().await` on a full `lo` channel
    /// would stall the whole processor, and with it the several hundred frames
    /// it has already flattened into its local queue — including the ACKs and
    /// ICMP replies sitting behind the bulk frames. That is what produced the
    /// RTT ladder (165 / 330 / 495 / 660 ms) and the "one dump per RTT" shape
    /// in the captures. `WouldBlock` tells the caller to keep the *plaintext*
    /// packet and retry on the next round, so backpressure no longer becomes
    /// an ordering barrier.
    fn try_send(&self, wire: Buf) -> std::io::Result<()> {
        let tx = if wire.len() <= SMALL_FRAME_MAX {
            &self.hi
        } else {
            &self.lo
        };
        match tx.try_send(wire) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                Err(std::io::ErrorKind::WouldBlock.into())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
    }

    /// Bulk frames waiting behind this subflow's writer.
    ///
    /// Only `lo` counts: `hi` carries sparse ACKs and control frames, whose
    /// depth is not a congestion signal. Keeping the old 0..512 range also
    /// preserves the meaning of [`UNORDERED_SPILL_BACKLOG`] / [`ORDERED_SPILL_BACKLOG`].
    fn backlog(&self) -> usize {
        TCP_CHANNEL_DEPTH.saturating_sub(self.lo.capacity())
    }
}

/// Look up subflow `idx`'s writer handle, flattening the nested `Option`.
///
/// The returned borrow comes from the *guard's contents*, not from the guard's
/// own lifetime parameter — `Deref` hands out `&'a T` for `&'a Guard`, so `'a`
/// on the outer reference is what the result inherits.
fn slot_of<'a>(
    outbound: &'a tokio::sync::RwLockReadGuard<'_, Vec<Option<Outbound>>>,
    idx: usize,
) -> Option<&'a Outbound> {
    outbound.get(idx).and_then(|s| s.as_ref())
}

/// Frames currently queued behind a subflow's writer task.
///
/// `capacity()` is the free space in the bounded channel, so depth minus free
/// space is what is waiting. A subflow that is keeping up sits near zero; one
/// that is congested — or reconnecting, in which case there is no sender at
/// all — reads as maximally backed up.
fn backlog(slot: Option<&Outbound>) -> usize {
    match slot {
        Some(o) => o.backlog(),
        // No live connection (reconnecting): `pick_subflow` treats this as
        // "dead" and avoids it.
        None => usize::MAX,
    }
}

/// Keep only endpoints that still have a live writer task.
///
/// The server's learning table remembers every endpoint a client has ever
/// used, including ones from before a reconnect. Measuring `backlogs` over
/// that historical list makes `n` drift, which changes `flow % n` and can
/// send a packet into a dead slot. `TcpHub::outbound` is the authority on
/// what is actually alive right now.
///
/// The result is **canonically ordered** (sorted, deduplicated), because
/// `choose_tx` caches an index into this list for a whole rotation epoch and
/// the history list's order drifts as endpoints are learned and unlearned.
fn live_peers<F>(peers: &[SocketAddr], is_live: F) -> Vec<SocketAddr>
where
    F: Fn(&SocketAddr) -> bool,
{
    let mut live: Vec<SocketAddr> = peers.iter().filter(|p| is_live(*p)).copied().collect();
    // **Canonical order is required for correctness, not just tidiness.**
    // `Learned.peers` is a history list: `learn()` appends a new endpoint after
    // a reconnect, `unlearn()` removes a dead one with `retain`, and once the
    // table is full it does `remove(0)` + `push`. So the *same index* can point
    // at a different endpoint over time. `choose_tx` caches a subflow index for
    // a whole rotation epoch; with an unstable list that index silently moved a
    // live QUIC flow onto another connection, which reordered everything already
    // in flight on the old one. Sorting makes the index a stable identity.
    live.sort_unstable();
    live.dedup();
    live
}

/// Stable fingerprint of the live endpoint set, folded into the scheduler's
/// cache key.
///
/// Folding in only `live.len()` was not enough: a reconnect can remove one
/// endpoint and add another **without changing the length**, so the cached
/// index stayed "valid" while pointing at a different peer. Any change in the
/// set now forces exactly one fresh decision per flow, then the binding holds
/// again for the rest of the epoch.
fn live_fingerprint(live: &[SocketAddr]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    let mut absorb = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
    };
    absorb(&(live.len() as u32).to_le_bytes());
    for p in live {
        match p {
            SocketAddr::V4(a) => {
                absorb(&[4]);
                absorb(&a.ip().octets());
                absorb(&a.port().to_le_bytes());
            }
            SocketAddr::V6(a) => {
                absorb(&[6]);
                absorb(&a.ip().octets());
                absorb(&a.port().to_le_bytes());
            }
        }
    }
    h
}

/// How long [`FrameReader::next_frame`] may block on a read.
///
/// The distinction matters because a connection that is merely **idle** is
/// healthy — a client sits quiet between keepalives — while one that is
/// **mid-frame and stalled** is not. Timing out the former would break real
/// clients; timing out the latter is what rejects probes.
#[derive(Clone, Copy, Debug)]
pub enum ReadDeadline {
    /// The peer has not yet produced a frame that authenticates, so bound
    /// *every* read: neither silence nor a trickle is acceptable.
    Unverified,
    /// The peer has proved itself. Idling is normal, but a frame that is half
    /// delivered is not, so only those reads are bounded.
    Verified,
}

/// Outcome of one [`FrameReader::next_frame`] attempt.
#[derive(Debug)]
enum NextFrame {
    /// A complete frame of this length was copied into the caller's buffer.
    Frame(usize),
    /// The peer closed the stream cleanly.
    Eof,
    /// Bytes are buffered but the rest of the frame did not arrive in time.
    /// This is what a probe looks like, and the caller should reset.
    Stalled,
    /// The length prefix declared more bytes than any real frame could be
    /// (`declared` bytes). Not our protocol — reset without waiting.
    Implausible(usize),
}

/// Read half of a shared [`TcpStream`].
///
/// ## Why not `TcpStream::into_split()`
///
/// `into_split()` hands out halves whose teardown is not ours to control: the
/// write half's path can issue an orderly `shutdown()`, which sends a **FIN** —
/// and a force-reset must never send one. Observing a FIN+ACK alongside the RST
/// is exactly that: graceful teardown ran first, then the abortive close.
///
/// Holding `Arc<TcpStream>` instead means teardown is a plain `close()` of the
/// last file descriptor, and nothing ever calls `shutdown()`. With `SO_LINGER`
/// armed (see [`crate::net::arm_tcp_reset`]) that emits a RST and nothing else;
/// without it, a normal FIN close — so legitimate connections are unaffected.
struct SharedRead(Arc<TcpStream>);

/// Write half of a shared [`TcpStream`]; see [`SharedRead`].
struct SharedWrite(Arc<TcpStream>);

impl AsyncRead for SharedRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let stream = &*self.0;
        // Refresh *before* the kernel may deliver the next segment. Linux
        // decides between an immediate and a delayed ACK when the segment
        // arrives; setting the option only after we have read it is too late
        // for that segment's already-armed delayed-ACK timer.
        #[cfg(target_os = "linux")]
        crate::net::refresh_tcp_quickack(stream.as_raw_fd());
        loop {
            // `try_read` is the polling-safe primitive: it never registers
            // interest itself, so we stay in charge of readiness.
            let dst = buf.initialize_unfilled();
            if dst.is_empty() {
                return Poll::Ready(Ok(()));
            }
            match stream.try_read(dst) {
                Ok(0) => return Poll::Ready(Ok(())), // EOF
                Ok(n) => {
                    buf.advance(n);
                    // Replenish the allowance for the *next* segment too: the
                    // kernel consumes one immediate-ACK credit per ACK, so a
                    // burst can drain between two reads. `TCP_QUICKACK` set
                    // once at connection setup expires after a handful of
                    // ACKs, and sparse inner datagrams (ICMP, QUIC ACKs)
                    // otherwise each eat a full delayed-ACK timeout. See
                    // `crate::net::refresh_tcp_quickack`.
                    #[cfg(target_os = "linux")]
                    crate::net::refresh_tcp_quickack(stream.as_raw_fd());
                    return Poll::Ready(Ok(()));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            match stream.poll_read_ready(cx) {
                Poll::Ready(Ok(())) => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SharedWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let stream = &*self.0;
        loop {
            match stream.try_write(buf) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            match stream.poll_write_ready(cx) {
                Poll::Ready(Ok(())) => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // `try_write` goes straight to the socket; there is no buffer to flush.
        Poll::Ready(Ok(()))
    }

    /// Deliberately a no-op.
    ///
    /// A `shutdown()` is what sends a FIN, and this connection's teardown is
    /// either an armed RST (force-reset) or a plain `close()` (normal end).
    /// Nothing in the tunnel asks for a half-close, and offering one here would
    /// only reintroduce the FIN+ACK we removed.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A framed reader over any byte stream: one `read(2)` yields many frames.
///
/// TCP hands us bytes, not messages. The naive approach — `read_exact` the
/// 2-byte prefix, then `read_exact` the payload — costs at least two syscalls
/// per frame, and at 45 k frames/s that is most of a core. Instead this keeps a
/// buffer, tops it up with one `read(2)`, and hands out every complete frame in
/// it before reading again.
struct FrameReader<R: AsyncRead + Unpin> {
    inner: R,
    /// Read buffer; `buf[start..end]` is unparsed data.
    buf: Vec<u8>,
    start: usize,
    end: usize,
    /// Declared lengths beyond this are not our protocol; see
    /// [`plausible_frame_limit`].
    plausible: usize,
    /// Whether frames carry a padding-length field, i.e. whether the peer has
    /// padding enabled. Must match the sender or every frame misparses.
    padded: bool,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(inner: R, plausible: usize, padded: bool) -> Self {
        Self {
            inner,
            buf: vec![0u8; READ_BUF_BYTES],
            start: 0,
            end: 0,
            plausible,
            padded,
        }
    }

    /// Bytes of framing ahead of the payload: the length prefix, plus the
    /// padding-length field when padding is in use.
    fn header_len(&self) -> usize {
        TCP_LEN_PREFIX + if self.padded { TCP_PAD_LEN } else { 0 }
    }

    /// Whether we are holding bytes that do not yet form a whole frame.
    ///
    /// A probe's bytes almost always land here: they parse as a length prefix
    /// asking for far more than the probe will ever send. Seeing this persist
    /// is what tells us to reset instead of waiting.
    fn has_partial(&self) -> bool {
        self.end > self.start
    }

    /// Try to take one complete frame from the bytes **already buffered**.
    ///
    /// Performs no I/O. This is what lets a single `read(2)` yield a whole
    /// batch of frames: after the blocking read returns, the caller drains
    /// every frame in the buffer with this method before reading again.
    /// `None` means "no complete frame left — go back to reading".
    fn try_frame(&mut self, out: &mut [u8]) -> Option<std::io::Result<NextFrame>> {
        loop {
            let head = self.header_len();
            if self.end - self.start >= head {
                let len =
                    u16::from_be_bytes([self.buf[self.start], self.buf[self.start + 1]]) as usize;
                let pad_len = if self.padded {
                    self.buf[self.start + TCP_LEN_PREFIX] as usize
                } else {
                    0
                };
                if len > self.plausible {
                    return Some(Ok(NextFrame::Implausible(len)));
                }
                let total = head + len + pad_len;
                if self.end - self.start >= total {
                    if len == 0 {
                        // Wait for the *whole* (possibly padded) empty frame
                        // before advancing, or the stream loses sync.
                        self.start += total;
                        continue;
                    }
                    let body = self.start + head;
                    if len > out.len() {
                        warn!(
                            "dropping oversized {len}-byte TCP frame (buffer is {} bytes)",
                            out.len()
                        );
                        self.start += total;
                        continue;
                    }
                    out[..len].copy_from_slice(&self.buf[body..body + len]);
                    self.start += total; // skip the payload *and* its padding
                    return Some(Ok(NextFrame::Frame(len)));
                }
            }
            return None;
        }
    }

    /// Copy the next complete frame into `out`.
    ///
    /// `deadline`, when set, bounds **each blocking read**. That is the only
    /// place a timeout can be applied: this method loops internally until a
    /// whole frame is assembled, so a caller sitting outside it never gets a
    /// chance to notice that we are stuck holding a partial frame — which is
    /// exactly what a probe produces. Timing out the read is what surfaces the
    /// stall; see [`ReadDeadline`] for how the bound differs before and after
    /// the peer has authenticated.
    async fn next_frame(
        &mut self,
        out: &mut [u8],
        deadline: Option<ReadDeadline>,
    ) -> std::io::Result<NextFrame> {
        loop {
            // 1. Everything already in the buffer, no syscall needed.
            if let Some(res) = self.try_frame(out) {
                return res;
            }

            // 2. Not enough bytes — slide the remainder down and read more.
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            if self.end == self.buf.len() {
                // A single frame larger than the whole buffer cannot be
                // framed at all (the u16 prefix caps it at 65535 < 128 KiB).
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "TCP frame exceeds the read buffer; stream is corrupt",
                ));
            }
            // Once bytes are buffered a frame is in progress and must finish
            // quickly. Tightening the deadline mid-frame is what makes a probe
            // fail in seconds: `curl` to the port sends "GET / HTTP/1.1...",
            // and "GE" read as a length prefix asks for 18245 bytes that never
            // arrive (a TLS ClientHello asks for 5635). Before any bytes have
            // arrived, an unverified peer gets the longer first-frame window.
            let per_read = match deadline {
                Some(ReadDeadline::Unverified) => Some(if self.has_partial() {
                    STALLED_FRAME_TIMEOUT
                } else {
                    FIRST_FRAME_TIMEOUT
                }),
                Some(ReadDeadline::Verified) if self.has_partial() => {
                    Some(VERIFIED_STALLED_FRAME_TIMEOUT)
                }
                // Verified and idle: wait as long as it takes.
                _ => None,
            };
            let read = self.inner.read(&mut self.buf[self.end..]);
            let n = match per_read {
                Some(d) => match tokio::time::timeout(d, read).await {
                    Ok(r) => r?,
                    Err(_) => return Ok(NextFrame::Stalled),
                },
                None => read.await?,
            };
            if n == 0 {
                return Ok(NextFrame::Eof); // clean EOF
            }
            self.end += n;
        }
    }
}

/// Append `payload` as a framed, optionally padded frame to `out`.
///
/// Returns `false` (and appends nothing) when the payload cannot be framed, so
/// the caller can drop that packet and keep the stream usable.
///
/// With `pad_max > 0` a random-length run of **random bytes** follows the
/// payload, and its length is recorded in the `u8` field after the length
/// prefix. Both the length and the contents are random: a fixed length would
/// defeat the purpose, and fixed contents would make the tail trivially
/// strippable by anyone who noticed.
fn append_frame(out: &mut Vec<u8>, payload: &[u8], pad_max: usize) -> bool {
    if payload.is_empty() || payload.len() > MAX_TCP_FRAME {
        return false;
    }
    // The prefix counts the payload only — padding rides outside it, so the
    // payload length stays meaningful for the plausibility check.
    //
    // A peer with padding *disabled* still cannot parse this frame: it would
    // read the pad-length byte as the payload's first byte. Enabling padding
    // changes the frame layout, so both ends must agree on whether it is on
    // (they may differ on the bound, which is read per frame).
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    if pad_max > 0 {
        let pad_len = rand::rng().random_range(0..=pad_max.min(MAX_PADDING));
        out.push(pad_len as u8);
        out.extend_from_slice(payload);
        if pad_len > 0 {
            let start = out.len();
            out.resize(start + pad_len, 0);
            rand::rng().fill(&mut out[start..]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    true
}

/// Drive one connection's read half: parse frames and push them to `inbound`.
///
/// Generic over what the consumer wants each frame tagged with: the server
/// needs the peer address alongside the bytes (its hub merges many
/// connections into one channel and must know where to reply), while the
/// client has exactly one server and so wants the subflow index. `tag` is
/// called once per frame and takes ownership of a pooled buffer.
///
/// ## Why frames are handed over in batches
///
/// One `read(2)` fills the 128 KiB buffer with many frames. Emitting one
/// channel send per frame costs an atomic op and a possible task wakeup for
/// **every** frame, and — more importantly — a shallow bounded channel fills
/// up during a burst. When it fills, this loop blocks in `send().await`, stops
/// reading the socket, the kernel's receive buffer fills, and TCP starts
/// advertising a shrinking window. The sender stalls for an RTT, QUIC's probe
/// timeout fires and its congestion window collapses: a video seek drops from
/// full rate to a trickle and takes many RTTs to climb back.
///
/// So a batch is assembled from every frame already buffered (no extra I/O)
/// and sent as one item. The channel depth is measured in batches, which puts
/// it comfortably above the bandwidth-delay product without adding latency to
/// sparse traffic.
async fn tcp_read_loop<R, T, F>(
    reader: R,
    inbound: mpsc::Sender<Vec<T>>,
    tag: F,
    opts: TcpOptions,
    abort: Arc<ConnAbort>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    F: Fn(Buf) -> T,
{
    let padded = opts.padding > 0;
    let mut reader = FrameReader::new(reader, opts.plausible, padded);
    // Each frame gets a recycled buffer; `detach()` is never called, so the
    // allocation returns to the pool when the consumer drops it. No per-frame
    // `to_vec()` on the inbound path any more.
    let pool = Arc::new(BufPool::new(
        opts.buf_len,
        READ_BATCH_FRAMES,
        READ_BATCH_FRAMES * 16,
    ));
    let signal = abort.signal();
    let validator = opts.validator.clone();
    // Only the first frame is checked; see `Validator`.
    let mut authenticated = validator.is_none();

    loop {
        // A real client speaks up at once (keepalive/assign on connect), so an
        // unverified connection that neither completes a frame nor shuts down
        // is a probe. Once verified, only a half-delivered frame is suspect.
        let deadline = if authenticated {
            Some(ReadDeadline::Verified)
        } else {
            Some(ReadDeadline::Unverified)
        };

        // Note the state *before* awaiting: `fut` borrows `reader`, and it is
        // still alive while the select's handler runs.
        let had_partial = reader.has_partial();
        let mut first = pool.take();
        let fut = reader.next_frame(first.as_mut_slice(), deadline);
        let res = tokio::select! {
            _ = signal.notified() => return Ok(()),
            r = fut => r?,
        };

        let n = match res {
            NextFrame::Frame(n) => n,
            NextFrame::Eof => return Ok(()), // peer closed
            NextFrame::Implausible(declared) => {
                warn!(
                    "tcp: peer declared a {declared}-byte frame (max plausible {}), resetting",
                    opts.plausible
                );
                abort.fire();
                return Ok(());
            }
            NextFrame::Stalled => {
                warn!(
                    "tcp: peer did not produce a complete frame in time{}, resetting",
                    if had_partial {
                        " (partial frame stalled)"
                    } else {
                        ""
                    }
                );
                abort.fire();
                return Ok(());
            }
        };
        if n == 0 {
            continue;
        }
        // Declare the valid prefix *before* any `Deref` use: a freshly taken
        // `Buf` has len 0, so `&first[..n]` would otherwise be out of bounds.
        first.set_len(n);

        // Reject a first frame that is not ShadowVPN traffic. This covers the
        // probe that *does* complete a frame: enough bytes to satisfy its own
        // bogus length prefix, but nothing that authenticates.
        if !authenticated {
            if let Some(ref check) = validator {
                if !check(&first[..n]) {
                    warn!("tcp: first frame failed validation, resetting");
                    abort.fire();
                    return Ok(());
                }
            }
            authenticated = true;
        }

        let mut batch: Vec<T> = Vec::with_capacity(READ_BATCH_FRAMES);
        batch.push(tag(first));

        // Drain everything the last read already delivered, with no I/O and
        // no waiting. `b` is returned to the pool on every non-frame branch.
        while batch.len() < READ_BATCH_FRAMES {
            let mut b = pool.take();
            match reader.try_frame(b.as_mut_slice()) {
                Some(Ok(NextFrame::Frame(m))) => {
                    b.set_len(m);
                    batch.push(tag(b));
                }
                Some(Ok(NextFrame::Implausible(declared))) => {
                    warn!(
                        "tcp: peer declared a {declared}-byte frame in a batch (max plausible {}), resetting",
                        opts.plausible
                    );
                    abort.fire();
                    return Ok(());
                }
                Some(Err(e)) => return Err(e),
                // Eof / Stalled cannot arise without a read; `None` means the
                // buffer is drained. Either way, ship what we have.
                Some(Ok(_)) | None => break,
            }
        }

        if inbound.send(batch).await.is_err() {
            return Ok(()); // consumer gone
        }
    }
}

/// Drive one connection's write half from the two priority channels.
///
/// Each round blocks on **either** channel (biased towards `hi`), then drains
/// both without waiting and emits `hi` frames ahead of the `lo` batch in one
/// `write(2)`. So an ACK that arrives while 512 bulk frames are queued in
/// `lo` still goes out in the very next round, in front of them, while bulk
/// frames keep their own FIFO order.
///
/// There is deliberately **no byte cap, no deferred queue and no forced
/// yield** in this loop. A previous attempt capped each round at 64 KiB and
/// yielded every round; that throttled the writer to ~50 frames per scheduler
/// turn, kept the 512-deep bulk channel full, and made the relay processor
/// block on `send().await` until a whole batch was drained. The result was a
/// 3 MB dump every RTT and a hard ~50 Mbit/s ceiling. The writer must drain
/// as fast as the kernel will accept data; backpressure belongs to the
/// bounded channel, not to an artificial rate limit in the writer.
async fn tcp_write_loop(
    mut writer: SharedWrite,
    mut hi_rx: mpsc::Receiver<Buf>,
    mut lo_rx: mpsc::Receiver<Buf>,
    abort: Arc<Notify>,
    padding: usize,
) {
    let mut hi: Vec<Buf> = Vec::with_capacity(WRITE_BATCH_FRAMES);
    let mut lo: Vec<Buf> = Vec::with_capacity(WRITE_BATCH_FRAMES);
    let mut out: Vec<u8> = Vec::with_capacity(READ_BUF_BYTES);
    let mut hi_open = true;
    let mut lo_open = true;

    loop {
        hi.clear();
        lo.clear();
        out.clear();

        // Ends on force-reset too, so this task drops its `Arc<TcpStream>`
        // promptly and the socket actually closes (which is what sends the
        // RST — see `SharedWrite`). `recv_many` is cancel-safe; any buffers
        // already moved are simply dropped, returning them to their pool.
        let which = if hi_open {
            tokio::select! {
                biased;
                _ = abort.notified() => return,
                n = hi_rx.recv_many(&mut hi, WRITE_BATCH_FRAMES) => (0, n),
                n = lo_rx.recv_many(&mut lo, WRITE_BATCH_FRAMES) => (1, n),
            }
        } else if lo_open {
            tokio::select! {
                _ = abort.notified() => return,
                n = lo_rx.recv_many(&mut lo, WRITE_BATCH_FRAMES) => (1, n),
            }
        } else {
            return;
        };
        if which.1 == 0 {
            if which.0 == 0 {
                hi_open = false;
            } else {
                lo_open = false;
            }
            // The other channel may still hold frames; loop again to drain it.
            continue;
        }

        // Non-blocking top-up: everything already queued in either class is
        // taken in this round, `hi` first when it has anything.
        while hi_open && hi.len() < WRITE_BATCH_FRAMES {
            match hi_rx.try_recv() {
                Ok(b) => hi.push(b),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    hi_open = false;
                    break;
                }
            }
        }
        while lo_open && lo.len() < WRITE_BATCH_FRAMES {
            match lo_rx.try_recv() {
                Ok(b) => lo.push(b),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    lo_open = false;
                    break;
                }
            }
        }

        let mut dropped = 0usize;
        // Small frames first: they are the ACK clock. Within `hi` and within
        // `lo` the order is stable, so bulk data is never reordered. `drain`
        // keeps each Vec's capacity for the next round, and each `Buf` returns
        // to its pool as it is dropped at the end of the iteration.
        for payload in hi.drain(..) {
            if !append_frame(&mut out, &payload[..], padding) {
                dropped += 1;
            }
        }
        for payload in lo.drain(..) {
            if !append_frame(&mut out, &payload[..], padding) {
                dropped += 1;
            }
        }
        if dropped > 0 {
            warn!("dropped {dropped} packet(s) that could not be framed for TCP");
        }
        if out.is_empty() {
            continue;
        }
        if let Err(e) = writer.write_all(&out).await {
            debug!("tcp write failed: {e}");
            return;
        }
    }
}

/// Per-connection handle used to tear a connection down abruptly, emitting a
/// TCP **RST** rather than a FIN.
///
/// ## Why a socket has more than one file descriptor
///
/// The reader and writer tasks each hold an `Arc<TcpStream>` (see
/// [`SharedRead`]), and we additionally hold a `dup()` of the socket's fd. The
/// socket — and therefore the RST — is only torn down when the **last** of
/// those descriptors closes. So a reset is a two-part job:
///
/// 1. arm `SO_LINGER` on the socket (see [`crate::net::arm_tcp_reset`]), which
///    makes the eventual `close()` abortive;
/// 2. drop our descriptor and wake the tasks holding the rest.
///
/// Doing only (2) yields an orderly FIN close, which is the bug this replaces.
/// And (1) must not be paired with `shutdown()`, which sends a FIN of its own —
/// see `arm_tcp_reset`.
struct ConnAbort {
    /// Wakes the reader and writer tasks so they drop their `Arc<TcpStream>`.
    notify: Arc<Notify>,
    /// Our own duplicate of the connection's fd. `Mutex` because `fire` takes
    /// it out to close it; held here so the socket survives until we decide
    /// otherwise.
    #[cfg(unix)]
    fd: StdMutex<Option<std::os::fd::OwnedFd>>,
    /// Set once `SO_LINGER` has been armed, so repeated `fire()` calls are
    /// harmless and the log line is emitted only once.
    fired: AtomicBool,
}

impl ConnAbort {
    /// Build a teardown handle with no socket attached.
    ///
    /// Use [`ConnAbort::with_fd`] when the connection should emit a real RST;
    /// the client uses this one, since it reconnects on its own and never
    /// force-resets.
    fn new() -> Self {
        Self {
            notify: Arc::new(Notify::new()),
            #[cfg(unix)]
            fd: StdMutex::new(None),
            fired: AtomicBool::new(false),
        }
    }

    /// Attach a duplicate of the connection's socket so [`ConnAbort::fire`]
    /// emits a RST.
    #[cfg(unix)]
    fn with_fd(mut self, fd: Option<std::os::fd::OwnedFd>) -> Self {
        self.fd = StdMutex::new(fd);
        self
    }

    /// The signal the reader and writer loops wait on.
    fn signal(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    /// Reset the connection now: arm an abortive close, then release every
    /// descriptor so the socket actually closes and emits the RST.
    fn fire(&self) {
        if self.fired.swap(true, Ordering::SeqCst) {
            return; // already reset
        }

        #[cfg(unix)]
        {
            // Arm first, then close: SO_LINGER applies to the socket, so the
            // order relative to *our* descriptor does not matter, but it must
            // be set before the last close — and the last close is whichever
            // task drops its half last, which we are about to wake.
            let taken = self.fd.lock().ok().and_then(|mut g| g.take());
            if let Some(fd) = taken {
                use std::os::fd::AsRawFd;
                crate::net::arm_tcp_reset(fd.as_raw_fd());
                // Closing our duplicate drops this reference; the socket stays
                // alive until the reader/writer halves are dropped below.
                drop(fd);
            } else {
                // No duplicate to arm through (dup failed, or already fired).
                // Still wake the tasks: Linux sends a RST on close when
                // unread data is pending, which is the usual probe case.
                log::debug!("force-reset: no socket fd to arm; closing without RST guarantee");
            }
        }

        // Wake both tasks so they drop their halves. `notify_waiters` reaches
        // the ones parked right now; `notify_one` stores a permit for a task
        // that is mid-iteration, so the abort is never lost.
        self.notify.notify_waiters();
        self.notify.notify_one();
    }
}

/// Inbound queues: a batch channel plus the batch currently being drained.
///
/// The relay loops still consume one frame at a time (`recv_sharded` copies
/// into a caller-owned slice), so a partially consumed batch is held here
/// rather than being pushed back into the channel. Buffers are dropped as
/// they are consumed, which returns them to the pool.
struct HubInbound {
    rx: mpsc::Receiver<Vec<(SocketAddr, Buf)>>,
    pending: VecDeque<(SocketAddr, Buf)>,
}

/// Client-side counterpart of [`HubInbound`]; the tag is a subflow index.
struct ClientInbound {
    rx: mpsc::Receiver<Vec<(usize, Buf)>>,
    pending: VecDeque<(usize, Buf)>,
}

/// Server-side TCP carrier: many connections, presented as one packet source.
///
/// `accept()` spawns a reader and a writer task per connection. Every reader
/// tags its frames with the connection's peer address and pushes them into one
/// shared channel, which [`Transport::recv`] drains; [`Transport::send_to`]
/// looks the peer up in `outbound` and queues the bytes for its writer task.
///
/// One client's parallel subflows arrive as independent connections and stay
/// independent here; grouping them into one client is the routing table's job
/// (see `Learned::learn`), which keeps this layer simple.
pub struct TcpHub {
    /// Aggregated inbound frames from every connection.
    inbound: Mutex<HubInbound>,
    /// Per-peer outbound queue handles, replaced as connections come and go.
    outbound: RwLock<HashMap<SocketAddr, Outbound>>,
    /// Per-peer teardown handles for [`TcpHub::force_reset`].
    aborts: RwLock<HashMap<SocketAddr, Arc<ConnAbort>>>,
    /// Per-connection settings; see [`TcpOptions`].
    opts: TcpOptions,
    /// Per-flow rotation counters; see [`SpinTable`].
    spins: SpinTable,
    /// Buffers for the rare control path that still hands us `&[u8]`.
    /// The data path brings its own pooled [`Buf`] and never allocates here.
    pool: Arc<BufPool>,
}

impl TcpHub {
    /// Bind a listener on `addr` and start the accept loop.
    ///
    /// `validator` is applied to every connection's first frame; a frame that
    /// fails it resets the connection (see [`Validator`]).
    pub async fn bind(addr: SocketAddr, opts: TcpOptions) -> std::io::Result<Arc<Self>> {
        let listener: TcpListener = bind_tcp_listener(addr, opts.window)?;
        let (tx, rx) = mpsc::channel(TCP_INBOUND_DEPTH);
        let buf_len = opts.buf_len;
        let hub = Arc::new(Self {
            inbound: Mutex::new(HubInbound {
                rx,
                pending: VecDeque::new(),
            }),
            outbound: RwLock::new(HashMap::new()),
            aborts: RwLock::new(HashMap::new()),
            pool: BufPool::new(buf_len, 16, 256),
            opts,
            spins: SpinTable::new(),
        });

        let hub2 = Arc::clone(&hub);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer)) => {
                        // Tune + register in a child task. Doing it inline made
                        // `accept()` serial: several setsockopt calls plus a
                        // `dup(2)` per connection, while the client dials all N
                        // subflows concurrently — so subflow N-1 could not even
                        // begin its handshake until N-2 finished registering.
                        // With N=2 that erased the parallelism and made
                        // `subflows=2` slower than `subflows=1`.
                        let hub = Arc::clone(&hub2);
                        let inbound = tx.clone();
                        tokio::spawn(async move {
                        if let Err(e) = crate::net::configure_tcp_stream(&stream, hub.opts.window) {
                            debug!("could not tune accepted TCP stream from {peer}: {e}");
                        }
                        // Duplicate the fd *before* splitting: `setsockopt`
                        // acts on the socket rather than on the descriptor, so a
                        // duplicate is enough to arm `SO_LINGER` later, and
                        // closing it is what drops this reference to the socket.
                        #[cfg(unix)]
                        let dup_fd = {
                            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
                            // SAFETY: `raw` is a live fd; `dup` returns either
                            // -1 or a fresh fd we take ownership of.
                            let dupped = unsafe { libc::dup(stream.as_raw_fd()) };
                            if dupped < 0 {
                                None
                            } else {
                                Some(unsafe { OwnedFd::from_raw_fd(dupped) })
                            }
                        };
                        #[cfg(unix)]
                        let abort = Arc::new(ConnAbort::new().with_fd(dup_fd));
                        #[cfg(not(unix))]
                        let abort = Arc::new(ConnAbort::new());
                        hub.aborts.write().await.insert(peer, Arc::clone(&abort));

                        // Share one socket between the two tasks instead of
                        // splitting it: see `SharedRead` for why.
                        let shared = Arc::new(stream);
                        let reader = SharedRead(Arc::clone(&shared));
                        let writer = SharedWrite(Arc::clone(&shared));

                        let conn_opts = hub.opts.clone();
                        let padding = conn_opts.padding;

                        let (out_tx, hi_rx, lo_rx) = Outbound::new_pair();
                        hub.outbound.write().await.insert(peer, out_tx);

                        let hub3 = Arc::clone(&hub);
                        let inbound_tx = inbound.clone();
                        let read_abort = Arc::clone(&abort);
                        // Cloned *before* the spawn: the closure is `move`, so
                        // reaching for the outer Arc inside it would move the
                        // whole Arc out of the accept loop, which needs it again
                        // on the next iteration.
                        tokio::spawn(async move {
                            if let Err(e) = tcp_read_loop(
                                reader,
                                inbound_tx,
                                move |p| (peer, p),
                                conn_opts,
                                read_abort,
                            )
                            .await
                            {
                                debug!("tcp connection from {peer} ended: {e}");
                            }
                            hub3.outbound.write().await.remove(&peer);
                            hub3.aborts.write().await.remove(&peer);
                        });
                        tokio::spawn(tcp_write_loop(
                            writer,
                            hi_rx,
                            lo_rx,
                            abort.signal(),
                            padding,
                        ));
                        info!(
                            "tcp: accepted connection from {peer} (live subflows now {})",
                            hub.outbound.read().await.len()
                        );
                        });
                    }
                    Err(e) => {
                        warn!("tcp accept failed: {e}; retrying");
                        tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                    }
                }
            }
        });

        Ok(hub)
    }

    /// Receive the next frame from any connection.
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.recv_shard(buf).await.map(|(n, peer, _)| (n, peer))
    }

    /// Receive the next frame, also reporting a stable "which connection" tag.
    ///
    /// See [`Transport::recv_sharded`] for what the index is for.
    async fn recv_shard(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, usize)> {
        let mut st = self.inbound.lock().await;
        loop {
            if let Some((peer, payload)) = st.pending.pop_front() {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                return Ok((n, peer, shard_of(&peer)));
            }
            match st.rx.recv().await {
                Some(batch) => st.pending.extend(batch),
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "tcp hub has no live connections",
                    ))
                }
            }
        }
    }

    /// Tear down `peer`'s connection immediately, emitting a TCP RST.
    ///
    /// This is the response to a frame that is not valid ShadowVPN traffic: a
    /// port scan, a plain HTTP/`TLS` handshake, or a client with the wrong PSK.
    /// Dropping the packet and staying connected is the wrong answer — the
    /// connection stays open, the scanner learns a service is listening, and it
    /// can keep pushing bytes at us. Resetting closes the door at once.
    ///
    /// Safe against false positives because a frame that fails to de-obfuscate
    /// or to authenticate is, by construction, not from a peer holding the
    /// shared key: AEAD rejects it. A correctly configured client therefore
    /// never trips this.
    async fn force_reset(&self, peer: &SocketAddr) {
        // Stop queueing to it, so nothing more is written.
        self.outbound.write().await.remove(peer);
        if let Some(abort) = self.aborts.write().await.remove(peer) {
            abort.fire();
            warn!("tcp: force-reset connection from {peer}: non-conforming frame");
        }
    }

    /// Pick the outbound sender for one frame, under a single read lock.
    async fn choose_tx(
        &self,
        peers: &[SocketAddr],
        preferred: SocketAddr,
        hint: Option<FlowHint>,
    ) -> Option<Outbound> {
        let outbound = self.outbound.read().await;
        let live = live_peers(peers, |p| outbound.contains_key(p));

        let Some(h) = hint else {
            // Control traffic: use `preferred`, or any live endpoint if the
            // connection it was learned on has since gone away.
            let target = if outbound.contains_key(&preferred) {
                Some(&preferred)
            } else {
                live.first()
            };
            return target.and_then(|p| outbound.get(p)).cloned();
        };
        if live.is_empty() {
            return outbound.get(&preferred).cloned();
        }

        let every = rotate_every(
            self.opts.rotate_ordered,
            self.opts.rotate_unordered,
            h.ordered,
        );
        // With rotation disabled the epoch is constant; do not pay for a
        // per-packet counter increment (and its shard lock) that cannot change
        // the decision. Pinned QUIC flows take this path on every packet.
        let run = if every == 0 {
            0
        } else {
            rotation_epoch(self.spins.next(h.hash), every)
        };
        // `run` is the clean rotation epoch used by `pick_subflow`. The cache
        // key additionally folds in a fingerprint of the **live endpoint set**:
        // on any reconnect it changes, forcing one fresh decision instead of a
        // cached index silently pointing at a different peer. Folding in only
        // the length missed the common case where one connection dies and its
        // replacement arrives at the same time — exactly the "occasional"
        // collapse that was so hard to reproduce.
        let cache_key = run ^ live_fingerprint(&live).wrapping_mul(0x9e37_79b9);
        let mut idx = self.spins.binding_or_compute(h.hash, cache_key, || {
            let backlogs: Vec<usize> =
                live.iter().map(|p| backlog(outbound.get(p))).collect();
            pick_subflow(&backlogs, h.hash, run, h.ordered)
        });
        if idx >= live.len() {
            let fresh = pick_subflow(
                &live.iter().map(|p| backlog(outbound.get(p))).collect::<Vec<_>>(),
                h.hash,
                run,
                h.ordered,
            );
            self.spins.rebind(h.hash, cache_key, fresh);
            idx = fresh;
        }
        live.get(idx).and_then(|p| outbound.get(p)).cloned()
    }

    /// Queue a **pooled** frame. Nothing is allocated or copied: the `Buf`
    /// moves through the channel and its allocation returns to its pool when
    /// the writer drops it.
    async fn queue_buf(
        &self,
        wire: Buf,
        peers: &[SocketAddr],
        preferred: SocketAddr,
        hint: Option<FlowHint>,
    ) -> std::io::Result<()> {
        match self.choose_tx(peers, preferred, hint).await {
            Some(out) => {
                if out.send(wire).await.is_err() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "tcp outbound task is gone",
                    ));
                }
                Ok(())
            }
            None => {
                debug!("tcp: no live connection for {preferred}, dropping packet");
                Ok(())
            }
        }
    }

    /// [`TcpHub::queue_buf`] without awaiting on a full outbound channel.
    /// `WouldBlock` is backpressure, not an error: the caller keeps the packet.
    async fn try_queue_buf(
        &self,
        wire: Buf,
        peers: &[SocketAddr],
        preferred: SocketAddr,
        hint: Option<FlowHint>,
    ) -> std::io::Result<()> {
        match self.choose_tx(peers, preferred, hint).await {
            Some(out) => out.try_send(wire),
            None => Err(std::io::ErrorKind::WouldBlock.into()),
        }
    }

    /// Queue `wire` from the control path (keepalive, Assign, route pushes).
    /// These are rare and small, so one pooled copy is cheaper than threading
    /// a buffer pool through every control-message producer.
    async fn queue(
        &self,
        wire: &[u8],
        peers: &[SocketAddr],
        preferred: SocketAddr,
        hint: Option<FlowHint>,
    ) -> std::io::Result<()> {
        let mut buf = self.pool.take();
        if wire.len() > buf.capacity() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "control frame exceeds the TCP frame limit",
            ));
        }
        buf.as_mut_slice()[..wire.len()].copy_from_slice(wire);
        buf.set_len(wire.len());
        self.queue_buf(buf, peers, preferred, hint).await
    }
}

/// One live subflow's writer handle, or `None` while it is reconnecting.
///
/// Shared with each subflow's supervisor task so it can publish a fresh sender
/// after a reconnect without the relay loops noticing anything but a brief gap.
type Slots = Arc<RwLock<Vec<Option<Outbound>>>>;

/// Client-side TCP carrier: `subflows` parallel connections to the server.
///
/// Each subflow is dialled, supervised, and reconnected independently: a single
/// stalled connection degrades throughput but does not stall the tunnel, and
/// the others keep carrying traffic while it recovers.
///
/// Inbound frames from all subflows share one channel; outbound packets pick a
/// subflow by [`flow_hash`] so each inner connection stays ordered.
pub struct TcpClient {
    /// The server address, used both to dial and as the peer identity reported
    /// by [`Transport::recv`] (the client has exactly one server).
    server: SocketAddr,
    /// The local address of the first successful connection. The client pins
    /// direct/domestic DNS to this address, so it must stay stable across
    /// reconnects — a rebinding would silently change the physical source IP.
    local: Option<SocketAddr>,
    /// Frames received from the server, across every subflow and reconnect,
    /// each tagged with the **index of the subflow it arrived on**.
    ///
    /// The tag is what lets the caller shard packets across worker tasks: every
    /// packet from one subflow carries the same index, so hashing it keeps that
    /// subflow's packets on one worker and therefore in order, while different
    /// subflows spread out. Without the tag a client could only ever use one
    /// worker — all its frames arrive from a single server address, so there
    /// would be nothing to hash on.
    inbound: Mutex<ClientInbound>,
    /// Writer handle per subflow; `None` while that subflow is reconnecting.
    outbound: Slots,
    /// Number of parallel connections this client maintains.
    subflows: usize,
    /// Per-flow rotation counters; see [`SpinTable`] for why these cannot be a
    /// single global counter.
    spins: SpinTable,
    /// Packets per rotation run for ordered (inner TCP) flows; `0` pins.
    rotate_ordered: u32,
    /// Packets per rotation run for unordered flows; `0` pins (default).
    rotate_unordered: u32,
    /// Buffers for the rare control path that still hands us `&[u8]`.
    pool: Arc<BufPool>,
}

impl TcpClient {
    /// Dial `server` with `subflows` parallel connections and start supervisors.
    ///
    /// The connections must exist *before* the TUN device is brought up, for the
    /// same source-address-selection reason the UDP path `connect()`s early (see
    /// `bin/client.rs`).
    pub async fn connect(
        server: SocketAddr,
        subflows: usize,
        opts: TcpOptions,
    ) -> std::io::Result<Arc<Self>> {
        let subflows = subflows.max(1);
        let (inbound_tx, inbound_rx) = mpsc::channel(TCP_INBOUND_DEPTH);

        let mut slots: Vec<Option<Outbound>> = Vec::with_capacity(subflows);
        let mut readers: Vec<tokio::task::JoinHandle<std::io::Result<()>>> =
            Vec::with_capacity(subflows);
        let mut local = None;

        for idx in 0..subflows {
            // Same policy as a later reconnect: a server that is down while the
            // client is starting is just a failed first attempt, not a reason
            // to exit — otherwise `reconnect_max` would be meaningless for the
            // very outage it exists to cover.
            let mut attempts = 0u32;
            let (tx, addr, reader) =
                match dial_retrying(server, idx, &inbound_tx, &opts, &mut attempts).await {
                    Some(v) => v,
                    None => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::NotConnected,
                            format!("gave up connecting subflow {idx} to {server}"),
                        ))
                    }
                };
            if idx == 0 {
                local = addr;
            }
            slots.push(Some(tx));
            readers.push(reader);
        }

        // Supervisors share the slot vector so a reconnect can swap a slot in
        // place without the relay loops noticing anything but a brief gap.
        let outbound: Slots = Arc::new(RwLock::new(slots));
        let client = Arc::new(Self {
            server,
            local,
            inbound: Mutex::new(ClientInbound {
                rx: inbound_rx,
                pending: VecDeque::new(),
            }),
            outbound: Arc::clone(&outbound),
            subflows,
            spins: SpinTable::new(),
            rotate_ordered: opts.rotate_ordered,
            rotate_unordered: opts.rotate_unordered,
            pool: BufPool::new(opts.buf_len, 16, 256),
        });

        for (idx, reader) in readers.into_iter().enumerate() {
            tokio::spawn(supervise_subflow(
                server,
                idx,
                Arc::clone(&outbound),
                inbound_tx.clone(),
                reader,
                opts.clone(),
            ));
        }

        Ok(client)
    }

    /// Open one connection: spawn its writer and reader tasks, and return the
    /// writer handle, local address, and the reader's join handle (which
    /// resolves when the connection ends).
    async fn dial(
        server: SocketAddr,
        idx: usize,
        inbound_tx: &mpsc::Sender<Vec<(usize, Buf)>>,
        opts: TcpOptions,
    ) -> std::io::Result<(
        Outbound,
        Option<SocketAddr>,
        tokio::task::JoinHandle<std::io::Result<()>>,
    )> {
        let stream = connect_tcp_stream(server, opts.window).await?;
        let local = stream.local_addr().ok();
        // Same shared-socket arrangement as the server; see `SharedRead`. The
        // client never arms a RST, so this is purely about keeping one
        // teardown path for both ends.
        let shared = Arc::new(stream);
        let reader = SharedRead(Arc::clone(&shared));
        let writer = SharedWrite(Arc::clone(&shared));

        // The client never force-resets (it has exactly one server, and its
        // supervisor reconnects on its own), but both loops take a teardown
        // handle so the same functions serve either end. No validator: the
        // client trusts the server it dialled.
        let abort = Arc::new(ConnAbort::new());
        let padding = opts.padding;

        let (out_tx, hi_rx, lo_rx) = Outbound::new_pair();
        tokio::spawn(tcp_write_loop(
            writer,
            hi_rx,
            lo_rx,
            abort.signal(),
            padding,
        ));

        let tx = inbound_tx.clone();
        let reader_task = tokio::spawn(tcp_read_loop(
            reader,
            tx,
            move |p| (idx, p),
            opts,
            abort,
        ));

        Ok((out_tx, local, reader_task))
    }

    /// Receive the next frame from the server.
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.recv_shard(buf).await.map(|(n, peer, _)| (n, peer))
    }

    /// Receive the next frame, also reporting which subflow it arrived on.
    ///
    /// See [`Transport::recv_sharded`] for what the index is for.
    async fn recv_shard(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, usize)> {
        let mut st = self.inbound.lock().await;
        loop {
            if let Some((idx, payload)) = st.pending.pop_front() {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                return Ok((n, self.server, idx));
            }
            match st.rx.recv().await {
                Some(batch) => st.pending.extend(batch),
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        format!("tcp connection to {} is closed", self.server),
                    ))
                }
            }
        }
    }

    /// Pick the outbound sender for one frame, under a single read lock.
    async fn choose_slot(&self, hint: FlowHint) -> Option<Outbound> {
        let n = self.subflows.max(1);
        let every = rotate_every(
            self.rotate_ordered,
            self.rotate_unordered,
            hint.ordered,
        );
        let epoch = if every == 0 {
            0
        } else {
            rotation_epoch(self.spins.next(hint.hash), every)
        };
        let outbound = self.outbound.read().await;
        // One decision per epoch, then every packet in the run reuses it.
        // See [`SpinTable`] for why per-packet recomputation is catastrophic
        // for a single QUIC connection.
        let mut idx = self.spins.binding_or_compute(hint.hash, epoch, || {
            let backlogs: Vec<usize> = (0..n)
                .map(|i| backlog(slot_of(&outbound, i)))
                .collect();
            pick_subflow(&backlogs, hint.hash, epoch, hint.ordered)
        });
        if idx >= n || slot_of(&outbound, idx).is_none() {
            let backlogs: Vec<usize> = (0..n)
                .map(|i| backlog(slot_of(&outbound, i)))
                .collect();
            let fresh = pick_subflow(&backlogs, hint.hash, epoch, hint.ordered);
            self.spins.rebind(hint.hash, epoch, fresh);
            idx = fresh;
        }
        outbound.get(idx).and_then(|x| x.as_ref()).cloned()
    }

    /// Queue a **pooled** frame: no allocation, no copy. The `Buf` moves
    /// through the channel and returns to its pool when the writer is done.
    async fn send_hint_buf(&self, wire: Buf, hint: FlowHint) -> std::io::Result<()> {
        if wire.len() > MAX_TCP_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "packet of {} bytes exceeds the TCP frame limit ({})",
                    wire.len(),
                    MAX_TCP_FRAME
                ),
            ));
        }
        match self.choose_slot(hint).await {
            Some(out) => {
                if out.send(wire).await.is_err() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "tcp outbound task is gone",
                    ));
                }
                Ok(())
            }
            None => {
                debug!("tcp: a subflow is reconnecting, dropping packet");
                Ok(())
            }
        }
    }

    /// [`TcpClient::send_hint_buf`] without awaiting on a full outbound
    /// channel. `WouldBlock` is backpressure; `BrokenPipe` means reconnecting.
    async fn try_send_hint_buf(&self, wire: Buf, hint: FlowHint) -> std::io::Result<()> {
        match self.choose_slot(hint).await {
            Some(out) => out.try_send(wire),
            None => Err(std::io::ErrorKind::WouldBlock.into()),
        }
    }

    /// Queue `wire` from the control path (keepalive, Assign, DNS replies).
    /// Rare and small: one pooled copy here keeps the control producers simple.
    async fn send_hint(&self, wire: &[u8], hint: FlowHint) -> std::io::Result<()> {
        let mut buf = self.pool.take();
        if wire.len() > buf.capacity() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "control frame exceeds the TCP frame limit",
            ));
        }
        buf.as_mut_slice()[..wire.len()].copy_from_slice(wire);
        buf.set_len(wire.len());
        self.send_hint_buf(buf, hint).await
    }

    /// Fan `wire` out to every live subflow.
    ///
    /// Used for keepalives and control traffic: each subflow must prove itself
    /// alive independently, or the server would expire the ones carrying no
    /// data and the tunnel would silently shrink to a single path.
    async fn send_all(&self, wire: &[u8]) -> std::io::Result<()> {
        if wire.len() > MAX_TCP_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "packet of {} bytes exceeds the TCP frame limit ({})",
                    wire.len(),
                    MAX_TCP_FRAME
                ),
            ));
        }
        let senders: Vec<Outbound> = {
            let outbound = self.outbound.read().await;
            outbound.iter().filter_map(|s| s.as_ref().cloned()).collect()
        };
        for out in senders {
            let mut b = self.pool.take();
            if wire.len() > b.capacity() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "control frame exceeds the TCP frame limit",
                ));
            }
            b.as_mut_slice()[..wire.len()].copy_from_slice(wire);
            b.set_len(wire.len());
            if out.send(b).await.is_err() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "tcp outbound task is gone",
                ));
            }
        }
        Ok(())
    }
}

/// Keep one subflow up: wait for its connection to end, then redial.
async fn supervise_subflow(
    server: SocketAddr,
    idx: usize,
    outbound: Slots,
    inbound_tx: mpsc::Sender<Vec<(usize, Buf)>>,
    reader: tokio::task::JoinHandle<std::io::Result<()>>,
    opts: TcpOptions,
) {
    let mut reader = reader;
    let mut attempts = 0u32;

    loop {
        match (&mut reader).await {
            Ok(Ok(())) => debug!("tcp: subflow {idx} to {server} closed by peer"),
            Ok(Err(e)) => debug!("tcp: subflow {idx} to {server} ended: {e}"),
            Err(e) => warn!("tcp: subflow {idx} reader panicked: {e}"),
        }
        outbound.write().await[idx] = None;

        let (tx, _local, next_reader) =
            match dial_retrying(server, idx, &inbound_tx, &opts, &mut attempts).await {
                Some(v) => v,
                None => return, // cap reached; this subflow is done
            };

        attempts = 0;
        outbound.write().await[idx] = Some(tx);
        reader = next_reader;
        info!("tcp: subflow {idx} connected to {server}");
    }
}

/// The carrier: either the original UDP socket or one of the two TCP modes.
///
/// Cloning is cheap (all variants are reference-counted) and shares the same
/// underlying socket / hub, so the relay loops can each hold a clone.
#[derive(Clone)]
pub enum Transport {
    /// Original carrier: one datagram per IP packet.
    Udp {
        /// The bound (and, on the client, connected) UDP socket.
        socket: Arc<UdpSocket>,
    },
    /// Server-side TCP: accepts many connections.
    TcpServer(Arc<TcpHub>),
    /// Client-side TCP: parallel connections to the server.
    TcpClient(Arc<TcpClient>),
}

impl Transport {
    /// Wrap a UDP socket (the original behaviour).
    pub fn udp(socket: UdpSocket) -> Self {
        Transport::Udp {
            socket: Arc::new(socket),
        }
    }

    /// Start a TCP listener bound to `addr`; see [`TcpOptions`].
    pub async fn tcp_server(addr: SocketAddr, opts: TcpOptions) -> std::io::Result<Self> {
        Ok(Transport::TcpServer(TcpHub::bind(addr, opts).await?))
    }

    /// Dial a TCP server at `addr` with `subflows` parallel connections; see
    /// [`TcpOptions`].
    pub async fn tcp_client(
        addr: SocketAddr,
        subflows: usize,
        opts: TcpOptions,
    ) -> std::io::Result<Self> {
        Ok(Transport::TcpClient(
            TcpClient::connect(addr, subflows, opts).await?,
        ))
    }

    /// Receive the next tunnelled datagram (UDP) or frame (TCP) into `buf`,
    /// returning its length and the peer it came from.
    pub async fn recv(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            Transport::Udp { socket } => socket.recv_from(buf).await,
            Transport::TcpServer(hub) => hub.recv(buf).await,
            Transport::TcpClient(client) => client.recv(buf).await,
        }
    }

    /// Receive into `buf`, also reporting which **shard** the packet belongs to.
    ///
    /// The shard is a stable function of where the packet came from — the
    /// subflow index on a TCP client, a hash of the peer address on a TCP
    /// server, `0` for UDP. It exists so the caller can run several worker
    /// tasks and dispatch each packet by `shard % workers`: packets that must
    /// stay ordered (everything from one subflow, or one peer) share a shard
    /// and therefore one worker, while unrelated sources spread out and their
    /// crypto runs in parallel.
    ///
    /// This matters because a single task doing AEAD per packet is the
    /// throughput ceiling once the TCP windows are large enough: one core's
    /// AEAD throughput, not the link, sets the limit.
    pub async fn recv_sharded(
        &self,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr, usize)> {
        match self {
            Transport::Udp { .. } => {
                let (n, peer) = self.recv(buf).await?;
                Ok((n, peer, 0))
            }
            Transport::TcpServer(hub) => hub.recv_shard(buf).await,
            Transport::TcpClient(client) => client.recv_shard(buf).await,
        }
    }

    /// Send `wire` to `peer`. Server-side API; the client uses
    /// [`Transport::send_hint`] / [`Transport::send_all`].
    pub async fn send_to(&self, wire: &[u8], peer: &SocketAddr) -> std::io::Result<()> {
        self.send_to_hint(wire, std::slice::from_ref(peer), *peer, None)
            .await
    }

    /// Send `wire` to one of `peers` — every endpoint the destination is known
    /// on — preferring `preferred`.
    ///
    /// `hint` carries the classification of the *plaintext* IP packet (see
    /// [`classify`]). Unordered traffic (inner UDP/QUIC) spills off
    /// `preferred` when it backs up; ordered traffic rotates in runs
    /// ([`TCP_ROTATE_EVERY`]). Computing it
    /// before encryption matters: the AEAD salt makes every ciphertext look
    /// unrelated, so classifying the ciphertext would hash away the very
    /// 5-tuple this depends on.
    pub async fn send_to_hint(
        &self,
        wire: &[u8],
        peers: &[SocketAddr],
        preferred: SocketAddr,
        hint: Option<FlowHint>,
    ) -> std::io::Result<()> {
        match self {
            Transport::Udp { socket } => socket.send_to(wire, &preferred).await.map(|_| ()),
            Transport::TcpServer(hub) => hub.queue(wire, peers, preferred, hint).await,
            Transport::TcpClient(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a TCP client addresses one server; use send_hint",
            )),
        }
    }

    /// Send a **pooled** datagram to one of `peers`. The data-plane hot path:
    /// no allocation and no copy on either TCP end (the `Buf` is moved all the
    /// way to `append_frame`), one `Vec` allocation on the UDP carrier.
    pub async fn send_buf_to_hint(
        &self,
        wire: Buf,
        peers: &[SocketAddr],
        preferred: SocketAddr,
        hint: Option<FlowHint>,
    ) -> std::io::Result<()> {
        match self {
            Transport::Udp { socket } => socket.send_to(&wire[..], &preferred).await.map(|_| ()),
            Transport::TcpServer(hub) => hub.queue_buf(wire, peers, preferred, hint).await,
            Transport::TcpClient(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a TCP client addresses one server; use send_buf_hint",
            )),
        }
    }

    /// Non-blocking counterpart of [`Transport::send_buf_to_hint`] for the
    /// server's relay processor. On `WouldBlock` the caller retains the
    /// plaintext packet and retries next round, so a full bulk queue cannot
    /// hold up the ACK/ICMP frames behind it in the processor's local queue.
    pub async fn try_send_buf_to_hint(
        &self,
        wire: Buf,
        peers: &[SocketAddr],
        preferred: SocketAddr,
        hint: Option<FlowHint>,
    ) -> std::io::Result<()> {
        match self {
            Transport::Udp { socket } => socket.send_to(&wire[..], &preferred).await.map(|_| ()),
            Transport::TcpServer(hub) => {
                hub.try_queue_buf(wire, peers, preferred, hint).await
            }
            Transport::TcpClient(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a TCP client addresses one server; use try_send_buf_hint",
            )),
        }
    }

    /// Non-blocking counterpart of [`Transport::send_buf_hint`] for the
    /// client's relay processor. Same `WouldBlock` / `BrokenPipe` contract.
    pub async fn try_send_buf_hint(&self, wire: Buf, hint: FlowHint) -> std::io::Result<()> {
        match self {
            Transport::Udp { socket } => socket.send(&wire[..]).await.map(|_| ()),
            Transport::TcpClient(client) => client.try_send_hint_buf(wire, hint).await,
            Transport::TcpServer(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a TCP server must address a specific peer; use try_send_buf_to_hint",
            )),
        }
    }

    /// Send a **pooled** datagram on the subflow chosen for `hint`.
    pub async fn send_buf_hint(&self, wire: Buf, hint: FlowHint) -> std::io::Result<()> {
        match self {
            Transport::Udp { socket } => socket.send(&wire[..]).await.map(|_| ()),
            Transport::TcpClient(client) => client.send_hint_buf(wire, hint).await,
            Transport::TcpServer(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a TCP server must address a specific peer; use send_buf_to_hint",
            )),
        }
    }

    /// Send `wire` on the subflow chosen for the *plaintext* classified by
    /// `hint` (TCP client), or on the connected socket (UDP).
    pub async fn send_hint(&self, wire: &[u8], hint: FlowHint) -> std::io::Result<()> {
        match self {
            Transport::Udp { socket } => socket.send(wire).await.map(|_| ()),
            Transport::TcpClient(client) => client.send_hint(wire, hint).await,
            Transport::TcpServer(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a TCP server must address a specific peer; use send_to_hint",
            )),
        }
    }

    /// Send `wire` on the subflow pinned for `flow`, assuming ordered traffic.
    ///
    /// Convenience wrapper for control traffic, which is rare, tiny, and
    /// always wants a stable path rather than the fastest one.
    pub async fn send_on(&self, wire: &[u8], flow: u32) -> std::io::Result<()> {
        self.send_hint(
            wire,
            FlowHint {
                hash: flow,
                ordered: true,
            },
        )
        .await
    }

    /// Send `wire` to this transport's peer (client-side convenience).
    pub async fn send(&self, wire: &[u8]) -> std::io::Result<()> {
        self.send_on(wire, 0).await
    }

    /// Fan `wire` out to every subflow (keepalives must keep all of them warm).
    ///
    /// On UDP and on the server this is just a normal send.
    pub async fn send_all(&self, wire: &[u8]) -> std::io::Result<()> {
        match self {
            Transport::Udp { socket } => socket.send(wire).await.map(|_| ()),
            Transport::TcpClient(client) => client.send_all(wire).await,
            Transport::TcpServer(hub) => {
                // Best effort: the server has no "all peers" notion here.
                let _ = hub;
                Ok(())
            }
        }
    }

    /// Tear down `peer`'s connection immediately, emitting a TCP RST.
    ///
    /// The server calls this on a frame that is not valid ShadowVPN traffic;
    /// see [`TcpHub::force_reset`]. A no-op on the carriers where there is no
    /// connection to reset (UDP) or nothing to reset (the client has one
    /// server, and its supervisor will reconnect on its own).
    pub async fn force_reset(&self, peer: &SocketAddr) {
        match self {
            Transport::TcpServer(hub) => hub.force_reset(peer).await,
            _ => debug!("force-reset requested for {peer} but this carrier has no per-peer connection"),
        }
    }

    /// Number of parallel subflows (1 for UDP and for the server side).
    pub fn subflows(&self) -> usize {
        match self {
            Transport::TcpClient(client) => client.subflows,
            _ => 1,
        }
    }

    /// The local address of this end of the carrier, when it has one.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Transport::Udp { socket } => socket.local_addr(),
            Transport::TcpClient(client) => client.local.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "tcp client has no local address yet",
                )
            }),
            Transport::TcpServer(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a tcp hub has no single local address",
            )),
        }
    }

    /// Whether this carrier is TCP (used for logs and for sizing buffers).
    pub fn is_tcp(&self) -> bool {
        !matches!(self, Transport::Udp { .. })
    }

    /// A short carrier name for log lines (`"udp"` / `"tcp"`).
    pub fn name(&self) -> &'static str {
        if self.is_tcp() {
            "tcp"
        } else {
            "udp"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Generous bound: these tests are about framing, not plausibility.
    const TEST_PLAUSIBLE: usize = 4096;

    /// A `0` divisor must mean "never rotate", not "rotate every packet" —
    /// the latter would divide by zero.
    #[test]
    fn rotation_epoch_zero_never_rotates() {
        assert_eq!(TCP_ROTATE_EVERY, 0, "legacy alias stays pinned");
        assert_eq!(rotation_epoch(0, 0), 0);
        assert_eq!(rotation_epoch(12345, 0), 0);
    }

    /// Regression: with the default rotation settings an *ordered* (inner TCP)
    /// flow must actually use every subflow over a long transfer. It used to be
    /// pinned forever (`DEFAULT_ORDERED_ROTATE == 0`), which made `subflows>1`
    /// a no-op for TCP-in-TCP — the reason configuring 2 subflows could end up
    /// slower than 1 (all streams stacked on one window, plus the accept path
    /// serialising every new connection).
    #[test]
    fn ordered_flow_uses_every_subflow_across_runs() {
        let n = 4usize;
        let mut seen = std::collections::HashSet::new();
        let table = SpinTable::new();
        for pkt in 0u32..4096 {
            let epoch = rotation_epoch(pkt, DEFAULT_ORDERED_ROTATE);
            let backlogs = vec![0usize; n];
            let idx = table.binding_or_compute(0xABC, epoch, || {
                pick_subflow(&backlogs, 0xABC, epoch, true)
            });
            seen.insert(idx);
        }
        assert_eq!(
            seen.len(),
            n,
            "ordered flow must walk all {n} subflows across runs, reached {seen:?}"
        );
    }

    /// A single run must stay on ONE subflow: that is what keeps the byte
    /// stream in order (no spurious retransmits) while still aggregating.
    #[test]
    fn ordered_flow_holds_one_subflow_within_a_run() {
        let n = 4usize;
        let backlogs = vec![0usize; n];
        const RUN: u32 = DEFAULT_ORDERED_ROTATE;
        let epoch = rotation_epoch(123_456, RUN);
        let first = pick_subflow(&backlogs, 0x55, epoch, true);
        for delta in 0..RUN {
            let e = rotation_epoch(123_456_u32.wrapping_add(delta), RUN);
            assert_eq!(
                pick_subflow(&backlogs, 0x55, e, true),
                first,
                "same run must resolve to the same subflow (delta {delta})"
            );
        }
    }

    /// `rotate == 0` must remain strict pinning: zero reordering, the flow only
    /// leaves a dead subflow. This is the documented opt-out.
    #[test]
    fn ordered_flow_pinned_when_rotation_disabled() {
        let n = 4usize;
        let mut backlogs = vec![0usize; n];
        let pinned = pick_subflow(&backlogs, 0x77, 0, true);
        for _ in 0..200 {
            assert_eq!(pick_subflow(&backlogs, 0x77, 0, true), pinned);
        }
        backlogs[pinned] = usize::MAX;
        assert_ne!(pick_subflow(&backlogs, 0x77, 0, true), pinned);
    }

    /// Inner TCP rotates in long runs (it cannot tolerate frequent
    /// reordering); QUIC/video uses shorter runs. `every == 0` still means
    /// "never rotate" for opting out.
    #[test]
    fn rotation_epoch_defaults() {
        assert_eq!(DEFAULT_ORDERED_ROTATE, 256);
        // QUIC/video defaults to zero reordering; long runs are opt-in.
        assert_eq!(DEFAULT_UNORDERED_ROTATE, 0);
        assert_eq!(RECOMMENDED_UNORDERED_ROTATE, 64);
        assert_eq!(rotation_epoch(0, DEFAULT_ORDERED_ROTATE), 0);
        assert_eq!(rotation_epoch(255, DEFAULT_ORDERED_ROTATE), 0);
        assert_eq!(rotation_epoch(256, DEFAULT_ORDERED_ROTATE), 1);
        assert_eq!(rotation_epoch(10_000, DEFAULT_ORDERED_ROTATE), 39);
        // `every == 0` is "never rotate", not "rotate every packet".
        assert_eq!(rotation_epoch(0, DEFAULT_UNORDERED_ROTATE), 0);
        assert_eq!(rotation_epoch(12345, DEFAULT_UNORDERED_ROTATE), 0);
        // A whole 64-packet run shares one epoch when rotation is enabled.
        assert_eq!(rotation_epoch(0, RECOMMENDED_UNORDERED_ROTATE), 0);
        assert_eq!(rotation_epoch(63, RECOMMENDED_UNORDERED_ROTATE), 0);
        assert_eq!(rotation_epoch(64, RECOMMENDED_UNORDERED_ROTATE), 1);
        assert_eq!(rotation_epoch(128, RECOMMENDED_UNORDERED_ROTATE), 2);
    }

    /// An ordered flow changes subflow only when its epoch changes: several
    /// packets in a row land on the same one.
    #[test]
    fn ordered_flow_holds_a_run() {
        const EVERY: u32 = 64;
        let backlogs = [0usize, 0, 0, 0];
        let first = pick_subflow(&backlogs, 0x1234, rotation_epoch(0, EVERY), true);
        for c in 1..EVERY {
            assert_eq!(
                pick_subflow(&backlogs, 0x1234, rotation_epoch(c, EVERY), true),
                first,
                "run broke at packet {c}"
            );
        }
        // The next epoch is allowed to move (it need not, but it must not be
        // pinned for ever).
        let _ = pick_subflow(&backlogs, 0x1234, rotation_epoch(EVERY, EVERY), true);
    }

    /// Two different flows must not share a rotation counter: if they did, the
    /// combined traffic would advance the counter once per packet across both
    /// flows and each would rotate far more often than configured — which is
    /// the reordering that collapses inner TCP's window.
    #[test]
    fn spin_table_is_per_flow() {
        let t = SpinTable::new();
        for _ in 0..10 {
            t.next(0xaaaa);
        }
        // A different flow starts from zero, unaffected by the first one.
        assert_eq!(t.next(0xbbbb), 1);
        assert_eq!(t.next(0xbbbb), 2);
    }

    /// **Core regression for "QUIC video collapses to ~5 Mbit/s / 0 and only
    /// recovers after closing the tab".** Two flows landing in the SAME shard
    /// must not share a counter or a cached binding. The old `hash % 64` array
    /// shared both, so a browser's several HTTP/3 connections (same IP, nearby
    /// ports, weak FNV low bits) continuously wiped each other's decisions.
    #[test]
    fn colliding_shard_flows_keep_independent_state() {
        let t = SpinTable::new();
        let a = 0xaaaa_u32;
        // Find a different hash that maps to the same shard.
        let b = (1..4096u32)
            .map(|d| a.wrapping_add(d))
            .find(|h| shard_index(*h) == shard_index(a))
            .unwrap();
        assert_ne!(a, b);
        assert_eq!(shard_index(a), shard_index(b));

        // Independent counters.
        for _ in 0..10 {
            t.next(a);
        }
        assert_eq!(t.next(b), 1, "counter leaked across a shard collision");
        assert_eq!(t.next(b), 2);

        // Independent bindings at the same epoch.
        let epoch = 5;
        assert_eq!(t.binding_or_compute(a, epoch, || 0), 0);
        assert_eq!(t.binding_or_compute(b, epoch, || 3), 3);
        // Neither flow's binding was wiped by the other.
        assert_eq!(t.binding_or_compute(a, epoch, || 1), 0);
        assert_eq!(t.binding_or_compute(b, epoch, || 1), 3);
    }

    /// Several workers send one connection concurrently. The check-reset-decide
    /// sequence must be atomic, or one packet clears the binding another just
    /// installed and the run breaks in the middle (reordering mid-segment).
    #[test]
    fn binding_is_atomic_under_concurrent_packets() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        use std::sync::Barrier;
        const THREADS: usize = 8;
        const PACKETS: usize = 64;
        let t = std::sync::Arc::new(SpinTable::new());
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let barrier = std::sync::Arc::new(Barrier::new(THREADS));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let (t, calls, barrier) = (
                std::sync::Arc::clone(&t),
                std::sync::Arc::clone(&calls),
                std::sync::Arc::clone(&barrier),
            );
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..PACKETS {
                    let idx = t.binding_or_compute(0x1234, 7, || {
                        calls.fetch_add(1, AtomicOrdering::Relaxed);
                        2
                    });
                    assert_eq!(idx, 2, "binding broke inside one epoch");
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            calls.load(AtomicOrdering::Relaxed),
            1,
            "compute ran more than once for one epoch"
        );
    }

    /// One decision per rotation epoch, no matter how many packets ask.
    #[test]
    fn spin_table_binding_is_decided_once_per_epoch() {
        use std::cell::Cell;
        let t = SpinTable::new();
        let calls = Cell::new(0usize);
        let epoch = rotation_epoch(0, DEFAULT_UNORDERED_ROTATE);

        for _ in 0..64 {
            let idx = t.binding_or_compute(0x1234, epoch, || {
                calls.set(calls.get() + 1);
                2
            });
            assert_eq!(idx, 2, "binding changed inside one epoch");
        }
        assert_eq!(calls.get(), 1, "recomputed the choice per packet");

        // A new epoch re-decides once, then holds again.
        let next_epoch = epoch.wrapping_add(1);
        for _ in 0..64 {
            assert_eq!(t.binding_or_compute(0x1234, next_epoch, || {
                calls.set(calls.get() + 1);
                1
            }), 1);
        }
        assert_eq!(calls.get(), 2);
    }

    /// Core regression for the "collapse to ~20 Mbit/s until the tab is
    /// closed" symptom. Queue depth flaps above/below the spill threshold on
    /// every packet at high rate; if that drives the choice per packet, one
    /// QUIC flow hops between subflows continuously, which its loss detector
    /// reads as sustained loss. With epoch binding the whole run is one
    /// subflow, so the flow is strictly ordered and cwnd can recover.
    #[test]
    fn binding_survives_backlog_flapping_within_a_run() {
        let t = SpinTable::new();
        let hash = 0x9e37_79b9;
        let epoch = 1; // rotation explicitly on: a run mid-transfer
        let mut chosen = Vec::new();
        for pkt in 0..RECOMMENDED_UNORDERED_ROTATE {
            // Alternate between "target congested" and "another one is", so
            // a per-packet `min_by_key` would return a different index each
            // time.
            let backlogs: Vec<usize> = if pkt % 2 == 0 {
                vec![UNORDERED_SPILL_BACKLOG + 1, 0, 3, 0]
            } else {
                vec![0, UNORDERED_SPILL_BACKLOG + 1, 1, 0]
            };
            chosen.push(t.binding_or_compute(hash, epoch, || {
                pick_subflow(&backlogs, hash, epoch, false)
            }));
        }
        assert!(
            chosen.windows(2).all(|w| w[0] == w[1]),
            "flow hopped between subflows inside one run: {chosen:?}"
        );
    }

    /// A dead subflow forces exactly one re-decision, and the replacement is
    /// held for the rest of the epoch instead of flapping while it reconnects.
    #[test]
    fn rebind_holds_after_a_subflow_dies() {
        let t = SpinTable::new();
        let hash = 7;
        let epoch = 3;
        assert_eq!(t.binding_or_compute(hash, epoch, || 2), 2);
        t.rebind(hash, epoch, 0);
        for _ in 0..32 {
            assert_eq!(t.binding_or_compute(hash, epoch, || 3), 0);
        }
        // New epoch starts fresh.
        assert_eq!(t.binding_or_compute(hash, 4, || 1), 1);
    }

    /// The server's learned peer list is historical; only endpoints with a
    /// live writer may participate, or `flow % n` drifts and packets land in
    /// dead slots.
    #[test]
    fn live_peers_drops_dead_endpoints() {
        let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
        let b: SocketAddr = "203.0.113.2:2".parse().unwrap();
        let c: SocketAddr = "203.0.113.3:3".parse().unwrap();
        let peers = vec![a, b, c];
        let alive = [a, c];
        let live = live_peers(&peers, |p| alive.contains(p));
        assert_eq!(live, vec![a, c]);
        assert!(live_peers(&peers, |_| false).is_empty());
    }

    /// **Core regression for "occasional 2 Mbit/s / zero after a wobble"**:
    /// the live set must be canonically ordered, so that a cached subflow
    /// index keeps pointing at the same endpoint regardless of the order in
    /// which `Learned` happened to learn / unlearn peers.
    #[test]
    fn live_peers_order_is_canonical_and_stable() {
        let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
        let b: SocketAddr = "203.0.113.2:2".parse().unwrap();
        let c: SocketAddr = "203.0.113.3:3".parse().unwrap();
        // Learning order (b learned first, then a, then c) must not matter.
        let first = live_peers(&[b, a, c], |_| true);
        let reordered = live_peers(&[c, b, a], |_| true);
        assert_eq!(first, vec![a, b, c]);
        assert_eq!(first, reordered, "index changed with learn order");

        // A reconnect that replaces one endpoint while the *length* stays the
        // same must still be visible to the cache key.
        let before = live_peers(&[a, b, c], |p| *p != b);
        let after = live_peers(&[a, b, c], |p| *p != c);
        assert_eq!(before.len(), after.len());
        assert_ne!(live_fingerprint(&before), live_fingerprint(&after));
        assert_eq!(live_fingerprint(&[a, b]), live_fingerprint(&[b, a]));
    }

    /// Cached bindings are keyed by a fingerprint of the live set, so a
    /// reconnect forces one fresh decision instead of leaving a stale index
    /// pointing at a different peer mid-flow.
    #[test]
    fn live_set_change_invalidates_cached_binding() {
        let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
        let b: SocketAddr = "203.0.113.2:2".parse().unwrap();
        let c: SocketAddr = "203.0.113.3:3".parse().unwrap();
        let t = SpinTable::new();
        let hash = 0x9e37_79b9;
        let run = 0u32;
        let key = |live: &[SocketAddr]| run ^ live_fingerprint(live).wrapping_mul(0x9e37_79b9);

        let live1 = live_peers(&[a, b], |_| true);
        let idx1 = t.binding_or_compute(hash, key(&live1), || 1);
        // Same flow, same run, same set: decision is reused.
        assert_eq!(t.binding_or_compute(hash, key(&live1), || 0), idx1);

        // One endpoint dies and another appears (length unchanged — the old
        // len()-based key would NOT have noticed).
        let live2 = live_peers(&[a, b, c], |p| *p != b);
        assert_eq!(live1.len(), live2.len());
        assert_ne!(key(&live1), key(&live2));
        assert_eq!(t.binding_or_compute(hash, key(&live2), || 0), 0);
    }

    /// When rotation is explicitly enabled, an unordered flow abandons a
    /// *stalled* subflow rather than sitting out a whole RTT. But with the
    /// default pinning (`spin == 0`) it must NOT — any migration reorders the
    /// datagrams already queued on the old subflow.
    #[test]
    fn unordered_flow_spills_only_when_rotation_is_on() {
        let backlogs = [0usize, 0, UNORDERED_SPILL_BACKLOG + 1, 0];
        // (hash ^ spin) % 4 == 2, i.e. the stalled index is the target.
        let idx = pick_subflow(&backlogs, 3, 1, false);
        assert_ne!(idx, 2, "fed the stalled subflow while rotating");
        let pinned = pick_subflow(&backlogs, 2, 0, false);
        assert_eq!(pinned, 2, "pinned flow must not migrate on queueing");
    }

    /// Opt-in run-based scattering: a QUIC flow must hold ONE
    /// subflow for a whole 64-packet run (so one worker writes it in order),
    /// then walk every subflow across runs (so all N windows add up). A
    /// 4-packet run reordered continuously; a permanently pinned flow used
    /// only one connection.
    #[test]
    fn unordered_flow_rotates_in_long_in_order_runs() {
        let backlogs = [0usize, 0, 0, 0];
        let hash = 0x9e37_79b9;
        let first = pick_subflow(&backlogs, hash, rotation_epoch(0, RECOMMENDED_UNORDERED_ROTATE), false);
        // Every packet inside one run stays on the same subflow.
        for counter in 0..RECOMMENDED_UNORDERED_ROTATE {
            let spin = rotation_epoch(counter, RECOMMENDED_UNORDERED_ROTATE);
            assert_eq!(spin, 0);
            assert_eq!(
                pick_subflow(&backlogs, hash, spin, false),
                first,
                "flow moved at packet {counter} inside a run"
            );
        }
        // Across runs it visits every subflow.
        let mut seen = std::collections::HashSet::new();
        for run in 0..8u32 {
            let spin = rotation_epoch(run * RECOMMENDED_UNORDERED_ROTATE, RECOMMENDED_UNORDERED_ROTATE);
            seen.insert(pick_subflow(&backlogs, hash, spin, false));
        }
        assert_eq!(seen.len(), backlogs.len(), "flow did not aggregate all subflows");
        // Different flows still spread, so subflows are not wasted.
        let mut spread = std::collections::HashSet::new();
        for h in 0..64u32 {
            spread.insert(pick_subflow(&backlogs, h.wrapping_mul(0x0100_0193), 0, false));
        }
        assert_eq!(spread.len(), backlogs.len(), "flows did not spread by hash");
    }

    /// Strict pinning must still be available for paths where a single
    /// subflow's `window / RTT` already exceeds the target.
    #[test]
    fn unordered_flow_can_be_pinned_explicitly() {
        let backlogs = [0usize, 0, 0, 0];
        let hash = 0x9e37_79b9;
        let first = pick_subflow(&backlogs, hash, 0, false);
        for counter in [0u32, 1, 64, 1000, u32::MAX / 2] {
            assert_eq!(
                pick_subflow(&backlogs, hash, rotation_epoch(counter, 0), false),
                first
            );
        }
    }

    /// **Core regression for "QUIC video occasionally drops to 5 Mbit/s / 0
    /// while an inner TCP stream to the same origin stays smooth"**:
    /// forward and reverse packets of one connection must hash identically.
    /// With a directional hash, QUIC ACKs were treated as a different flow and
    /// could be held behind a different subflow's retransmission; QUIC then
    /// declared delivered packets lost, collapsed cwnd and backed off its PTO.
    #[test]
    fn classify_is_direction_independent() {
        // IPv4 / UDP, client 10.0.0.2:40000 -> 198.51.100.7:443
        let mut fwd = vec![0x45u8, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0];
        fwd.extend_from_slice(&[10, 0, 0, 2]);
        fwd.extend_from_slice(&[198, 51, 100, 7]);
        fwd.extend_from_slice(&[0x9c, 0x40, 0x01, 0xbb]); // 40000, 443
        fwd.resize(40, 0);
        // Reverse direction: addresses and ports swapped.
        let mut rev = vec![0x45u8, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0];
        rev.extend_from_slice(&[198, 51, 100, 7]);
        rev.extend_from_slice(&[10, 0, 0, 2]);
        rev.extend_from_slice(&[0x01, 0xbb, 0x9c, 0x40]);
        rev.resize(40, 0);

        let a = classify(&fwd);
        let b = classify(&rev);
        assert_eq!(a.hash, b.hash, "ACKs and data must share a subflow choice");
        assert_eq!(a.ordered, b.ordered);
        assert!(!a.ordered);

        // Canonicalising must NOT merge genuinely different connections.
        let mut other = fwd.clone();
        other[20..22].copy_from_slice(&[0x9c, 0x41]); // port 40001
        assert_ne!(classify(&other).hash, a.hash);
    }

    /// With the default pinning, a QUIC flow stays on ONE subflow even while
    /// local queue depths flap around the spill threshold every packet. That
    /// is exactly what the inner-TCP path does, and it is why TCP-in-TCP stays
    /// smooth while UDP-in-TCP used to collapse.
    #[test]
    fn pinned_unordered_flow_never_migrates_on_backlog_flapping() {
        let hash = 0x9e37_79b9;
        let spin = rotation_epoch(0, DEFAULT_UNORDERED_ROTATE);
        assert_eq!(spin, 0);
        let first = pick_subflow(&[0usize; 4], hash, spin, false);
        for pkt in 0..512u32 {
            let backlogs: Vec<usize> = if pkt % 2 == 0 {
                vec![UNORDERED_SPILL_BACKLOG + 1, 0, 3, 0]
            } else {
                vec![0, UNORDERED_SPILL_BACKLOG + 1, 1, 0]
            };
            assert_eq!(
                pick_subflow(&backlogs, hash, spin, false),
                first,
                "QUIC flow migrated at packet {pkt} (would reorder the stream)"
            );
        }
    }

    /// Operators can still opt into run-based scattering on paths where a
    /// stall is more damaging than reordering.
    #[test]
    fn explicit_unordered_rotation_still_scatters() {
        const EVERY: u32 = 4;
        let backlogs = [0usize, 0, 0, 0];
        let hash = 0x1234_5678;
        let a = pick_subflow(&backlogs, hash, rotation_epoch(0, EVERY), false);
        let b = pick_subflow(&backlogs, hash, rotation_epoch(EVERY, EVERY), false);
        assert_ne!(a, b, "explicit rotation should move the flow at a run boundary");
    }

    /// An ordered flow abandons a backed-up subflow rather than queueing.
    #[test]
    fn ordered_flow_spills_when_backed_up() {
        let backlogs = [0usize, 0, ORDERED_SPILL_BACKLOG + 1, 0];
        // (hash ^ spin) % 4 == 2, the congested index, with rotation on.
        let idx = pick_subflow(&backlogs, 3, 1, true);
        assert_ne!(idx, 2, "stayed on the congested subflow");
    }

    /// `TcpOptions` with just the reconnect policy filled in.
    fn opts_with_reconnect(interval: u64, max: u32) -> TcpOptions {
        TcpOptions {
            buf_len: 4096,
            validator: None,
            plausible: TEST_PLAUSIBLE,
            padding: 0,
            window: 4 * 1024 * 1024,
            rotate_ordered: DEFAULT_ORDERED_ROTATE,
            rotate_unordered: DEFAULT_UNORDERED_ROTATE,
            reconnect_interval: interval,
            reconnect_max: max,
        }
    }

    /// Unset interval falls back to the default; unset cap means unlimited.
    #[test]
    fn reconnect_policy_defaults() {
        let (delay, cap) = reconnect_policy(&opts_with_reconnect(0, 0));
        assert_eq!(delay, DEFAULT_RECONNECT_INTERVAL);
        assert_eq!(cap, 0);
    }

    /// A configured interval is seconds, and a configured cap is honoured.
    #[test]
    fn reconnect_policy_configured() {
        let (delay, cap) = reconnect_policy(&opts_with_reconnect(30, 7));
        assert_eq!(delay, Duration::from_secs(30));
        assert_eq!(cap, 7);
    }

    /// Run the async reader on a one-shot runtime so the sync tests can await.
    fn read_all(wire: &[u8], padded: bool) -> Vec<Vec<u8>> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut r = FrameReader::new(wire, TEST_PLAUSIBLE, padded);
            let mut out = vec![0u8; 4096];
            let mut frames = Vec::new();
            loop {
                match r.next_frame(&mut out, None).await.unwrap() {
                    NextFrame::Frame(n) => frames.push(out[..n].to_vec()),
                    NextFrame::Eof | NextFrame::Stalled => break,
                    NextFrame::Implausible(len) => {
                        panic!("unexpected implausible frame of {len} bytes")
                    }
                }
            }
            frames
        })
    }

    #[test]
    fn unpadded_round_trip() {
        let mut wire = Vec::new();
        assert!(append_frame(&mut wire, b"hello", 0));
        // Layout with padding off: [u16 len][payload].
        assert_eq!(&wire[..TCP_LEN_PREFIX], &5u16.to_be_bytes());
        assert_eq!(wire.len(), TCP_LEN_PREFIX + 5);
        assert_eq!(read_all(&wire, false), vec![b"hello".to_vec()]);
    }

    #[test]
    fn padded_round_trip() {
        let mut wire = Vec::new();
        assert!(append_frame(&mut wire, b"hello", 64));
        // Layout with padding on: [u16 len][u8 pad_len][payload][pad].
        assert_eq!(&wire[..TCP_LEN_PREFIX], &5u16.to_be_bytes());
        let declared = wire[TCP_LEN_PREFIX] as usize;
        assert_eq!(wire.len(), TCP_LEN_PREFIX + TCP_PAD_LEN + 5 + declared);
        assert!(declared <= 64);
        assert_eq!(read_all(&wire, true), vec![b"hello".to_vec()]);
    }

    #[test]
    fn padding_is_skipped_and_payloads_survive() {
        // Several frames back to back: padding must be skipped each time, and
        // must never leak into the next payload even if its bytes look like a
        // length prefix.
        let mut wire = Vec::new();
        for payload in [b"a".as_slice(), b"bb".as_slice(), b"ccc".as_slice()] {
            assert!(append_frame(&mut wire, payload, 200));
        }
        assert_eq!(
            read_all(&wire, true),
            vec![b"a".to_vec(), b"bb".to_vec(), b"ccc".to_vec()]
        );
    }

    #[test]
    fn padding_length_varies() {
        // A fixed length would defeat the purpose of obscuring frame sizes.
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let mut wire = Vec::new();
            assert!(append_frame(&mut wire, b"x", 64));
            seen.insert(wire[TCP_LEN_PREFIX]);
        }
        assert!(seen.len() > 1, "padding length never varied: {seen:?}");
    }

    #[test]
    fn padding_respects_the_u8_bound() {
        // The pad length field is a single u8, so a larger request is clamped
        // rather than silently truncating the written length.
        for _ in 0..200 {
            let mut wire = Vec::new();
            assert!(append_frame(&mut wire, b"x", 1000));
            let declared = wire[TCP_LEN_PREFIX] as usize;
            assert!(declared <= MAX_PADDING, "pad_len {declared} exceeds the u8 field");
        }
    }

    #[test]
    fn empty_and_oversized_payloads_are_rejected() {
        let mut wire = Vec::new();
        assert!(!append_frame(&mut wire, b"", 0));
        assert!(wire.is_empty(), "nothing should be written");

        let big = vec![0u8; MAX_TCP_FRAME + 1];
        assert!(!append_frame(&mut wire, &big, 0));
        assert!(wire.is_empty(), "nothing should be written");
    }

    #[test]
    fn truncated_stream_yields_no_frame() {
        // A peer that declares padding but stops mid-frame must not produce a
        // bogus frame from the bytes it did send.
        let mut wire = Vec::new();
        assert!(append_frame(&mut wire, b"payload", 32));
        let truncated = &wire[..wire.len() - 1];
        assert_eq!(read_all(truncated, true), Vec::<Vec<u8>>::new());
    }

    /// The immediate-ACK allowance must be renewed on *every* inbound read,
    /// not just once at connection setup. Drive `SharedRead` over several
    /// separate reads and make sure the renewal (a `setsockopt` on Linux)
    /// neither panics nor disturbs the byte stream.
    #[tokio::test]
    async fn shared_read_renews_quickack_without_disturbing_the_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let client = TcpStream::connect(addr).await.expect("connect");
        let (server, _) = listener.accept().await.expect("accept");
        let mut peer = client;

        let mut reader = SharedRead(Arc::new(server));
        for round in 0..4u8 {
            // Sparse, single-segment inbound data: exactly the shape that
            // used to pay a ~165 ms delayed-ACK timeout.
            let payload = [b'a' + round; 32];
            peer.write_all(&payload).await.expect("write");
            let mut got = [0u8; 32];
            reader.read_exact(&mut got).await.expect("read_exact");
            assert_eq!(got, payload, "read {round} was disturbed");
        }
    }

    /// A refused `setsockopt` is advisory and must never take the carrier down.
    #[cfg(target_os = "linux")]
    #[test]
    fn quickack_refresh_is_advisory() {
        // Closed descriptor: the kernel refuses the option, and the function
        // must only log at debug level.
        crate::net::refresh_tcp_quickack(-1);
    }

    /// A QUIC ACK enqueued **after** a full bulk backlog must go out before
    /// that backlog, while the bulk frames keep their exact order. Both
    /// properties matter: priority without stability is just reordering, which
    /// QUIC reads as loss. This exercises `Outbound::send` too — the previous
    /// "partition inside the writer" fix could not pass it, because a single
    /// FIFO channel had already put the ACK behind the bulk frames.
    #[tokio::test]
    async fn high_priority_queue_beats_a_full_bulk_backlog() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mut peer = TcpStream::connect(listener.local_addr().expect("addr"))
            .await
            .expect("connect");
        let (server, _) = listener.accept().await.expect("accept");

        let (out, hi_rx, lo_rx) = Outbound::new_pair();
        let pool = BufPool::new(2048, 64, 128);
        let make = |n: usize, fill: u8| {
            let mut b = pool.take();
            b.as_mut_slice()[..n].fill(fill);
            b.set_len(n);
            b
        };
        // Fill the LOW channel first, then enqueue the ACK on HIGH. With one
        // FIFO channel this ACK would be frame #13; with `Outbound::send`
        // it must be frame #1.
        let mut expected_bulk = Vec::new();
        for i in 0..12u8 {
            let fill = 0xa0 + i;
            expected_bulk.push(fill);
            assert!(out.send(make(1200, fill)).await.is_ok(), "send bulk");
        }
        assert!(out.send(make(40, 0x55)).await.is_ok(), "send ack");
        drop(out);

        let abort = Arc::new(Notify::new());
        let handle = tokio::spawn(tcp_write_loop(
            SharedWrite(Arc::new(server)),
            hi_rx,
            lo_rx,
            abort.clone(),
            0,
        ));
        handle.await.expect("writer finished");

        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.expect("read wire");
        // Framing with padding off is simply [u16 len][payload].
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut i = 0;
        while i + TCP_LEN_PREFIX <= wire.len() {
            let n = u16::from_be_bytes([wire[i], wire[i + 1]]) as usize;
            i += TCP_LEN_PREFIX;
            assert!(i + n <= wire.len(), "truncated frame");
            frames.push(wire[i..i + n].to_vec());
            i += n;
        }
        assert_eq!(i, wire.len(), "trailing bytes");
        assert_eq!(frames.len(), 13, "every frame must reach the wire");
        assert_eq!(frames[0], vec![0x55; 40], "ACK did not jump the queue");
        for (k, frame) in frames[1..].iter().enumerate() {
            assert_eq!(*frame, vec![expected_bulk[k]; 1200], "bulk {k} moved");
        }
    }

    /// `Outbound::send` must classify by size: ACK/ICMP/control on `hi`,
    /// full-size tunnel datagrams on `lo`, and `backlog()` must only see `lo`.
    #[test]
    fn outbound_classifies_and_counts_only_bulk_backlog() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let (out, mut hi_rx, mut lo_rx) = Outbound::new_pair();
            let pool = BufPool::new(2048, 32, 64);
            let make = |n: usize| {
                let mut b = pool.take();
                b.as_mut_slice()[..n].fill(0xab);
                b.set_len(n);
                b
            };
            assert_eq!(out.backlog(), 0);
            assert!(out.send(make(40)).await.is_ok(), "ack");
            assert_eq!(out.backlog(), 0, "hi frames are not bulk backlog");
            assert!(out.send(make(1200)).await.is_ok(), "bulk");
            assert_eq!(out.backlog(), 1);
            assert_eq!(hi_rx.recv().await.expect("hi").len(), 40);
            assert_eq!(lo_rx.recv().await.expect("lo").len(), 1200);
            assert_eq!(out.backlog(), 0);
        });
    }

    /// The decisive regression: when the bulk channel is completely full,
    /// `try_send` must report `WouldBlock` for bulk frames **and still accept
    /// an ACK**. The relay processors use this to keep ACK/ICMP frames moving
    /// while deferring bulk frames; if a full `lo` blocked `hi` too, the RTT
    /// ladder would come straight back.
    #[tokio::test]
    async fn full_bulk_channel_still_accepts_high_priority_frames() {
        let (out, _hi_rx, _lo_rx) = Outbound::new_pair();
        let pool = BufPool::new(2048, TCP_CHANNEL_DEPTH + 8, TCP_CHANNEL_DEPTH + 8);
        let make = |n: usize, fill: u8| {
            let mut b = pool.take();
            b.as_mut_slice()[..n].fill(fill);
            b.set_len(n);
            b
        };
        for _ in 0..TCP_CHANNEL_DEPTH {
            assert!(out.try_send(make(1200, 0xa5)).is_ok(), "filling lo");
        }
        assert_eq!(out.backlog(), TCP_CHANNEL_DEPTH);
        let err = out.try_send(make(1200, 0xa5)).expect_err("lo must be full");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        // ACK / ICMP must still get through on the independent `hi` channel.
        assert!(out.try_send(make(40, 0x55)).is_ok(), "hi blocked by full lo");
        assert_eq!(out.backlog(), TCP_CHANNEL_DEPTH, "hi is not bulk backlog");
    }

    /// Backpressure retries must be far below one carrier RTT (~165 ms), or
    /// the retry loop itself becomes the next RTT-scale stall.
    #[test]
    fn backpressure_retry_is_sub_rtt() {
        assert!(crate::batch::BATCH_RETRY_DELAY < Duration::from_millis(10));
        assert!(!crate::batch::BATCH_RETRY_DELAY.is_zero());
    }

    /// The small/large split must be unambiguous at the tunnel MTU: even with
    /// maximum padding a QUIC ACK or ICMP reply stays under the threshold,
    /// while a full inner datagram is far above it.
    #[test]
    fn small_frame_threshold_separates_ack_from_data() {
        // Worst-case small frame: a 98-byte ICMP echo plus AEAD salt (16) +
        // tag (16), obfuscation header, framing (prefix + pad byte) and the
        // maximum 255 padding bytes. Still comfortably under 512.
        let worst_small = 98 + 16 + 16 + 32 + TCP_LEN_PREFIX + TCP_PAD_LEN + MAX_PADDING;
        assert!(worst_small <= SMALL_FRAME_MAX, "ACK/ICMP would be misclassified");
        // Captures show full QUIC data frames at ~1250 bytes before framing.
        assert!(1200 > SMALL_FRAME_MAX, "bulk data would be misclassified");
    }
}
