//! ShadowVPN server entrypoint.
//!
//! The server terminates the encrypted tunnel onto a local TUN device and
//! routes traffic between connected clients. It runs two concurrent loops over a
//! single shared [`Transport`] and a single shared [`TunDevice`].
//!
//! The carrier is configurable (`--transport udp|tcp`, default `udp`). UDP keeps
//! the original one-datagram-per-packet behaviour; TCP carries the same frames
//! behind a 2-byte length prefix over one long-lived connection per client.
//!
//! * **carrier → TUN** ([`udp_to_tun`]): receive an encrypted datagram (UDP) or
//!   length-prefixed frame (TCP), decrypt it into a raw IP packet, route/rewrite
//!   it, and write it to TUN.
//! * **TUN → carrier** ([`tun_to_udp`]): read a raw IP packet from TUN, find the
//!   peer address of the client it belongs to, encrypt, and send it back.
//!
//! Two routing modes:
//!
//! * **Default (learning):** map each client's inner tunnel source IP to the
//!   `SocketAddr` it was last seen from, and route replies by inner destination
//!   IP. Clients must use distinct tunnel IPs.
//! * **NAT (`--nat`):** every client may share one static config with the same
//!   placeholder tunnel IP. The server tells clients apart by peer endpoint and
//!   maps each to a distinct internal IP (see [`shadowvpn::nat`]), rewriting inner
//!   addresses on the way through. No IP-assignment handshake is needed.
//!
//! Decrypt failures, malformed packets, and unknown-destination packets are
//! logged and dropped; they never crash the server.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use clap::Parser;
use log::{debug, error, info, warn};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use shadowvpn::batch::{fan_out, BATCH_DRAIN_TIMEOUT, BATCH_MAX, BATCH_RECV};
use shadowvpn::assign::{Assigner, Lease};
use shadowvpn::config::{ServerArgs, ServerConfig};
use shadowvpn::crypto::{decrypt_into, decrypt_packet, encrypt_into};
use shadowvpn::magic::{NameOutcome, NameTable};
use shadowvpn::mesh::{
    self, Assign, AssignStatus, Control, PeerPush, RouteApproval, RoutePush, SubnetTable,
};
use shadowvpn::nat::{Ingress, Nat};
use shadowvpn::obfs::{self, Obfuscator};
use shadowvpn::pool::host_range;
use shadowvpn::bufpool::{Buf, BufPool};
use shadowvpn::protocol::{
    max_datagram_size, max_tcp_frame_size, max_tcp_wire_size, MAX_IP_PACKET,
};
use shadowvpn::transport::{FlowHint, Transport};
use shadowvpn::tun_device::TunDevice;

/// One learned inner-IP → UDP mapping, live only within `lease_ttl`.
/// One learned client.
///
/// A client may be reachable through several endpoints at once: on the TCP
/// carrier it opens one connection per subflow, and the server sees each as a
/// separate peer. They all belong to the same tunnel IP, so we keep them all
/// and pick one per packet (see [`Learned::lookup`]) — that is what lets the
/// parallel subflows carry return traffic in parallel instead of funnelling
/// everything back down one connection.
struct ClientEntry {
    /// Every endpoint this client is currently reachable via.
    peers: Vec<SocketAddr>,
    last_seen: Instant,
    /// When this entry was last *fully* re-checked (owner validation + peer
    /// list scan); see [`Learned::touch`] for why that is not every packet.
    learn_checked: Instant,
}

/// How often a known client's routing entry is fully re-validated.
///
/// Every ingress packet used to run the whole learning path: resolve the
/// address's owner, validate the peer against it, then linearly scan the peer
/// list. Under a global routing lock that is a write on every single packet,
/// and at ~45k packets/s (500 Mbit/s of 1400-byte frames) it is a measurable
/// share of one core plus constant cache-line bouncing between workers.
///
/// But the mapping essentially never changes mid-flow — a client's subflows are
/// established at connect time. So re-validate on a timer instead: packets in
/// between only refresh `last_seen`, which is the field the expiry sweep reads.
/// Worst case a genuinely new endpoint is honoured a fraction of a second late.
const LEARN_REFRESH: Duration = Duration::from_millis(200);

/// Cap on how many endpoints one client can be learned on.
///
/// Bounds the table against a peer that sprays packets from many ports; a
/// legitimate client uses at most its configured `subflows` (default 4).
const MAX_PEERS_PER_CLIENT: usize = 16;

/// Where to send packets for one inner destination.
///
/// `peers` is every endpoint the destination client is reachable on — a client
/// with `subflows = 4` has four — and `preferred` is the one its flow hash
/// selects, i.e. the same subflow the client itself would have picked for this
/// inner connection. Keeping both lets the send path stay on `preferred`
/// (preserving order) and only spill to another peer when `preferred` is
/// backed up, which is what keeps a single UDP 5-tuple such as a QUIC
/// connection from being capped at one subflow's congestion window.
#[derive(Clone)]
struct Route {
    peers: Vec<SocketAddr>,
    preferred: SocketAddr,
}

impl Route {
    /// A route with exactly one endpoint: no spreading possible.
    fn single(peer: SocketAddr) -> Self {
        Self {
            peers: vec![peer],
            preferred: peer,
        }
    }
}

/// Learning-mode routing state: the classic per-address client map plus the
/// mesh subnet-route table (Tailscale-like advertised routes).
#[derive(Default)]
struct Learned {
    /// Inner tunnel IP (v4 or v6) → the UDP endpoint it was last seen from.
    clients: HashMap<IpAddr, ClientEntry>,
    /// Advertised subnet routes, matched by longest prefix after `clients`.
    subnets: SubnetTable,
    /// TCP carrier: the client-declared subflow slot index for each peer.
    ///
    /// A client opens `subflows` connections and numbers them `0..N`; the
    /// server only sees unrelated source ports. Without this map the server
    /// would have to *guess* the numbering (e.g. by sorting ports), and a
    /// reconnect with a lower ephemeral port permutes the guess — so the
    /// reverse direction of one QUIC connection landed on a different TCP
    /// connection than its forward direction, separating data from its ACKs.
    /// Each client re-announces its slot every keepalive tick on the very
    /// connection being described, so a reconnect re-binds immediately.
    slots: HashMap<SocketAddr, usize>,
}

impl Learned {
    /// Bind `peer` to the client-declared subflow slot index.
    ///
    /// Called from the control path for `Control::SubflowSlot`. The declaration
    /// travels on the connection it describes, so `peer` is authoritative.
    /// When a slot is re-announced on a new peer (reconnect), the old peer's
    /// binding is removed to keep the map one-to-one.
    fn set_slot(&mut self, peer: SocketAddr, slot: usize) {
        if let Some(old) = self.slots.iter().find_map(|(p, i)| (*i == slot).then_some(*p)) {
            if old != peer {
                self.slots.remove(&old);
                debug!("subflow slot {slot}: {old} replaced by {peer}");
            }
        }
        self.slots.insert(peer, slot);
    }

    /// Refresh a known client's liveness; `true` if nothing more is needed.
    ///
    /// Fast path for the per-packet learning work. Returns `true` when the
    /// entry exists and was fully validated within [`LEARN_REFRESH`], so the
    /// caller can skip the owner check and the peer-list scan entirely and
    /// move on to routing. See [`LEARN_REFRESH`] for why that is safe.
    fn touch(&mut self, src: IpAddr, now: Instant) -> bool {
        match self.clients.get_mut(&src) {
            Some(entry) => {
                // Always keep liveness current: the expiry sweep reads it.
                entry.last_seen = now;
                if now.saturating_duration_since(entry.learn_checked) < LEARN_REFRESH {
                    return true;
                }
                entry.learn_checked = now;
                false
            }
            None => false,
        }
    }

    /// Record that `src` is reachable via `peer`, logging on change.
    /// Refreshes `last_seen` so a quiet-but-still-sending client stays live.
    fn learn(&mut self, src: IpAddr, peer: SocketAddr, via: &str) {
        let now = Instant::now();
        if let Some(entry) = self.clients.get_mut(&src) {
            entry.last_seen = now;
            if entry.peers.contains(&peer) {
                return; // already known on this endpoint
            }
            if entry.peers.len() < MAX_PEERS_PER_CLIENT {
                entry.peers.push(peer);
                info!("client {src} also reachable via {peer}{via}");
            } else {
                // Table is full: recycle the oldest slot rather than dropping
                // the newest endpoint, which is the one actually sending.
                entry.peers.remove(0);
                entry.peers.push(peer);
                debug!("client {src} peer list full; replaced oldest with {peer}");
            }
            return;
        }
        self.clients.insert(
            src,
            ClientEntry {
                peers: vec![peer],
                last_seen: now,
                learn_checked: now,
            },
        );
        info!("client {src} reachable via {peer}{via}");
    }

    /// Resolve an inner destination: exact *live* client first, then the
    /// longest-prefix subnet route.
    ///
    /// Returns every endpoint the client is known on (its parallel subflows)
    /// plus the one its `flow` prefers, so the caller can spread unordered
    /// traffic when the preferred subflow backs up. A client with one endpoint
    /// yields a single-peer route, which is the pre-multipath behaviour.
    fn lookup(&self, dst: IpAddr, flow: u32, now: Instant, ttl: Duration) -> Option<Route> {
        if let Some(entry) = self.clients.get(&dst) {
            if now.saturating_duration_since(entry.last_seen) <= ttl && !entry.peers.is_empty() {
                // **Order by the client-declared slot**, not by address.
                // The client's `choose_slot` numbers connections 0..subflows;
                // the server must use the same numbering or a flow's reverse
                // direction can land on a different connection than its
                // forward direction. Sorting by ephemeral port (the previous
                // approach) only agreed by luck on a fresh connection and
                // broke as soon as a reconnect got a lower port.
                let mut peers = entry.peers.clone();
                peers.sort_by_key(|p| self.slots.get(p).copied().unwrap_or(usize::MAX));
                let n = peers.len();
                let preferred = peers[(flow % n as u32) as usize];
                return Some(Route { peers, preferred });
            }
        }
        self.subnets
            .lookup(dst)
            .map(|preferred| Route::single(preferred))
    }

    /// Drop mappings whose `last_seen` is older than `ttl`.
    fn expire_clients(&mut self, ttl: Duration, now: Instant) {
        self.clients.retain(|ip, entry| {
            let live = now.saturating_duration_since(entry.last_seen) <= ttl;
            if !live {
                info!("client {ip} expired (idle > {}s)", ttl.as_secs());
            }
            live
        });
    }

    /// Forget `ip` if it still points at `last_peer`, or the mapping is dead.
    fn unlearn(&mut self, ip: IpAddr, last_peer: Option<SocketAddr>, now: Instant, ttl: Duration) {
        // With several endpoints per client, only drop the *mapping* when the
        // caller's endpoint is the last one left (or the mapping is dead) —
        // otherwise a single subflow going away would evict a live client.
        //
        // The decision is computed inside a scope so the borrow of `clients`
        // ends before the `remove` below, which needs `&mut self`.
        let drop_mapping = {
            let Some(entry) = self.clients.get_mut(&ip) else {
                return;
            };
            let live = now.saturating_duration_since(entry.last_seen) <= ttl;
            let last_one = entry.peers.len() <= 1;
            let peer_matches = last_peer.is_some_and(|p| entry.peers.contains(&p));

            if !live || (peer_matches && last_one) {
                true // remove the whole mapping below
            } else {
                if peer_matches {
                    entry.peers.retain(|p| Some(*p) != last_peer);
                }
                false
            }
        };
        if drop_mapping {
            self.clients.remove(&ip);
        }
        if let Some(peer) = last_peer {
            // Only forget the slot binding if no other live client entry still
            // references this endpoint.
            let still_used = self.clients.values().any(|e| e.peers.contains(&peer));
            if !still_used {
                self.slots.remove(&peer);
            }
        }
    }
}

/// Learning-mode maps plus the node-id assigner.
struct LearnState {
    learned: Learned,
    assigner: Assigner,
    /// Hostname → tunnel-IP map for Magic DNS.
    names: NameTable,
    /// Learned-mapping / subnet-route TTL (not the 7-day assignment TTL).
    lease_ttl: Duration,
}

/// How the server maps inner IP packets to clients. Held behind a [`Mutex`] and
/// only touched synchronously (never across an `.await`).
enum Routing {
    /// Learn inner source IP → UDP peer; route by inner destination IP. Clients
    /// must use distinct tunnel IPs. Serves `AssignRequest`.
    Learn(Box<LearnState>),
    /// NAT clients onto distinct internal IPs keyed by their UDP endpoint, so
    /// they can all share one static config.
    Nat(Nat),
}

/// Shared routing state.
type Shared = Arc<Mutex<Routing>>;

/// Depth of the hand-off channel between each relay loop's I/O reader and its
/// processor. Bounded so a slow processor applies backpressure rather than
/// buffering without limit; deep enough to absorb short bursts at line rate.
const CHANNEL_DEPTH: usize = 1024;

#[tokio::main]
async fn main() -> Result<()> {
    // Default to `info` so the startup banner and routing events are visible
    // without extra configuration; `RUST_LOG` can override.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cfg = ServerArgs::parse()
        .resolve()
        .context("failed to resolve server configuration")?;

    if let Err(err) = run(cfg).await {
        error!("server exited with error: {err:#}");
        return Err(err);
    }
    Ok(())
}

/// Bind the socket, bring up TUN, print the banner, and run both forwarding
/// loops (plus the NAT sweeper) until one of them fails.
async fn run(cfg: ServerConfig) -> Result<()> {
    let listen_addr = cfg
        .listen
        .to_socket_addrs()
        .with_context(|| format!("resolving listen address {}", cfg.listen))?
        .next()
        .with_context(|| format!("no address resolved for {}", cfg.listen))?;
    // Carrier obfuscation, matching the client. When enabled, datagrams on the
    // wire look like QUIC/HTTP3 short-header packets; `None` is the plain
    // `salt ++ AEAD` envelope.
    //
    // Built before the transport because the TCP carrier validates each new
    // connection's first frame, and that check has to undo obfuscation first.
    let obfuscator: Option<Arc<Obfuscator>> = cfg
        .obfs
        .as_deref()
        .and_then(Obfuscator::from_name)
        .map(Arc::new);
    if let Some(name) = cfg.obfs.as_deref() {
        info!("  obfuscation    : {name} datagram shaping ENABLED");
    }

    // Gatekeeper for the TCP carrier: a connection whose *first* frame does not
    // decrypt (and, when encryption is off, does not even look like an IP
    // packet) is a probe, and gets reset immediately.
    //
    // Only the first frame is checked — a scanner cannot produce one that
    // authenticates, so this catches every probe, while leaving the per-packet
    // AEAD work in the data path untouched.
    let validator: Option<shadowvpn::transport::Validator> = if cfg.transport.is_tcp() {
        let cipher = cfg.cipher;
        let master_key: Arc<[u8]> = Arc::from(cfg.master_key.as_slice());
        let obfs = obfuscator.clone();
        Some(Arc::new(move |frame: &[u8]| {
            let decoded;
            let datagram: &[u8] = match obfs {
                Some(ref o) => match o.unwrap(frame) {
                    Some(inner) => {
                        decoded = inner;
                        &decoded
                    }
                    None => return false,
                },
                None => frame,
            };
            match decrypt_packet(cipher, &master_key, datagram) {
                Ok(pt) => {
                    if cipher.is_none() {
                        // Nothing was authenticated, so accept only a payload
                        // that is plausibly ours: an IP packet, or a control
                        // message (keepalive/assign — NOT an IP packet, and
                        // the very first thing a client sends). Without this
                        // `cipher=none` would wave every probe through.
                        (pt.len() >= 20 && ip_src(&pt).is_some()) || mesh::is_control(&pt)
                    } else {
                        true
                    }
                }
                Err(_) => false,
            }
        }))
    } else {
        None
    };

    // The carrier is chosen by config; everything downstream only sees the
    // `Transport` abstraction, so the UDP and TCP paths share one implementation.
    let wire_len = if cfg.transport.is_tcp() {
        // A TCP frame carries the same datagram plus framing, and (when
        // padding is on) up to `cfg.padding` random bytes on top. The TLS
        // record header is 5 bytes instead of the plain 2-byte prefix, so add
        // headroom so a maximally padded frame is never called oversized.
        max_tcp_wire_size(cfg.cipher, cfg.padding) + obfs::MAX_HEADER
    } else {
        max_datagram_size(cfg.cipher) + obfs::MAX_HEADER
    };
    let transport = if cfg.transport.is_tcp() {
        Transport::tcp_server(
            listen_addr,
            shadowvpn::transport::TcpOptions {
                buf_len: wire_len,
                validator,
                plausible: shadowvpn::transport::plausible_frame_limit(cfg.tun.mtu),
                padding: cfg.padding,
                window: cfg.tcp_window,
                rotate_ordered: cfg.tcp_rotate_every,
                rotate_unordered: cfg.udp_rotate_every,
                // Server-side: no reconnecting to do, so these are unused.
                reconnect_interval: 0,
                reconnect_max: 0,
            },
        )
        .await
    } else {
        shadowvpn::net::bind_udp(listen_addr).map(Transport::udp)
    }
    .with_context(|| {
        format!(
            "failed to bind {} transport on {}",
            cfg.transport.name(),
            cfg.listen
        )
    })?;
    let transport = Arc::new(transport);

    let tun = TunDevice::create(&cfg.tun)
        .context("failed to create TUN device (TUN setup needs root / elevated privileges)")?;
    let tun = Arc::new(tun);

    let tun_name = tun.name().unwrap_or_else(|_| {
        cfg.tun
            .name
            .clone()
            .unwrap_or_else(|| "<unknown>".to_string())
    });

    print_banner(&cfg, &tun_name);

    let routing: Shared = Arc::new(Mutex::new(if cfg.nat {
        let nat = Nat::new(cfg.tun.ip, cfg.tun.netmask, cfg.lease_ttl);
        info!(
            "  NAT            : ENABLED ({} clients max, idle TTL {}s)",
            nat.capacity(),
            cfg.lease_ttl.as_secs()
        );
        Routing::Nat(nat)
    } else {
        let assigner = build_assigner(&cfg);
        print_assignment_banner(&cfg, &assigner);
        Routing::Learn(Box::new(LearnState {
            learned: Learned::default(),
            assigner,
            names: NameTable::with_server(
                cfg.hostname.clone(),
                cfg.tun.ip,
                cfg.tun.ip6.map(|n| n.ip()),
            ),
            lease_ttl: cfg.lease_ttl,
        }))
    }));

    let nat_enabled = cfg.nat;
    let lease_ttl = cfg.lease_ttl;
    let cfg = Arc::new(cfg);

    // Loop A: carrier → TUN.
    let a = {
        let socket = Arc::clone(&transport);
        let tun = Arc::clone(&tun);
        let routing = Arc::clone(&routing);
        let cfg = Arc::clone(&cfg);
        let obfs = obfuscator.clone();
        tokio::spawn(async move { udp_to_tun(socket, tun, routing, cfg, obfs).await })
    };

    // Loop B: TUN → carrier.
    let b = {
        let socket = Arc::clone(&transport);
        let tun = Arc::clone(&tun);
        let routing = Arc::clone(&routing);
        let cfg = Arc::clone(&cfg);
        let obfs = obfuscator.clone();
        tokio::spawn(async move { tun_to_udp(socket, tun, routing, cfg, obfs).await })
    };

    // Sweeper: periodically reclaim idle NAT mappings, or (in learning mode)
    // expire advertised subnet routes whose owner went quiet. Aborted when
    // `run` returns (the handle is dropped).
    let _sweeper = {
        let routing = Arc::clone(&routing);
        let interval = (lease_ttl / 2).max(Duration::from_secs(5));
        let _ = nat_enabled;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                match &mut *routing.lock().unwrap() {
                    Routing::Nat(nat) => {
                        nat.reap(Instant::now());
                    }
                    Routing::Learn(state) => {
                        let tick = Instant::now();
                        for net in state.learned.subnets.expire(lease_ttl, tick) {
                            info!("subnet route {net} expired (advertiser went quiet)");
                        }
                        for name in state.names.expire(lease_ttl, tick) {
                            info!("magic-dns name {name} expired (advertiser went quiet)");
                        }
                        state.learned.expire_clients(lease_ttl, tick);
                        let dropped = state.assigner.reap(SystemTime::now());
                        unlearn_dropped(
                            &mut state.learned,
                            &mut state.names,
                            &dropped,
                            tick,
                            lease_ttl,
                        );
                    }
                }
            }
        })
    };

    // If either loop returns (only on a fatal IO error), tear the server down.
    tokio::select! {
        res = a => res.context("UDP→TUN task panicked")?,
        res = b => res.context("TUN→UDP task panicked")?,
    }
}

/// Loop A: receive encrypted datagrams, decrypt, route/rewrite, write to TUN.
///
/// Split into a pipeline so socket I/O overlaps the per-packet crypto: a
/// **reader** drains the UDP socket into a bounded channel as fast as the kernel
/// delivers (so bursts are not dropped while a packet is being decrypted), and a
/// single **processor** de-obfuscates, decrypts, routes/rewrites, and writes to
/// TUN. One processor keeps packets in order.
async fn udp_to_tun(
    socket: Arc<Transport>,
    tun: Arc<TunDevice>,
    routing: Shared,
    cfg: Arc<ServerConfig>,
    obfuscator: Option<Arc<Obfuscator>>,
) -> Result<()> {
    let cipher = cfg.cipher;
    let workers = shadowvpn::worker_count(Some(cfg.workers));

    // One channel per worker. The reader hashes each packet's shard key so a
    // peer's packets always land on the same worker and keep their order.
    // Each channel element is a *batch*, so one wakeup retires many packets.
    let mut txs: Vec<mpsc::Sender<Vec<(SocketAddr, Buf)>>> = Vec::with_capacity(workers);
    let mut rxs: Vec<mpsc::Receiver<Vec<(SocketAddr, Buf)>>> = Vec::with_capacity(workers);
    for _ in 0..workers {
        // Per-worker depth: the total stays ~CHANNEL_DEPTH, so backpressure
        // still bounds memory the same way one big channel did.
        let (tx, rx) = mpsc::channel(CHANNEL_DEPTH / workers + 64);
        txs.push(tx);
        rxs.push(rx);
    }
    let workers = txs.len();

    // Reader: pull datagrams off the wire and dispatch each to a worker.
    let mut tasks = JoinSet::new();
    {
        let socket = Arc::clone(&socket);
        tasks.spawn(async move {
            // Extra headroom for the obfs prefix on top of the largest crypto
            // datagram; TCP additionally needs room for the length prefix.
            let buf_len = if socket.is_tcp() {
                max_tcp_frame_size(cipher) + obfs::MAX_HEADER
            } else {
                max_datagram_size(cipher) + obfs::MAX_HEADER
            };
            let pool = Arc::new(BufPool::new(buf_len, workers * 4, workers * 32));
            // Adaptive batching: only wait for more packets while batches are
            // actually filling, so one-at-a-time interactive traffic is not
            // taxed with a spin it gains nothing from.
            loop {
                // Block for the first packet: idle waiting costs nothing here.
                let mut buf = pool.take();
                let (n, peer, shard) = socket
                    .recv_sharded(buf.as_mut_slice())
                    .await
                    .with_context(|| format!("{} recv failed", socket.name()))?;
                buf.set_len(n);
                let mut batch = vec![(shard, (peer, buf))];

                // Drain whatever else is already queued, up to a batch.
                // Under load this fills instantly; when sparse the zero timeout
                // ships the short batch immediately.
                while batch.len() < BATCH_MAX {
                    let mut extra = pool.take();
                    match tokio::time::timeout(
                        BATCH_DRAIN_TIMEOUT,
                        socket.recv_sharded(extra.as_mut_slice()),
                    )
                    .await
                    {
                        Ok(Ok((n, peer, shard))) => {
                            extra.set_len(n);
                            batch.push((shard, (peer, extra)));
                        }
                        Ok(Err(e)) => {
                            return Err(e)
                                .with_context(|| format!("{} recv failed", socket.name()))
                        }
                        Err(_) => break, // nothing more available right now
                    }
                }
                for (slot, group) in fan_out(workers, batch)
                    .into_iter()
                    .enumerate()
                {
                    if group.is_empty() {
                        continue;
                    }
                    if txs[slot].send(group).await.is_err() {
                        return Ok(()); // workers gone; nothing left to feed
                    }
                }
            }
        })
    };

    // Workers: de-obfuscate, decrypt, route/rewrite, write to TUN.
    //
    // The AEAD work was the bottleneck: one task doing every packet's decrypt
    // caps throughput at a single core no matter how many subflows feed it.
    // Spreading it over `workers` tasks keeps each inner connection ordered
    // (the shard key is stable per peer, so its packets always land on the
    // same worker) while using several cores.
    //
    // Each worker owns its clones of the shared state; all of it is already
    // behind a `Mutex`/`RwLock`, so this needs no extra synchronisation.
    let socket_out = Arc::clone(&socket);
    for mut rx in rxs {
        let socket_out = Arc::clone(&socket_out);
        let obfuscator = obfuscator.clone();
        let cfg = Arc::clone(&cfg);
        let routing = Arc::clone(&routing);
        let tun = Arc::clone(&tun);
        // Decrypted plaintext lands here; recycled the same way the inbound
        // buffers are, so the hot path allocates nothing.
        let pool = Arc::new(BufPool::new(MAX_IP_PACKET, 64, 256));
        // Outbound buffers must also hold the crypto + obfs overhead on top of
        // a full-size IP packet, hence their own larger capacity.
        let out_pool = Arc::new(BufPool::new(
            max_datagram_size(cipher) + obfs::MAX_HEADER,
            64,
            256,
        ));
        tasks.spawn(async move {
        let mut batches: Vec<Vec<(SocketAddr, Buf)>> = Vec::with_capacity(BATCH_RECV);
        // Flat drain buffer, reused every wakeup so it stops allocating.
        let mut queue: Vec<(SocketAddr, Buf)> = Vec::new();
        loop {
            batches.clear();
            // One wakeup, many batches, many packets: this is the point of
            // batching — the channel no longer syncs per packet.
            if rx.recv_many(&mut batches, BATCH_RECV).await == 0 {
                return Ok(()); // reader gone
            }
            for b in batches.drain(..) {
                queue.extend(b);
            }
            // `drain(..)` walks the queue front to back: order within a slot is
            // preserved, which is what keeps a connection's packets in order.
            // (`pop()` would reverse them.)
        for (peer, pkt) in queue.drain(..) {
            let n = pkt.len();

            // De-obfuscate when enabled; a packet that doesn't match the configured
            // obfuscation is noise/probe traffic — drop it. `decoded` (a `Cow`)
            // borrows from `pkt` for QUIC and owns for base64.
            let decoded;
            let datagram: &[u8] = match obfuscator {
                Some(ref o) => match o.unwrap(&pkt) {
                    Some(inner) => {
                        decoded = inner;
                        &decoded
                    }
                    None => {
                        // Not our framing at all: a probe, or a client with a
                        // different obfs setting. Reset rather than leave the
                        // connection open for it to keep guessing.
                        debug!("force-resetting {peer}: {n}-byte non-obfs frame");
                        socket_out.force_reset(&peer).await;
                        continue;
                    }
                },
                None => &pkt,
            };

            let mut plaintext = match decrypt_into(&pool, cipher, &cfg.master_key, datagram) {
                Ok(pt) => pt,
                Err(err) => {
                    // AEAD authentication failed, which means the sender does
                    // not hold the shared key: a probe or a misconfigured
                    // client. Reset so it cannot keep probing this connection.
                    debug!("force-resetting {peer}: {n}-byte frame failed to authenticate: {err}");
                    socket_out.force_reset(&peer).await;
                    continue;
                }
            };

            let now = Instant::now();

            // Control messages (keepalives + mesh route messages) never reach
            // the TUN, but keep the sender's routing state fresh and may earn
            // a route push in reply.
            if mesh::is_control(&plaintext) {
                if let Some(reply) =
                    handle_control(&routing, &cfg.route_approval, peer, &plaintext, now)
                {
                    // Control traffic is tiny and must be ordered, so it goes
                    // to the peer it came from with no spreading.
                    send_ciphered(
                        &socket_out,
                        cipher,
                        &cfg.master_key,
                        &obfuscator,
                        &out_pool,
                        &encode_control(&reply),
                        &Route::single(peer),
                        None,
                    )
                    .await;
                }
                continue;
            }

            // Too small to carry even an IPv4 header: stray traffic, drop.
            if plaintext.len() < 20 {
                debug!(
                    "dropping {}-byte sub-IP-header payload from {peer}",
                    plaintext.len()
                );
                continue;
            }

            /// Where a decrypted inner packet goes next.
            enum Action {
                /// Deliver to this host / the wider network via TUN.
                Tun,
                /// Hub-relay straight back out to another client.
                Relay(Route),
                /// Drop (would bounce back to its sender).
                Bounce,
            }

            // Route/rewrite under the lock; release it before any await.
            let action = {
                let mut guard = routing.lock().unwrap();
                match &mut *guard {
                    Routing::Learn(state) => {
                        if let Some(src) = ip_src(&plaintext) {
                            // Data-plane fast path: for a client whose mapping
                            // was validated within `LEARN_REFRESH`, `touch`
                            // only refreshes liveness and we skip the owner
                            // check and peer-list scan entirely. This is the
                            // hottest thing done under the global routing lock
                            // — once per ingress packet — and the mapping does
                            // not change mid-flow.
                            if !state.learned.touch(src, now) {
                                maybe_learn(&mut state.learned, &state.assigner, src, peer, "");
                            }
                        } else {
                            debug!("datagram from {peer} is not a parseable IP packet; forwarding");
                        }
                        // Classify the *plaintext*: the hint must be computed
                        // before encryption, because the AEAD salt makes every
                        // ciphertext look unrelated and the hint would
                        // otherwise scatter a single inner connection.
                        let hint = shadowvpn::transport::classify(&plaintext);
                        match ip_dst(&plaintext).and_then(|dst| {
                            state
                                .learned
                                .lookup(dst, hint.hash, now, cfg.lease_ttl)
                        }) {
                            // Spoke↔spoke: relay without touching TUN.
                            Some(route) if route.preferred != peer => Action::Relay(route),
                            // The destination maps back to the sender itself;
                            // relaying would loop the packet.
                            Some(_) => Action::Bounce,
                            None => Action::Tun,
                        }
                    }
                    Routing::Nat(nat) => match nat.ingress(peer, plaintext.as_mut(), now) {
                        Ingress::Rewritten(_) => Action::Tun,
                        Ingress::Exhausted => {
                            warn!("NAT address pool exhausted; dropping packet from {peer}");
                            continue;
                        }
                        Ingress::Invalid => {
                            debug!("unparseable IPv4 packet from {peer}; dropping");
                            continue;
                        }
                    },
                }
            };

            match action {
                Action::Tun => {
                    tun.send(&plaintext)
                        .await
                        .context("failed to write packet to TUN")?;
                }
                Action::Relay(route) => {
                    let hint = shadowvpn::transport::classify(&plaintext);
                    send_ciphered(
                        &socket_out,
                        cipher,
                        &cfg.master_key,
                        &obfuscator,
                        &out_pool,
                        &plaintext,
                        &route,
                        Some(hint),
                    )
                    .await;
                }
                Action::Bounce => {
                    debug!("dropping {n}-byte packet from {peer}: destination routes back to its sender");
                }
            }
        }
        }
    });
    }

    // First task to finish (only on a fatal error) ends the loop; abort the rest.
    match tasks.join_next().await {
        None => Ok(()),
        Some(Err(e)) => Err(e).context("UDP→TUN task panicked"),
        Some(Ok(r)) => {
            tasks.abort_all();
            r
        }
    }
}

/// Loop B: read IP packets from TUN, find the destination client, encrypt, send.
///
/// Same reader/processor split as [`udp_to_tun`]: a **reader** drains the TUN
/// device into a bounded channel, and a single **processor** resolves the
/// destination (rewriting under NAT), encrypts, obfuscates, and sends.
async fn tun_to_udp(
    socket: Arc<Transport>,
    tun: Arc<TunDevice>,
    routing: Shared,
    cfg: Arc<ServerConfig>,
    obfuscator: Option<Arc<Obfuscator>>,
) -> Result<()> {
    let cipher = cfg.cipher;
    let workers = shadowvpn::worker_count(Some(cfg.workers));

    // One channel per worker, dispatched on the inner 5-tuple hash. TUN hands
    // us plaintext, so this is the one place the inner flow can be hashed
    // directly — and spreading it is what lets several cores do the AEAD work.
    // A given inner connection always hashes to the same worker, so it keeps
    // its order.
    let mut txs: Vec<mpsc::Sender<Vec<Buf>>> = Vec::with_capacity(workers);
    let mut rxs: Vec<mpsc::Receiver<Vec<Buf>>> = Vec::with_capacity(workers);
    for _ in 0..workers {
        let (tx, rx) = mpsc::channel(CHANNEL_DEPTH / workers + 64);
        txs.push(tx);
        rxs.push(rx);
    }
    let workers = txs.len();

    // Reader: pull IP packets off the TUN device and dispatch each to a worker.
    let mut tasks = JoinSet::new();
    {
        let tun = Arc::clone(&tun);
        let pool = Arc::new(BufPool::new(MAX_IP_PACKET, workers * 4, workers * 32));
        tasks.spawn(async move {
            loop {
                let mut buf = pool.take();
                let n = tun
                    .recv(buf.as_mut_slice())
                    .await
                    .context("failed to read from TUN")?;
                buf.set_len(n);
                let slot = shadowvpn::transport::classify(&buf).hash as usize % workers;
                let mut batch = vec![(slot, buf)];

                // Drain whatever else the device already has queued.
                while batch.len() < BATCH_MAX {
                    let mut extra = pool.take();
                    match tokio::time::timeout(BATCH_DRAIN_TIMEOUT, tun.recv(extra.as_mut_slice())).await {
                        Ok(Ok(n)) => {
                            extra.set_len(n);
                            let s = shadowvpn::transport::classify(&extra).hash as usize % workers;
                            batch.push((s, extra));
                        }
                        Ok(Err(e)) => return Err(e).context("failed to read from TUN"),
                        Err(_) => break,
                    }
                }
                for (slot, group) in fan_out(workers, batch)
                    .into_iter()
                    .enumerate()
                {
                    if group.is_empty() {
                        continue;
                    }
                    if txs[slot].send(group).await.is_err() {
                        return Ok(());
                    }
                }
            }
        });
    }

    // Workers: resolve/rewrite the destination, encrypt, obfuscate, send.
    for mut rx in rxs {
        let socket = Arc::clone(&socket);
        let obfuscator = obfuscator.clone();
        let cfg = Arc::clone(&cfg);
        let routing = Arc::clone(&routing);
        let out_pool = Arc::new(BufPool::new(
            max_datagram_size(cipher) + obfs::MAX_HEADER,
            64,
            256,
        ));
        tasks.spawn(async move {
        let mut batches: Vec<Vec<Buf>> = Vec::with_capacity(BATCH_RECV);
        let mut queue: Vec<Buf> = Vec::new();
        loop {
            batches.clear();
            if rx.recv_many(&mut batches, BATCH_RECV).await == 0 {
                return Ok(());
            }
            for b in batches.drain(..) {
                queue.extend(b);
            }
        for mut pkt in queue.drain(..) {
            let n = pkt.len();
            let now = Instant::now();

            // Resolve (and, in NAT mode, rewrite) the destination under the lock.
            //
            // `hint` is classified from the plaintext *before* encryption: the
            // AEAD salt makes every ciphertext look unrelated, so classifying
            // afterwards would hash away the inner 5-tuple this depends on.
            let hint = shadowvpn::transport::classify(&pkt);
            let resolved = {
                let mut guard = routing.lock().unwrap();
                match &mut *guard {
                    Routing::Learn(state) => {
                        // Prefer the subflow the client itself would pick, so
                        // both directions of one inner connection agree.
                        ip_dst(&pkt).and_then(|dst| {
                            state
                                .learned
                                .lookup(dst, hint.hash, now, cfg.lease_ttl)
                        })
                    }
                    Routing::Nat(nat) => nat.egress(pkt.as_mut(), now).map(Route::single),
                }
            };

            let route = match resolved {
                Some(route) => route,
                None => {
                    debug!("dropping {n}-byte TUN packet: no known client for its destination");
                    continue;
                }
            };
            let peer = route.preferred;

            let datagram = match encrypt_into(&out_pool, cipher, &cfg.master_key, &pkt) {
                Ok(d) => d,
                Err(err) => {
                    warn!("failed to encrypt packet for {peer}: {err}");
                    continue;
                }
            };

            // Shape the reply to look like a QUIC packet when obfuscation is on.
            let datagram = match obfuscator {
                Some(ref o) => o.wrap_into(&out_pool, &datagram),
                None => datagram,
            };

            if let Err(err) = socket
                .send_buf_to_hint(datagram, &route.peers, route.preferred, Some(hint))
                .await
            {
                // A transient send error to one client must not kill the server.
                warn!("failed to send datagram to {peer}: {err}");
            }
        }
        }
    });
    }

    match tasks.join_next().await {
        None => Ok(()),
        Some(Err(e)) => Err(e).context("TUN→UDP task panicked"),
        Some(Ok(r)) => {
            tasks.abort_all();
            r
        }
    }
}

/// Handle an authenticated control message (keepalive, mesh, or assign)
/// from `peer`, updating routing state. Returns a reply to send back when
/// the message was an advert from an accept-routes client or an `AssignReq`.
/// The payload has already been AEAD-authenticated, so its contents are
/// exactly as trustworthy as the header fields of a data packet.
fn handle_control(
    routing: &Shared,
    approval: &RouteApproval,
    peer: SocketAddr,
    payload: &[u8],
    now: Instant,
) -> Option<Control> {
    let control = match mesh::parse_control(payload) {
        Some(control) => control,
        None => {
            debug!(
                "dropping malformed {}-byte control payload from {peer}",
                payload.len()
            );
            return None;
        }
    };
    let mut guard = routing.lock().unwrap();
    match (&mut *guard, control) {
        (Routing::Learn(state), Control::Keepalive(src)) => {
            if let Some(src) = src {
                maybe_learn(
                    &mut state.learned,
                    &state.assigner,
                    IpAddr::V4(src),
                    peer,
                    " (keepalive)",
                );
            }
            None
        }
        (Routing::Learn(state), Control::RouteAdvert(advert)) => {
            maybe_learn(
                &mut state.learned,
                &state.assigner,
                IpAddr::V4(advert.tunnel_ip),
                peer,
                " (advert)",
            );
            if let Some(ip6) = advert.tunnel_ip6 {
                maybe_learn(
                    &mut state.learned,
                    &state.assigner,
                    IpAddr::V6(ip6),
                    peer,
                    " (advert)",
                );
            }
            let outcome = state
                .learned
                .subnets
                .advertise(peer, &advert.routes, approval, now);
            let who = advert.tunnel_ip;
            for net in &outcome.approved {
                info!("subnet route {net} via client {who} approved");
            }
            for net in &outcome.awaiting {
                warn!(
                    "subnet route {net} from client {who} is awaiting approval \
                     (add it to approve_routes, or set auto_approve_routes)"
                );
            }
            for net in &outcome.moved {
                info!("subnet route {net} moved to client {who} ({peer})");
            }
            for net in &outcome.withdrawn {
                info!("subnet route {net} withdrawn by client {who}");
            }
            // Reply with the (split-horizon) approved set — even when empty,
            // so a client whose routes were all withdrawn removes them.
            advert.accept_routes.then(|| {
                Control::RoutePush(RoutePush {
                    routes: state.learned.subnets.routes_for(peer),
                })
            })
        }
        (Routing::Learn(_), Control::RoutePush(_)) => {
            debug!("ignoring route push from {peer}: pushes only flow server→client");
            None
        }
        (Routing::Learn(state), Control::AssignReq(req)) => {
            let (reply, dropped) = state.assigner.allocate(&req, peer, SystemTime::now());
            unlearn_dropped(
                &mut state.learned,
                &mut state.names,
                &dropped,
                now,
                state.lease_ttl,
            );
            if reply.status == AssignStatus::Ok {
                state
                    .learned
                    .learn(IpAddr::V4(reply.tun_ip), peer, " (assign)");
                if let Some(ip6) = reply.tun_ip6 {
                    state.learned.learn(IpAddr::V6(ip6), peer, " (assign)");
                }
            }
            Some(Control::Assign(reply))
        }
        (Routing::Learn(_), Control::Assign(_)) => {
            debug!("ignoring assign reply from {peer}: assigns only flow server→client");
            None
        }
        (Routing::Learn(state), Control::NameAdvert(advert)) => {
            maybe_learn(
                &mut state.learned,
                &state.assigner,
                IpAddr::V4(advert.tunnel_ip),
                peer,
                " (name)",
            );
            if let Some(ip6) = advert.tunnel_ip6 {
                maybe_learn(
                    &mut state.learned,
                    &state.assigner,
                    IpAddr::V6(ip6),
                    peer,
                    " (name)",
                );
            }
            let node_id = state.assigner.node_for_peer(peer);
            let outcome = state.names.advertise(
                peer,
                &advert.name,
                advert.tunnel_ip,
                advert.tunnel_ip6,
                node_id,
                now,
            );
            match &outcome {
                NameOutcome::Granted { name, renamed } if *renamed => {
                    info!(
                        "magic-dns name {} renamed to {name} (collision) from client {} ({peer})",
                        advert.name, advert.tunnel_ip
                    );
                }
                NameOutcome::Granted { name, .. } => {
                    info!(
                        "magic-dns name {name} via client {} ({peer})",
                        advert.tunnel_ip
                    );
                }
                NameOutcome::Withdrawn { name: Some(name) } => {
                    info!("magic-dns name {name} withdrawn by {peer}");
                }
                NameOutcome::Refreshed { .. } | NameOutcome::Withdrawn { name: None } => {}
            }
            advert.want_peers.then(|| {
                Control::PeerPush(PeerPush {
                    peers: state.names.snapshot(),
                })
            })
        }
        (Routing::Learn(state), Control::SubflowSlot(idx)) => {
            state.learned.set_slot(peer, idx as usize);
            debug!("tcp: {peer} declared subflow slot {idx}");
            None
        }
        (Routing::Learn(_), Control::PeerPush(_)) => {
            debug!("ignoring peer push from {peer}: pushes only flow server→client");
            None
        }
        (Routing::Nat(nat), Control::Keepalive(_)) => {
            nat.touch(peer, now);
            None
        }
        (Routing::Nat(nat), Control::AssignReq(_)) => {
            nat.touch(peer, now);
            Some(Control::Assign(nat_mode_assign()))
        }
        (
            Routing::Nat(nat),
            Control::RouteAdvert(_)
            | Control::RoutePush(_)
            | Control::Assign(_)
            | Control::NameAdvert(_)
            | Control::PeerPush(_)
            | Control::SubflowSlot(_),
        ) => {
            nat.touch(peer, now);
            debug!("ignoring mesh/assign/magic control from {peer}: NAT mode has no peer names");
            None
        }
    }
}

/// Learn `src` via `peer` unless that address is leased to a different node.
/// A missing `by_peer` binding is treated as not-owner.
fn maybe_learn(
    learned: &mut Learned,
    assigner: &Assigner,
    src: IpAddr,
    peer: SocketAddr,
    via: &str,
) {
    let owner = match src {
        IpAddr::V4(v) => assigner.node_for_ip4(v),
        IpAddr::V6(v) => assigner.node_for_ip6(v),
    };
    if let Some(owner) = owner {
        if assigner.node_for_peer(peer) != Some(owner) {
            warn!("learn denied: {src} is leased to another node (from {peer})");
            return;
        }
    }
    learned.learn(src, peer, via);
}

fn unlearn_dropped(
    learned: &mut Learned,
    names: &mut NameTable,
    dropped: &[Lease],
    now: Instant,
    ttl: Duration,
) {
    for lease in dropped {
        learned.unlearn(IpAddr::V4(lease.ip4), lease.last_peer, now, ttl);
        if let Some(ip6) = lease.ip6 {
            learned.unlearn(IpAddr::V6(ip6), lease.last_peer, now, ttl);
        }
        if let Some(peer) = lease.last_peer {
            names.withdraw(peer);
        }
    }
}

fn encode_control(msg: &Control) -> Vec<u8> {
    match msg {
        Control::RoutePush(push) => push.encode(),
        Control::Assign(assign) => assign.encode(),
        Control::PeerPush(push) => push.encode(),
        Control::Keepalive(_)
        | Control::RouteAdvert(_)
        | Control::AssignReq(_)
        | Control::NameAdvert(_)
        | Control::SubflowSlot(_) => {
            debug!("refusing to encode client-originated control {msg:?}");
            Vec::new()
        }
    }
}

fn nat_mode_assign() -> Assign {
    Assign {
        status: AssignStatus::NatMode,
        tun_ip: Ipv4Addr::UNSPECIFIED,
        netmask: Ipv4Addr::UNSPECIFIED,
        peer_ip: Ipv4Addr::UNSPECIFIED,
        tun_ip6: None,
        plen6: 0,
        flags: 0,
        ttl_secs: 0,
    }
}

fn build_assigner(cfg: &ServerConfig) -> Assigner {
    let mut assigner = Assigner::new(
        cfg.tun.ip,
        cfg.tun.netmask,
        cfg.tun.ip6,
        cfg.tun.peer_ip,
        cfg.reserved_ips.iter().copied(),
        cfg.assign_ttl,
        cfg.lease_file.clone(),
    );
    if let Some(pool) = cfg.assign_pool {
        let (start, end) = host_range(pool.network(), pool.mask());
        assigner.set_host_range(start, end);
    }
    assigner
}

fn print_assignment_banner(cfg: &ServerConfig, assigner: &Assigner) {
    let pool = cfg
        .assign_pool
        .map(|n| n.to_string())
        .unwrap_or_else(|| tun_cidr(cfg.tun.ip, cfg.tun.netmask));
    let reserved = cfg
        .reserved_ips
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let file = cfg
        .lease_file
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "-".into());
    info!(
        "assignment: ON ({}/{} leased, pool {pool}, reserved {reserved}, ttl {}, file {file})",
        assigner.leased(),
        assigner.capacity(),
        fmt_ttl(cfg.assign_ttl),
    );
}

fn tun_cidr(ip: Ipv4Addr, mask: Ipv4Addr) -> String {
    let m = u32::from(mask);
    let network = Ipv4Addr::from(u32::from(ip) & m);
    format!("{network}/{}", m.leading_ones())
}

fn fmt_ttl(d: Duration) -> String {
    let s = d.as_secs();
    if s > 0 && s.is_multiple_of(86_400) {
        format!("{}d", s / 86_400)
    } else {
        format!("{s}s")
    }
}

/// Encrypt `plaintext`, apply carrier obfuscation, and send it to `peer`.
/// Failures are logged, never fatal: one bad relay/push must not kill the
/// server.
async fn send_ciphered(
    socket: &Transport,
    cipher: shadowvpn::crypto::Cipher,
    master_key: &[u8],
    obfuscator: &Option<Arc<Obfuscator>>,
    pool: &Arc<BufPool>,
    plaintext: &[u8],
    route: &Route,
    hint: Option<FlowHint>,
) {
    let peer = route.preferred;
    let datagram = match encrypt_into(pool, cipher, master_key, plaintext) {
        Ok(d) => d,
        Err(err) => {
            warn!(
                "failed to encrypt {}-byte payload for {peer}: {err}",
                plaintext.len()
            );
            return;
        }
    };
    let datagram = match obfuscator {
        Some(o) => o.wrap_into(pool, &datagram),
        None => datagram,
    };
    if let Err(err) = socket
        .send_buf_to_hint(datagram, &route.peers, route.preferred, hint)
        .await
    {
        warn!("failed to send datagram to {peer}: {err}");
    }
}

/// Extract the source address from a raw IP packet (v4 or v6), or `None` if
/// the buffer is not a well-formed IP header.
fn ip_src(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        // IPv4: header ≥ 20 bytes, source at 12..16.
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        ))),
        // IPv6: fixed 40-byte header, source at 8..24.
        6 if packet.len() >= 40 => Some(IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&packet[8..24]).expect("16 bytes"),
        ))),
        _ => None,
    }
}

/// Extract the destination address from a raw IP packet (v4 or v6), or `None`
/// if the buffer is not a well-formed IP header.
fn ip_dst(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        // IPv4: destination at 16..20.
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ))),
        // IPv6: destination at 24..40.
        6 if packet.len() >= 40 => Some(IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&packet[24..40]).expect("16 bytes"),
        ))),
        _ => None,
    }
}

/// Print a human-readable startup banner, including hints for enabling IP
/// forwarding / NAT so that tunneled clients can reach the wider network.
fn print_banner(cfg: &ServerConfig, tun_name: &str) {
    info!("ShadowVPN server starting");
    info!("  listen ({})   : {}", cfg.transport.name().to_uppercase(), cfg.listen);
    info!("  cipher         : {}", cfg.cipher.name());
    if cfg.cipher.is_none() {
        // Loud on purpose: a plaintext tunnel is never the safe default, and a
        // mis-set `cipher` should be obvious in the very first log lines.
        warn!("  ENCRYPTION     : DISABLED (cipher=none) - traffic is plaintext and unauthenticated");
    }
    if cfg.transport.is_tcp() {
        info!(
            "  carrier        : TCP, length-prefixed frames; each client may open several parallel connections"
        );
        // Report the effective value: a mismatch between the ends (or one that
        // is simply too small) is otherwise invisible without a capture.
        shadowvpn::config::report_padding(cfg.padding);
        // `window / RTT` is a hard ceiling for any single client connection.
        shadowvpn::net::log_single_stream_ceiling(cfg.tcp_window);
        if cfg.tcp_rotate_every == 0 {
            info!("  ordered flows : PINNED to one subflow (no reordering)");
        } else {
            info!(
                "  ordered flows : rotate every {} packets (adds reordering)",
                cfg.tcp_rotate_every
            );
        }
        if cfg.udp_rotate_every == 0 {
            info!(
                "  QUIC / video  : PINNED to one subflow per client (zero \
                 reordering, ceiling = window/RTT)"
            );
        } else if cfg.udp_rotate_every < 16 {
            warn!(
                "  QUIC / video  : rotate every {} packets — runs this short reorder \
                 continuously; use 64 (or 0 to pin).",
                cfg.udp_rotate_every
            );
        } else {
            info!(
                "  QUIC / video  : aggregate all learned subflows, {} packets \
                 per in-order run",
                cfg.udp_rotate_every
            );
        }
        if cfg.nat {
            // NAT mode can't tell "two connections from one client" from "two
            // clients", so a multi-subflow client would get two internal IPs.
            warn!(
                "  NAT + TCP      : clients MUST use subflows=1 (NAT keys clients by endpoint)"
            );
        }
    }
    info!(
        "  TUN interface  : {tun_name} ip={} netmask={} peer={} mtu={}",
        cfg.tun.ip, cfg.tun.netmask, cfg.tun.peer_ip, cfg.tun.mtu
    );
    if let Some(ip6) = cfg.tun.ip6 {
        info!("  TUN IPv6       : {ip6}");
    }
    info!("  routing        : learn inner src IP -> peer addr; route by inner dst IP");
    info!("  magic DNS      : hostname={}", cfg.hostname);
    if cfg.route_approval.auto {
        info!("  mesh routes    : auto-approving every advertised subnet route");
    } else if !cfg.route_approval.allowlist.is_empty() {
        info!(
            "  mesh routes    : approving advertised routes within {:?}",
            cfg.route_approval
                .allowlist
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );
    }

    // Forwarding hints — these are environment changes the operator must make
    // outside this process to let clients route past the server.
    info!("To route client traffic beyond this host, enable forwarding + NAT:");
    #[cfg(target_os = "linux")]
    {
        info!("  Linux: sysctl -w net.ipv4.ip_forward=1");
        info!(
            "  Linux: iptables -t nat -A POSTROUTING -s {}/{} -o <wan-if> -j MASQUERADE",
            cfg.tun.ip, cfg.tun.netmask
        );
    }
    #[cfg(target_os = "macos")]
    {
        info!("  macOS: sysctl -w net.inet.ip.forwarding=1");
        info!(
            "  macOS: configure pf NAT (nat on <wan-if> from {} -> (<wan-if>))",
            cfg.tun.ip
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Core regression for "occasional collapse to a few hundred kbit/s"**:
    /// the server must order a client's peers by the **client-declared slot**,
    /// not by ephemeral port. After a reconnect the new port can be lower than
    /// the surviving ones, so address order permutes the list while slot order
    /// stays correct. `lookup` feeds this list to the send path, whose index
    /// must match the client's `choose_slot` numbering or a QUIC connection's
    /// forward and reverse directions land on different TCP connections.
    #[test]
    fn lookup_orders_peers_by_declared_slot() {
        let mut learned = Learned::default();
        let ip: IpAddr = "10.9.0.2".parse().unwrap();
        let p0: SocketAddr = "192.0.2.9:40000".parse().unwrap();
        let p1: SocketAddr = "192.0.2.9:31000".parse().unwrap(); // reconnect, LOWER port
        let p2: SocketAddr = "192.0.2.9:41000".parse().unwrap();
        // Learn in slot order 0, 1, 2; address order is 1, 0, 2.
        for p in [p0, p1, p2] {
            learned.learn(ip, p, "");
        }
        learned.set_slot(p0, 0);
        learned.set_slot(p1, 1);
        learned.set_slot(p2, 2);

        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        for flow in 0..64u32 {
            let route = learned.lookup(ip, flow, now, ttl).unwrap();
            assert_eq!(route.peers, vec![p0, p1, p2], "flow {flow}");
            assert_eq!(route.preferred, route.peers[(flow % 3) as usize]);
        }
    }

    /// A reconnect re-announcing a slot on a new peer replaces the old binding,
    /// so the slot list stays one-to-one and no stale index survives.
    #[test]
    fn slot_reannounce_replaces_old_peer() {
        let mut learned = Learned::default();
        let ip: IpAddr = "10.9.0.2".parse().unwrap();
        let old: SocketAddr = "192.0.2.9:40001".parse().unwrap();
        let new: SocketAddr = "192.0.2.9:30001".parse().unwrap();
        learned.learn(ip, old, "");
        learned.set_slot(old, 1);
        learned.learn(ip, new, "");
        learned.set_slot(new, 1);
        assert!(!learned.slots.contains_key(&old));
        assert_eq!(learned.slots.get(&new), Some(&1));
    }

    /// A minimal but valid 20-byte IPv4 header with the given src/dst.
    fn ipv4_header(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45; // version 4, IHL 5 (20 bytes)
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    /// A minimal 40-byte IPv6 header with the given src/dst.
    fn ipv6_header(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60; // version 6
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn parses_v4_src_and_dst() {
        let p = ipv4_header([10, 7, 0, 2], [10, 7, 0, 1]);
        assert_eq!(ip_src(&p), Some("10.7.0.2".parse().unwrap()));
        assert_eq!(ip_dst(&p), Some("10.7.0.1".parse().unwrap()));
    }

    #[test]
    fn parses_v6_src_and_dst() {
        let src: std::net::Ipv6Addr = "fd07:7::2".parse().unwrap();
        let dst: std::net::Ipv6Addr = "fd42:cafe::1".parse().unwrap();
        let p = ipv6_header(src, dst);
        assert_eq!(ip_src(&p), Some(IpAddr::V6(src)));
        assert_eq!(ip_dst(&p), Some(IpAddr::V6(dst)));
    }

    #[test]
    fn rejects_too_short() {
        let p = vec![0x45u8; 10];
        assert_eq!(ip_src(&p), None);
        assert_eq!(ip_dst(&p), None);
        // A v6 version nibble with a truncated (v4-sized) header is invalid.
        let p = vec![0x60u8; 20];
        assert_eq!(ip_src(&p), None);
        assert_eq!(ip_dst(&p), None);
    }

    #[test]
    fn rejects_unknown_version() {
        let mut p = ipv4_header([1, 2, 3, 4], [5, 6, 7, 8]);
        p[0] = 0x50; // version 5
        assert_eq!(ip_src(&p), None);
        assert_eq!(ip_dst(&p), None);
    }

    fn learn_state() -> LearnState {
        LearnState {
            learned: Learned::default(),
            assigner: Assigner::new(
                Ipv4Addr::new(10, 77, 0, 1),
                Ipv4Addr::new(255, 255, 255, 0),
                None,
                Ipv4Addr::new(10, 77, 0, 2),
                [],
                Duration::from_secs(shadowvpn::assign::DEFAULT_ASSIGN_TTL_SECS),
                None,
            ),
            names: NameTable::with_server("vpn".into(), Ipv4Addr::new(10, 77, 0, 1), None),
            lease_ttl: Duration::from_secs(120),
        }
    }

    fn learn_routing() -> Shared {
        Arc::new(Mutex::new(Routing::Learn(Box::new(learn_state()))))
    }

    fn keepalive(ip: Option<Ipv4Addr>) -> Vec<u8> {
        match ip {
            None => vec![0x00],
            Some(ip) => {
                let mut v = vec![0x00];
                v.extend_from_slice(&ip.octets());
                v
            }
        }
    }

    const NODE_A: [u8; 16] = [
        0xc0, 0xff, 0xee, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ];

    #[test]
    fn learned_lookup_prefers_exact_client_over_subnet() {
        use shadowvpn::mesh::RouteApproval;

        let mut learned = Learned::default();
        let peer_a: SocketAddr = "198.51.100.1:1000".parse().unwrap();
        let peer_b: SocketAddr = "198.51.100.2:2000".parse().unwrap();
        let now = Instant::now();
        let ttl = Duration::from_secs(120);
        learned.learn("10.77.0.2".parse().unwrap(), peer_a, "");
        learned.subnets.advertise(
            peer_b,
            &["10.77.0.0/16".parse().unwrap()],
            &RouteApproval {
                auto: true,
                allowlist: vec![],
            },
            now,
        );

        // Exact client match beats the covering subnet route…
        assert_eq!(
            learned.lookup("10.77.0.2".parse().unwrap(), 0, now, ttl),
            Some(peer_a)
        );
        // …and everything else in the subnet goes to its advertiser.
        assert_eq!(
            learned.lookup("10.77.9.9".parse().unwrap(), 0, now, ttl),
            Some(peer_b)
        );
        assert_eq!(learned.lookup("192.0.2.1".parse().unwrap(), 0, now, ttl), None);
    }

    #[test]
    fn learned_lookup_ignores_expired_and_sweeper_drops() {
        let mut learned = Learned::default();
        let peer: SocketAddr = "198.51.100.1:1000".parse().unwrap();
        let ip: IpAddr = "10.77.0.2".parse().unwrap();
        learned.learn(ip, peer, "");
        let ttl = Duration::from_secs(120);
        assert_eq!(learned.lookup(ip, 0, Instant::now(), ttl), Some(peer));

        learned.clients.get_mut(&ip).unwrap().last_seen = Instant::now() - Duration::from_secs(121);
        let now = Instant::now();
        assert_eq!(learned.lookup(ip, 0, now, ttl), None);
        learned.expire_clients(ttl, now);
        assert!(learned.clients.is_empty());
    }

    #[test]
    fn control_handling_learns_and_replies_to_accepting_clients() {
        use shadowvpn::mesh::{RouteAdvert, RouteApproval};

        let routing = learn_routing();
        let approval = RouteApproval {
            auto: false,
            allowlist: vec!["192.168.200.0/24".parse().unwrap()],
        };
        let now = Instant::now();
        let router_peer: SocketAddr = "198.51.100.1:1000".parse().unwrap();
        let client_peer: SocketAddr = "198.51.100.2:2000".parse().unwrap();

        // The subnet router advertises one approved and one unapproved route
        // (and does not accept routes itself → no push back).
        let advert = RouteAdvert {
            tunnel_ip: "10.77.0.2".parse().unwrap(),
            tunnel_ip6: Some("fd07:7::2".parse().unwrap()),
            accept_routes: false,
            routes: vec![
                "192.168.200.0/24".parse().unwrap(),
                "10.99.0.0/16".parse().unwrap(),
            ],
        };
        assert_eq!(
            handle_control(&routing, &approval, router_peer, &advert.encode(), now),
            None
        );

        // An accepting client gets only the approved route, split-horizon.
        let advert = RouteAdvert {
            tunnel_ip: "10.77.0.3".parse().unwrap(),
            tunnel_ip6: None,
            accept_routes: true,
            routes: vec![],
        };
        let Control::RoutePush(push) =
            handle_control(&routing, &approval, client_peer, &advert.encode(), now)
                .expect("accepting client gets a push")
        else {
            panic!("expected RoutePush");
        };
        assert_eq!(push.routes, vec!["192.168.200.0/24".parse().unwrap()]);

        // Learning happened for v4 and v6 tunnel addresses, and the approved
        // subnet routes through the advertiser.
        let guard = routing.lock().unwrap();
        let Routing::Learn(state) = &*guard else {
            panic!("learning mode")
        };
        let ttl = state.lease_ttl;
        assert_eq!(
            state.learned.lookup("10.77.0.2".parse().unwrap(), 0, now, ttl),
            Some(router_peer)
        );
        assert_eq!(
            state.learned.lookup("fd07:7::2".parse().unwrap(), 0, now, ttl),
            Some(router_peer)
        );
        assert_eq!(
            state
                .learned
                .lookup("192.168.200.7".parse().unwrap(), 0, now, ttl),
            Some(router_peer)
        );
        // The unapproved route is not routable.
        assert_eq!(
            state.learned.lookup("10.99.1.1".parse().unwrap(), 0, now, ttl),
            None
        );
    }

    #[test]
    fn handle_control_learn_table() {
        use shadowvpn::mesh::{AssignReq, RouteAdvert, RouteApproval};

        let routing = learn_routing();
        let approval = RouteApproval {
            auto: false,
            allowlist: vec![],
        };
        let now = Instant::now();
        let peer: SocketAddr = "198.51.100.1:1000".parse().unwrap();
        let other: SocketAddr = "198.51.100.2:2000".parse().unwrap();
        let none = RouteApproval {
            auto: false,
            allowlist: vec![],
        };

        assert_eq!(
            handle_control(&routing, &approval, peer, &keepalive(None), now),
            None
        );
        {
            let guard = routing.lock().unwrap();
            let Routing::Learn(state) = &*guard else {
                panic!("learn")
            };
            assert!(state.learned.clients.is_empty());
        }

        let ip = Ipv4Addr::new(10, 77, 0, 9);
        assert_eq!(
            handle_control(&routing, &approval, peer, &keepalive(Some(ip)), now),
            None
        );
        {
            let guard = routing.lock().unwrap();
            let Routing::Learn(state) = &*guard else {
                panic!("learn")
            };
            assert_eq!(
                state.learned.lookup(IpAddr::V4(ip), 0, now, state.lease_ttl),
                Some(peer)
            );
        }

        let advert = RouteAdvert {
            tunnel_ip: Ipv4Addr::new(10, 77, 0, 10),
            tunnel_ip6: Some("fd07:7::a".parse().unwrap()),
            accept_routes: false,
            routes: vec![],
        };
        assert_eq!(
            handle_control(&routing, &approval, peer, &advert.encode(), now),
            None
        );

        let push = RoutePush { routes: vec![] };
        assert_eq!(
            handle_control(&routing, &approval, peer, &push.encode(), now),
            None
        );

        let client_assign = Assign {
            status: AssignStatus::Ok,
            tun_ip: Ipv4Addr::UNSPECIFIED,
            netmask: Ipv4Addr::UNSPECIFIED,
            peer_ip: Ipv4Addr::UNSPECIFIED,
            tun_ip6: None,
            plen6: 0,
            flags: 0,
            ttl_secs: 0,
        };
        assert_eq!(
            handle_control(&routing, &approval, peer, &client_assign.encode(), now),
            None
        );

        let req = AssignReq {
            flags: 0,
            node_id: NODE_A,
            hint_ip4: Ipv4Addr::new(10, 77, 0, 37),
            hint_ip6: None,
        };
        let Control::Assign(reply) =
            handle_control(&routing, &approval, peer, &req.encode(), now).expect("Assign")
        else {
            panic!("expected Assign");
        };
        assert_eq!(reply.status, AssignStatus::Ok);
        assert_eq!(reply.tun_ip, Ipv4Addr::new(10, 77, 0, 37));
        assert_eq!(reply.peer_ip, Ipv4Addr::new(10, 77, 0, 1));

        // Non-owner keepalive of the leased IP is not learned.
        assert_eq!(
            handle_control(
                &routing,
                &approval,
                other,
                &keepalive(Some(reply.tun_ip)),
                now
            ),
            None
        );
        {
            let guard = routing.lock().unwrap();
            let Routing::Learn(state) = &*guard else {
                panic!("learn")
            };
            assert_eq!(
                state
                    .learned
                    .lookup(IpAddr::V4(reply.tun_ip), 0, now, state.lease_ttl),
                Some(peer)
            );
            assert_eq!(state.assigner.node_for_peer(peer), Some(NODE_A));
            assert_eq!(state.assigner.node_for_peer(other), None);
        }

        assert_eq!(
            handle_control(&routing, &none, peer, &[0x00, 0x05, 0x00], now),
            None
        );
    }

    #[test]
    fn handle_control_nat_table() {
        use shadowvpn::mesh::AssignReq;

        let routing: Shared = Arc::new(Mutex::new(Routing::Nat(Nat::new(
            Ipv4Addr::new(10, 9, 0, 1),
            Ipv4Addr::new(255, 255, 255, 0),
            Duration::from_secs(120),
        ))));
        let approval = RouteApproval {
            auto: false,
            allowlist: vec![],
        };
        let now = Instant::now();
        let peer: SocketAddr = "198.51.100.1:1000".parse().unwrap();

        assert_eq!(
            handle_control(
                &routing,
                &approval,
                peer,
                &keepalive(Some(Ipv4Addr::new(10, 9, 0, 2))),
                now
            ),
            None
        );

        let req = AssignReq {
            flags: 0,
            node_id: NODE_A,
            hint_ip4: Ipv4Addr::UNSPECIFIED,
            hint_ip6: None,
        };
        let Control::Assign(reply) =
            handle_control(&routing, &approval, peer, &req.encode(), now).expect("NatMode")
        else {
            panic!("expected Assign");
        };
        assert_eq!(reply.status, AssignStatus::NatMode);
        assert!(reply.tun_ip.is_unspecified());

        let advert = shadowvpn::mesh::RouteAdvert {
            tunnel_ip: Ipv4Addr::new(10, 9, 0, 2),
            tunnel_ip6: None,
            accept_routes: true,
            routes: vec![],
        };
        assert_eq!(
            handle_control(&routing, &approval, peer, &advert.encode(), now),
            None
        );
    }

    #[test]
    fn maybe_learn_v4_and_v6_require_by_peer_owner() {
        let mut state = LearnState {
            learned: Learned::default(),
            assigner: Assigner::new(
                Ipv4Addr::new(10, 77, 0, 1),
                Ipv4Addr::new(255, 255, 255, 0),
                Some("fd07:7::1/64".parse().unwrap()),
                Ipv4Addr::new(10, 77, 0, 2),
                [],
                Duration::from_secs(shadowvpn::assign::DEFAULT_ASSIGN_TTL_SECS),
                None,
            ),
            names: NameTable::new(),
            lease_ttl: Duration::from_secs(120),
        };
        let peer: SocketAddr = "198.51.100.1:1000".parse().unwrap();
        let other: SocketAddr = "198.51.100.2:2000".parse().unwrap();
        let req = shadowvpn::mesh::AssignReq {
            flags: shadowvpn::mesh::FLAG_WANT_IP6,
            node_id: NODE_A,
            hint_ip4: Ipv4Addr::new(10, 77, 0, 37),
            hint_ip6: None,
        };
        let (reply, _) = state.assigner.allocate(&req, peer, SystemTime::now());
        assert_eq!(reply.tun_ip, Ipv4Addr::new(10, 77, 0, 37));
        let ip6 = reply.tun_ip6.expect("embedded v6");

        maybe_learn(
            &mut state.learned,
            &state.assigner,
            IpAddr::V4(reply.tun_ip),
            other,
            "",
        );
        maybe_learn(
            &mut state.learned,
            &state.assigner,
            IpAddr::V6(ip6),
            other,
            "",
        );
        assert!(state.learned.clients.is_empty());

        maybe_learn(
            &mut state.learned,
            &state.assigner,
            IpAddr::V4(reply.tun_ip),
            peer,
            "",
        );
        maybe_learn(
            &mut state.learned,
            &state.assigner,
            IpAddr::V6(ip6),
            peer,
            "",
        );
        let now = Instant::now();
        assert_eq!(
            state
                .learned
                .lookup(IpAddr::V4(reply.tun_ip), 0, now, state.lease_ttl),
            Some(peer)
        );
        assert_eq!(
            state.learned.lookup(IpAddr::V6(ip6), 0, now, state.lease_ttl),
            Some(peer)
        );
    }

    #[test]
    fn encode_control_dispatches_push_and_assign() {
        let push = RoutePush {
            routes: vec!["192.168.1.0/24".parse().unwrap()],
        };
        assert_eq!(
            encode_control(&Control::RoutePush(push.clone())),
            push.encode()
        );
        let assign = nat_mode_assign();
        assert_eq!(
            encode_control(&Control::Assign(assign.clone())),
            assign.encode()
        );
        let peers = shadowvpn::mesh::PeerPush {
            peers: vec![shadowvpn::mesh::PeerEntry {
                name: "vpn".into(),
                ip4: Ipv4Addr::new(10, 77, 0, 1),
                ip6: None,
            }],
        };
        assert_eq!(
            encode_control(&Control::PeerPush(peers.clone())),
            peers.encode()
        );
    }

    #[test]
    fn name_advert_learns_and_pushes_peers() {
        use shadowvpn::mesh::NameAdvert;

        let routing = learn_routing();
        let approval = RouteApproval {
            auto: false,
            allowlist: vec![],
        };
        let now = Instant::now();
        let peer: SocketAddr = "198.51.100.1:1000".parse().unwrap();
        let advert = NameAdvert {
            want_peers: true,
            tunnel_ip: "10.77.0.5".parse().unwrap(),
            tunnel_ip6: None,
            name: "laptop".into(),
        };
        let Control::PeerPush(push) =
            handle_control(&routing, &approval, peer, &advert.encode(), now)
                .expect("want-peers advert gets a push")
        else {
            panic!("expected PeerPush");
        };
        // Server name + this client.
        assert!(push.peers.iter().any(|p| p.name == "vpn"));
        assert!(push
            .peers
            .iter()
            .any(|p| p.name == "laptop" && p.ip4 == Ipv4Addr::new(10, 77, 0, 5)));

        // Refresh is quiet but still pushed.
        let Control::PeerPush(_) = handle_control(&routing, &approval, peer, &advert.encode(), now)
            .expect("refresh still pushed")
        else {
            panic!("expected PeerPush");
        };
    }
}
