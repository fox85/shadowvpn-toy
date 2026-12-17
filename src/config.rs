//! Configuration for the ShadowVPN server and client.
//!
//! Configuration can come from a JSON file ([`FileConfig`], loaded with
//! [`FileConfig::load`]) and/or from command-line flags ([`ServerArgs`] /
//! [`ClientArgs`], parsed with `clap`). The binaries call
//! [`ServerArgs::resolve`] / [`ClientArgs::resolve`] to merge the two into a
//! fully validated [`ServerConfig`] / [`ClientConfig`], where CLI flags take
//! precedence over file values.
//!
//! # Example JSON
//!
//! ```json
//! {
//!   "server": "0.0.0.0:8388",
//!   "password": "correct horse battery staple",
//!   "cipher": "chacha20-poly1305",
//!   "transport": "udp",
//!   "tun_name": "utun7",
//!   "tun_ip": "10.9.0.1",
//!   "tun_netmask": "255.255.255.0",
//!   "peer_ip": "10.9.0.2",
//!   "mtu": 1400
//! }
//! ```

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use log::{info, warn};
use serde::{Deserialize, Serialize};

use crate::assign::DEFAULT_ASSIGN_TTL_SECS;
use crate::crypto::Cipher;
use crate::magic::{self, DEFAULT_SUFFIX};
use crate::mesh::{
    canonical, AssignReq, NameAdvert, RouteAdvert, RouteApproval, FLAG_WANT_IP6, MAX_ROUTES,
};
use crate::policy::{Mode, PolicyConfig};
use crate::pool::host_range;
use crate::protocol::{DEFAULT_TUN_MTU, DEFAULT_TUN_MTU_TCP};
use crate::net::{DEFAULT_TCP_WINDOW_MB, MAX_TCP_WINDOW_MB};
use crate::transport::{
    DEFAULT_ORDERED_ROTATE, DEFAULT_PADDING_MAX, DEFAULT_UNORDERED_ROTATE, MAX_PADDING,
};
use crate::state::default_client_state_path;

/// Default cipher used when none is specified.
pub const DEFAULT_CIPHER: &str = "chacha20-poly1305";

/// Default carrier protocol used when `transport` is not configured.
///
/// UDP is the historical ShadowVPN carrier and stays the default so existing
/// configs keep working untouched.
pub const DEFAULT_TRANSPORT: TransportKind = TransportKind::Udp;

/// Carrier protocol the tunnel runs over: UDP (datagram) or TCP (stream).
///
/// The two carry the *same* frames — one IP packet per frame — but they differ
/// in how a frame is delimited:
///
/// * [`TransportKind::Udp`] — one datagram is one frame; the kernel preserves
///   the boundary.
/// * [`TransportKind::Tcp`] — a byte stream has no boundaries, so ShadowVPN
///   prefixes each frame with a 2-byte big-endian length (see
///   [`crate::transport`]).
///
/// Both ends must be configured with the same value: a UDP sender and a TCP
/// receiver cannot understand each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    /// Encrypted/unencrypted frames carried one-per-UDP-datagram (default).
    #[default]
    Udp,
    /// The same frames carried on a TCP stream with a 2-byte length prefix.
    Tcp,
}

impl TransportKind {
    /// Parse a transport name (`"udp"` / `"tcp"`, case-insensitive).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "udp" => Some(Self::Udp),
            "tcp" => Some(Self::Tcp),
            _ => None,
        }
    }

    /// Canonical config-file / CLI value for this transport.
    pub fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    /// True when the carrier is a byte stream that needs explicit framing.
    pub fn is_tcp(self) -> bool {
        matches!(self, Self::Tcp)
    }
}

impl std::fmt::Display for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Default number of parallel TCP connections a client opens (`transport: "tcp"`).
///
/// A single TCP connection's throughput is capped by its receive window divided
/// by the RTT; four connections let the client use four windows' worth, which is
/// what gets a long-fat path past a hundred megabits. Ignored on UDP, where
/// there are no connections — and forced to 1 in server NAT mode, which keys
/// clients by endpoint.
pub const DEFAULT_SUBFLOWS: usize = 4;

/// Upper bound on `subflows`. Past ~16 the per-connection overhead outweighs
/// the extra window, and the server caps its per-client endpoint table anyway.
pub const MAX_SUBFLOWS: usize = 16;

/// Default TUN netmask (a /24).
pub const DEFAULT_NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

/// Default address the optional split-DNS UDP stub listens on. Host DNS is
/// intercepted on the TUN (UDP/53); the OS resolver is not rewritten.
pub const DEFAULT_DNS_LISTEN: &str = "127.0.0.1:53";

/// Default domestic / direct DNS upstream (114DNS).
pub const DEFAULT_DNS_LOCAL: &str = "114.114.114.114:53";

/// Default clean DNS upstream, reached through the tunnel (Google DNS).
pub const DEFAULT_DNS_REMOTE: &str = "8.8.8.8:53";

/// Default GeoIP country code selected for the China set.
pub const DEFAULT_GEOIP_COUNTRY: &str = "CN";

/// Default file name for the persisted DNS cache (placed next to the binary).
pub const DEFAULT_CACHE_FILE_NAME: &str = "dns-cache.json";

/// File name of a GeoLite2 country database shipped alongside the client
/// binary. In chinadns mode, when the config supplies neither a `chnroute` nor
/// a `geoip` path, the client auto-discovers this file next to its own
/// executable (how the desktop `.app` and Windows packages bundle it), so the
/// China IP set works out of the box with no explicit path.
pub const DEFAULT_GEOIP_DB_NAME: &str = "GeoLite2-Country.mmdb";

/// File name of a gfwlist domain-suffix list shipped alongside the client
/// binary. When the config supplies no `gfwlist` path, the client auto-discovers
/// this file next to its own executable — as the routing list in gfwlist mode,
/// and as the force-tunnel override in chinadns mode (matching the iOS client).
pub const DEFAULT_GFWLIST_NAME: &str = "gfwlist.txt";

/// Default per-query DNS upstream timeout, in milliseconds.
pub const DEFAULT_DNS_TIMEOUT_MS: u64 = 3000;

/// Default idle time-to-live for a client's NAT mapping, in seconds. A mapping
/// is refreshed by any traffic (data or keepalive) from the client and reclaimed
/// once idle for longer than this — comfortably above the client's default
/// keepalive interval ([`DEFAULT_KEEPALIVE_SECS`]).
pub const DEFAULT_LEASE_TTL_SECS: u64 = 120;

/// Default client keepalive interval, in seconds. Consumer routers commonly
/// expire idle UDP NAT mappings in as little as ~20 seconds; a keepalive
/// slower than that rebinds the flow to a new source port on every idle gap
/// (churning the server's per-client NAT and dropping in-flight replies), so
/// the default sits safely below it.
pub const DEFAULT_KEEPALIVE_SECS: u64 = 15;

/// Errors raised while loading or validating configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The JSON config file could not be read.
    #[error("failed to read config file {path}: {source}")]
    Read {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying IO error.
        #[source]
        source: std::io::Error,
    },

    /// The JSON config file could not be parsed.
    #[error("failed to parse config file {path}: {source}")]
    Parse {
        /// Path that failed to parse.
        path: PathBuf,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// A required field was missing from both the file and the CLI flags.
    #[error("missing required configuration field: {0}")]
    Missing(&'static str),

    /// The cipher name was not recognized.
    #[error(transparent)]
    Cipher(#[from] crate::crypto::CryptoError),

    /// A policy-routing value was invalid (e.g. an unknown mode).
    #[error(transparent)]
    Policy(#[from] crate::policy::PolicyError),

    /// A field had an invalid value (e.g. an unparsable socket address).
    #[error("invalid value for {field}: {message}")]
    Invalid {
        /// Field name.
        field: &'static str,
        /// Human-readable explanation.
        message: String,
    },
}

/// The JSON config file schema, shared by server and client.
///
/// All fields are optional so that any subset can live in the file and the rest
/// can be supplied on the command line. Field semantics differ slightly between
/// server and client (see [`ServerConfig`] / [`ClientConfig`]).
///
/// `None` fields are omitted on serialization (`skip_serializing_if`) so an
/// exported config — and the `shadowvpn://` URI built from it — stays compact and
/// matches the hand-written configs, which simply leave unused keys out. Missing
/// keys deserialize back to `None`.
///
/// When adding a field, also add the same key to
/// `desktop/src-tauri/src/profiles.rs` `ProfileConfig` (`deny_unknown_fields`).
/// The GUI crate does not depend on this one; a missing key rejects a CLI-written
/// or hand-edited profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Server `host:port`. On the server this is the bind/listen address; on
    /// the client this is the remote address to connect to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,

    /// Pre-shared password; the AEAD master key is derived from it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,

    /// AEAD cipher name (e.g. `"aes-256-gcm"`), or `"none"` for no encryption.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,

    /// Number of parallel TCP connections the client opens (default
    /// [`DEFAULT_SUBFLOWS`], max [`MAX_SUBFLOWS`]). Ignored on UDP and on the
    /// server. Must match the server's expectation only in the sense that the
    /// server learns as many endpoints as the client opens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subflows: Option<usize>,

    /// Upper bound on the random padding appended to each TCP frame, in bytes
    /// (0 disables). Must match the other end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub padding: Option<usize>,

    /// Packet-processing workers per direction. Overrides the CPU-derived
    /// default; mainly a tuning/diagnostic knob.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workers: Option<usize>,

    /// TCP socket buffer per subflow, in MiB. Governs the single-subflow
    /// ceiling: `rate <= window / RTT`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_window_mb: Option<usize>,

    /// Packets per rotation run for ordered (inner TCP) flows. `0` pins each
    /// flow to one subflow — the stable default. Raise it only if
    /// `window / RTT` is the binding constraint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_rotate_every: Option<u32>,

    /// Packets per in-order run for unordered (inner UDP / QUIC / video)
    /// flows. Default `0`: pin each flow to one subflow for **zero
    /// reordering** — the behaviour that keeps QUIC video smooth when
    /// `window / RTT` already exceeds the target. Set to 64 (or larger) only
    /// when a single subflow's window is the limiter: one stream then walks
    /// every subflow so their windows add up, at the cost of one bulk
    /// reorder per run boundary. Values below 16 reorder continuously and
    /// make QUIC collapse its cwnd.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_rotate_every: Option<u32>,

    /// Seconds between TCP reconnect attempts (client only). `0` uses the
    /// default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconnect_interval: Option<u64>,

    /// Consecutive failed TCP reconnect attempts before the client gives up
    /// (client only). `0` retries forever, which is the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconnect_max: Option<u32>,
    /// Carrier protocol: `"udp"` (default) or `"tcp"`. Must match the other end.
    ///
    /// With `"tcp"` the same frames are carried on a TCP stream, each prefixed
    /// with a 2-byte big-endian length. The server listens with `listen(2)` and
    /// the client dials; everything above the carrier (crypto, TUN, mesh) is
    /// unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,

    /// Optional explicit TUN interface name (e.g. `utun7` / `tun0`). If unset,
    /// the OS picks a name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_name: Option<String>,

    /// Local IPv4 address assigned to the TUN interface.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_ip: Option<Ipv4Addr>,

    /// IPv4 netmask for the TUN interface.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_netmask: Option<Ipv4Addr>,

    /// Peer / point-to-point destination IPv4 address inside the tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_ip: Option<Ipv4Addr>,

    /// Optional IPv6 address + prefix for the TUN interface (CIDR form, e.g.
    /// `"fd07:7::2/64"`). Give every node an address in one shared ULA prefix
    /// so IPv6 subnet routes have an in-tunnel source/return address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun_ip6: Option<Ipv6Network>,

    /// TUN interface MTU.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,

    /// Carrier obfuscation: `"none"` (default), `"quic"` (wrap datagrams to
    /// look like QUIC/HTTP3 short-header packets), or `"base64"` (printable
    /// ASCII payload). Must match the other end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfs: Option<String>,

    /// Server-only: NAT multiple clients (each identified by its UDP endpoint)
    /// onto distinct internal IPs from the TUN subnet, so every client can share
    /// one static config. Ignored by the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nat: Option<bool>,

    /// Server-only: idle time-to-live for a client's NAT mapping, in seconds
    /// (default [`DEFAULT_LEASE_TTL_SECS`]). Ignored by the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_ttl_secs: Option<u64>,

    /// Server-only: IPv4 CIDR the assigner may hand out (must be a subset of
    /// the TUN network). Allocator-only; the Assign reply still carries the
    /// TUN netmask. Ignored by the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assign_pool: Option<IpNetwork>,

    /// Server-only: extra IPv4s never auto-assigned (unioned with `peer_ip`).
    /// Ignored by the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reserved_ips: Option<Vec<Ipv4Addr>>,

    /// Server-only: idle time-to-live for an assignment lease, in seconds
    /// (default [`DEFAULT_ASSIGN_TTL_SECS`]). Ignored by the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assign_ttl_secs: Option<u64>,

    /// Server-only: assignment lease persist path. `"-"` disables. Default is
    /// next to `--config`, else `/var/lib/shadowvpn/leases.json` (Windows:
    /// `%PROGRAMDATA%\shadowvpn\leases.json`). Ignored by the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_file: Option<String>,

    /// Client-only: keepalive interval in seconds (default
    /// [`DEFAULT_KEEPALIVE_SECS`]). Must stay below the shortest UDP NAT
    /// timeout on the path or the flow rebinds to a new source port whenever
    /// it goes idle. Ignored by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u64>,

    /// Client-only: persisted `node_id` + last assignment. Default is
    /// [`default_client_state_path`]. Ignored by the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_file: Option<String>,

    // --- Mesh subnet routing (Tailscale-like) -------------------------------
    /// Client-only: subnets behind this client to advertise to the server
    /// (IPv4/IPv6 CIDRs). The server relays matching traffic here once the
    /// route is approved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advertise_routes: Option<Vec<IpNetwork>>,

    /// Client-only: accept subnet routes pushed by the server and install them
    /// onto the TUN interface (removed again on exit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_routes: Option<bool>,

    /// Server-only: allowlist of CIDRs whose sub-networks are approved when a
    /// client advertises them. Advertised routes outside it are held as
    /// "awaiting approval" and never routed or pushed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approve_routes: Option<Vec<IpNetwork>>,

    /// Server-only: approve every advertised route (no allowlist needed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_approve_routes: Option<bool>,

    // --- Client-only policy routing (ignored by the server) ----------------
    /// Policy-routing mode: `full` (default), `gfwlist`, or `chinadns`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,

    /// Address the split-DNS proxy listens on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_listen: Option<String>,

    /// Domestic / direct DNS upstream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_local: Option<String>,

    /// Clean DNS upstream (reached through the tunnel).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_remote: Option<String>,

    /// Path to the gfwlist domain file (gfwlist mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gfwlist: Option<PathBuf>,

    /// Path to the China route (CIDR) file (chinadns / chnroute mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chnroute: Option<PathBuf>,

    /// Comma-separated IPv4 addresses and/or CIDR ranges that must stay on the
    /// **direct** path in `chnroute` mode — typically the VPN server's public
    /// IP. Bare addresses count as `/32`. Takes precedence over the chnroute /
    /// GeoIP set: these ranges are excluded even when they fall outside it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub precluded_ips: Option<String>,

    /// Path to a GeoLite2/GeoIP2 country database (chinadns mode); when set, the
    /// China set is built from it instead of `chnroute`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip: Option<PathBuf>,

    /// ISO 3166-1 alpha-2 country code to select from the GeoIP database.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip_country: Option<String>,

    /// Ignored. Legacy OS-resolver takeover; DNS is intercepted on the TUN.
    /// Kept so old configs still parse (`deny_unknown_fields`).
    #[serde(default, skip_serializing)]
    pub set_dns: Option<bool>,

    /// Domains to pre-resolve into the cache on startup. Absent uses a built-in
    /// list of common domains; an empty list disables pre-warming.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prewarm: Option<Vec<String>>,

    /// Where to persist the DNS cache across restarts. Absent uses the default
    /// path; set to disable via `--no-cache-persist`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_file: Option<String>,

    /// Per-query DNS upstream timeout, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_timeout_ms: Option<u64>,

    /// Magic DNS hostname (single label). Default: sanitized OS hostname.
    /// Not carried in a URI/QR — cloning a share must not clone identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,

    /// Client-only: answer joined-peer hostnames locally (default `true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_dns: Option<bool>,

    /// Client-only: suffix for Magic DNS names (default `svpn`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_dns_suffix: Option<String>,
}

impl FileConfig {
    /// Load and parse a JSON config file from `path`.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_slice(&bytes).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }
}

/// Settings for the TUN interface, resolved and validated.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Explicit interface name, or `None` to let the OS choose.
    pub name: Option<String>,
    /// Local IPv4 address on the interface.
    pub ip: Ipv4Addr,
    /// IPv4 netmask.
    pub netmask: Ipv4Addr,
    /// Peer / point-to-point destination address inside the tunnel.
    pub peer_ip: Ipv4Addr,
    /// Optional IPv6 address + prefix on the interface (mesh IPv6 routing).
    pub ip6: Option<Ipv6Network>,
    /// Interface MTU.
    pub mtu: u16,
}

/// Fully resolved, validated server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Address to bind the socket to (`host:port`).
    pub listen: String,
    /// Carrier protocol: UDP (datagram) or TCP (stream, length-prefixed).
    pub transport: TransportKind,
    /// Upper bound on random per-frame padding on the TCP carrier (0 disables).
    /// Must match the client: enabling it changes the frame layout.
    pub padding: usize,
    /// TCP socket buffer per subflow, in bytes (`tcp_window_mb` resolved).
    pub tcp_window: usize,
    /// Packets per rotation run for ordered flows; `0` pins.
    pub tcp_rotate_every: u32,
    /// Packets per rotation run for unordered (QUIC / video) flows; `0` pins.
    pub udp_rotate_every: u32,
    /// Packet-processing workers per direction (AEAD + routing).
    pub workers: usize,
    /// Negotiated AEAD cipher (`Cipher::None` disables encryption).
    pub cipher: Cipher,
    /// `EVP_BytesToKey`-derived master key (length == `cipher.key_len()`).
    pub master_key: Vec<u8>,
    /// TUN interface settings.
    pub tun: TunConfig,
    /// Carrier obfuscation name (`"quic"` | `"base64"`), or `None` for plain.
    pub obfs: Option<String>,
    /// NAT multiple clients onto distinct internal IPs (keyed by UDP endpoint).
    pub nat: bool,
    /// Idle time-to-live for a client's NAT mapping (reclamation threshold).
    /// Also the expiry for advertised subnet routes whose owner went quiet,
    /// and for learned inner-IP → UDP mappings.
    pub lease_ttl: Duration,
    /// Approval policy for client-advertised subnet routes.
    pub route_approval: RouteApproval,
    /// Allocator-only IPv4 CIDR (canonical). `None` means the full TUN host range.
    pub assign_pool: Option<Ipv4Network>,
    /// IPv4s never auto-assigned. Always includes [`TunConfig::peer_ip`].
    pub reserved_ips: Vec<Ipv4Addr>,
    /// Idle time before an assignment lease is reclaimed.
    pub assign_ttl: Duration,
    /// Assignment lease persist path. `None` disables persistence (`lease_file: "-"`).
    pub lease_file: Option<PathBuf>,
    /// Magic DNS hostname published as this server's tunnel address.
    pub hostname: String,
}

/// Fully resolved, validated client configuration.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Remote server address to connect to (`host:port`).
    pub server: String,
    /// Carrier protocol: UDP (datagram) or TCP (stream, length-prefixed).
    /// Must match the server.
    pub transport: TransportKind,
    /// Parallel TCP connections to open when `transport` is TCP. Always 1 on
    /// UDP (no connections) and in server NAT mode (clients keyed by endpoint).
    pub subflows: usize,
    /// Upper bound on random per-frame padding on the TCP carrier (0 disables).
    /// Ignored on UDP.
    pub padding: usize,
    /// Packet-processing workers per direction (AEAD + DNS intercept).
    pub workers: usize,
    /// TCP socket buffer per subflow, in bytes (`tcp_window_mb` resolved).
    pub tcp_window: usize,
    /// Packets per rotation run for ordered flows; `0` pins.
    pub tcp_rotate_every: u32,
    /// Packets per rotation run for unordered (QUIC / video) flows; `0` pins.
    pub udp_rotate_every: u32,
    /// Seconds between TCP reconnect attempts; `0` uses the default.
    pub reconnect_interval: u64,
    /// Consecutive failed reconnects before giving up; `0` retries forever.
    pub reconnect_max: u32,
    /// Negotiated AEAD cipher (`Cipher::None` disables encryption).
    pub cipher: Cipher,
    /// `EVP_BytesToKey`-derived master key (length == `cipher.key_len()`).
    pub master_key: Vec<u8>,
    /// TUN interface settings.
    pub tun: TunConfig,
    /// Both `tun_ip` and `peer_ip` were omitted; the server assigns them.
    pub auto_tun: bool,
    /// `auto_tun` and no file/CLI `tun_ip6` (computed before any cache overlay).
    pub want_ip6: bool,
    /// Persisted `node_id` + last assignment. Always set after [`ClientArgs::resolve`].
    pub state_file: Option<PathBuf>,
    /// Policy-routing settings (mode `full` means no policy routing).
    pub policy: PolicyConfig,
    /// Carrier obfuscation name (`"quic"` | `"base64"`), or `None` for plain.
    /// Must match the server.
    pub obfs: Option<String>,
    /// Interval between keepalive datagrams.
    pub keepalive: Duration,
    /// Subnets behind this client to advertise to the server.
    pub advertise_routes: Vec<IpNetwork>,
    /// Whether to accept and install subnet routes pushed by the server.
    pub accept_routes: bool,
    /// This client's Magic DNS hostname (sanitized single label).
    pub hostname: String,
    /// Answer joined-peer hostnames from the local peer table.
    pub magic_dns: bool,
    /// Suffix for Magic DNS names (`laptop` and `laptop.<suffix>`).
    pub magic_dns_suffix: String,
}

/// Command-line arguments for `shadowvpn-server`.
///
/// Every option overrides the corresponding JSON field when present.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "shadowvpn-server",
    about = "ShadowVPN server: terminates the encrypted UDP tunnel onto a TUN device."
)]
pub struct ServerArgs {
    /// Path to a JSON config file. CLI flags override its values.
    #[arg(short = 'c', long = "config")]
    pub config: Option<PathBuf>,

    /// UDP address to listen on, e.g. `0.0.0.0:8388`.
    #[arg(short = 'l', long = "listen")]
    pub listen: Option<String>,

    /// Pre-shared password.
    #[arg(short = 'k', long = "password")]
    pub password: Option<String>,

    /// AEAD cipher: aes-128-gcm | aes-256-gcm | chacha20-poly1305 | none.
    #[arg(short = 'm', long = "cipher")]
    pub cipher: Option<String>,

    /// Carrier protocol: udp | tcp. Must match the client.
    #[arg(short = 't', long = "transport", value_name = "udp|tcp")]
    pub transport: Option<String>,

    /// Upper bound on random per-frame padding on the TCP carrier (0 disables).
    /// Must match the client: enabling it changes the frame layout.
    #[arg(long = "padding")]
    pub padding: Option<usize>,

    /// Packet-processing workers per direction (default: derived from CPU
    /// count). Raise it if AEAD is the bottleneck; lower it if the workers
    /// mostly contend.
    #[arg(long = "workers", value_name = "N")]
    pub workers: Option<usize>,

    /// TCP socket buffer per subflow, in MiB (default 4). Governs the
    /// single-subflow ceiling: `rate <= window / RTT`. Raise it for
    /// long-RTT paths (also raise net.core.rmem_max / wmem_max).
    #[arg(long = "tcp-window-mb", value_name = "MB")]
    pub tcp_window_mb: Option<usize>,

    /// Packets per rotation run for ordered (inner TCP) flows (default 0,
    /// i.e. pinned). Raise only if `window / RTT` is the limiter.
    #[arg(long = "tcp-rotate-every", value_name = "N")]
    pub tcp_rotate_every: Option<u32>,

    /// Packets per in-order run for unordered (QUIC / video / UDP) flows
    /// (default 0 = pin, zero reordering). Set 64+ only when a single
    /// subflow's `window / RTT` is the limiter; values below 16 reorder
    /// too frequently and make QUIC collapse its cwnd.
    #[arg(long = "udp-rotate-every", value_name = "N")]
    pub udp_rotate_every: Option<u32>,

    /// Explicit TUN interface name.
    #[arg(long = "tun-name")]
    pub tun_name: Option<String>,

    /// Local IPv4 address for the TUN interface.
    #[arg(long = "tun-ip")]
    pub tun_ip: Option<Ipv4Addr>,

    /// IPv4 netmask for the TUN interface.
    #[arg(long = "tun-netmask")]
    pub tun_netmask: Option<Ipv4Addr>,

    /// Peer (client) IPv4 address inside the tunnel.
    #[arg(long = "peer-ip")]
    pub peer_ip: Option<Ipv4Addr>,

    /// IPv6 address + prefix for the TUN interface (e.g. fd07:7::1/64).
    #[arg(long = "tun-ip6")]
    pub tun_ip6: Option<Ipv6Network>,

    /// TUN interface MTU.
    #[arg(long = "mtu")]
    pub mtu: Option<u16>,

    /// NAT multiple clients (by UDP endpoint) onto distinct internal IPs so they
    /// can share one static config.
    #[arg(long = "nat")]
    pub nat: bool,

    /// Idle time-to-live for a client's NAT mapping, in seconds.
    #[arg(long = "lease-ttl-secs")]
    pub lease_ttl_secs: Option<u64>,

    /// Approve advertised routes covered by these CIDRs (comma-separated).
    #[arg(long = "approve-routes", value_delimiter = ',')]
    pub approve_routes: Option<Vec<IpNetwork>>,

    /// Approve every route clients advertise (Tailscale "approve all").
    #[arg(long = "auto-approve-routes")]
    pub auto_approve_routes: bool,

    /// IPv4 CIDR the assigner may hand out (subset of the TUN network).
    #[arg(long = "assign-pool")]
    pub assign_pool: Option<IpNetwork>,

    /// Extra IPv4s never auto-assigned (unioned with `--peer-ip`).
    #[arg(long = "reserved-ips", value_delimiter = ',')]
    pub reserved_ips: Option<Vec<Ipv4Addr>>,

    /// Idle time-to-live for an assignment lease, in seconds (default 604800).
    #[arg(long = "assign-ttl-secs")]
    pub assign_ttl_secs: Option<u64>,

    /// Assignment lease persist path. "-" disables persistence.
    #[arg(long = "lease-file")]
    pub lease_file: Option<String>,

    /// Magic DNS hostname published as this server's tunnel address
    /// (default: sanitized OS hostname).
    #[arg(long = "hostname")]
    pub hostname: Option<String>,
}

/// Command-line arguments for `shadowvpn-client`.
///
/// Every option overrides the corresponding JSON field when present.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "shadowvpn-client",
    about = "ShadowVPN client: tunnels TUN traffic to the server over encrypted UDP."
)]
pub struct ClientArgs {
    /// Path to a JSON config file. CLI flags override its values.
    #[arg(short = 'c', long = "config")]
    pub config: Option<PathBuf>,

    /// Remote server address to connect to, e.g. `vpn.example.com:8388`.
    #[arg(short = 's', long = "server")]
    pub server: Option<String>,

    /// Pre-shared password.
    #[arg(short = 'k', long = "password")]
    pub password: Option<String>,

    /// AEAD cipher: aes-128-gcm | aes-256-gcm | chacha20-poly1305 | none.
    #[arg(short = 'm', long = "cipher")]
    pub cipher: Option<String>,

    /// Carrier protocol: udp | tcp. Must match the server.
    #[arg(short = 't', long = "transport", value_name = "udp|tcp")]
    pub transport: Option<String>,

    /// Parallel TCP connections to open (transport=tcp only, default
    /// DEFAULT_SUBFLOWS, max MAX_SUBFLOWS). Raises aggregate throughput on
    /// high-bandwidth-delay-product paths.
    #[arg(long = "subflows", value_name = "N")]
    pub subflows: Option<usize>,

    /// Upper bound on random padding appended to each TCP frame, in bytes
    /// (default DEFAULT_PADDING_MAX, 0 disables). Must match the other end.
    #[arg(long = "padding", value_name = "N")]
    pub padding: Option<usize>,

    /// Packet-processing workers per direction (default: derived from CPU
    /// count). Raise it if AEAD is the bottleneck; lower it if the workers
    /// mostly contend.
    #[arg(long = "workers", value_name = "N")]
    pub workers: Option<usize>,

    /// TCP socket buffer per subflow, in MiB (default 4). Governs the
    /// single-subflow ceiling: `rate <= window / RTT`. Raise it for
    /// long-RTT paths (also raise net.core.rmem_max / wmem_max).
    #[arg(long = "tcp-window-mb", value_name = "MB")]
    pub tcp_window_mb: Option<usize>,

    /// Packets per rotation run for ordered (inner TCP) flows (default 0,
    /// i.e. pinned). Raise only if `window / RTT` is the limiter.
    #[arg(long = "tcp-rotate-every", value_name = "N")]
    pub tcp_rotate_every: Option<u32>,

    /// Packets per in-order run for unordered (QUIC / video / UDP) flows
    /// (default 0 = pin, zero reordering). Set 64+ only when a single
    /// subflow's `window / RTT` is the limiter; values below 16 reorder
    /// too frequently and make QUIC collapse its cwnd.
    #[arg(long = "udp-rotate-every", value_name = "N")]
    pub udp_rotate_every: Option<u32>,


    /// Seconds to wait between TCP reconnect attempts (default 5).
    #[arg(long = "reconnect-interval", value_name = "SECS")]
    pub reconnect_interval: Option<u64>,

    /// Give up after this many consecutive failed TCP reconnects (default 0,
    /// which retries forever).
    #[arg(long = "reconnect-max", value_name = "N")]
    pub reconnect_max: Option<u32>,
    /// Explicit TUN interface name.
    #[arg(long = "tun-name")]
    pub tun_name: Option<String>,

    /// Local IPv4 address for the TUN interface.
    #[arg(long = "tun-ip")]
    pub tun_ip: Option<Ipv4Addr>,

    /// IPv4 netmask for the TUN interface.
    #[arg(long = "tun-netmask")]
    pub tun_netmask: Option<Ipv4Addr>,

    /// Peer (server) IPv4 address inside the tunnel.
    #[arg(long = "peer-ip")]
    pub peer_ip: Option<Ipv4Addr>,

    /// IPv6 address + prefix for the TUN interface (e.g. fd07:7::2/64).
    #[arg(long = "tun-ip6")]
    pub tun_ip6: Option<Ipv6Network>,

    /// TUN interface MTU.
    #[arg(long = "mtu")]
    pub mtu: Option<u16>,

    /// Subnets behind this client to advertise to the server (comma-separated
    /// IPv4/IPv6 CIDRs), e.g. 192.168.200.0/24,fd42:cafe::/64.
    #[arg(long = "advertise-routes", value_delimiter = ',')]
    pub advertise_routes: Option<Vec<IpNetwork>>,

    /// Accept subnet routes pushed by the server and install them on the TUN.
    #[arg(long = "accept-routes")]
    pub accept_routes: bool,

    /// Policy-routing mode: full | gfwlist | chinadns | chnroute.
    #[arg(long = "mode")]
    pub mode: Option<String>,

    /// Address for the split-DNS proxy to listen on.
    #[arg(long = "dns-listen")]
    pub dns_listen: Option<String>,

    /// Domestic / direct DNS upstream.
    #[arg(long = "dns-local")]
    pub dns_local: Option<String>,

    /// Clean DNS upstream (reached through the tunnel).
    #[arg(long = "dns-remote")]
    pub dns_remote: Option<String>,

    /// Path to the gfwlist domain file (gfwlist mode).
    #[arg(long = "gfwlist")]
    pub gfwlist: Option<PathBuf>,

    /// Path to the China route (CIDR) file (chinadns / chnroute mode).
    #[arg(long = "chnroute")]
    pub chnroute: Option<PathBuf>,

    /// `chnroute` mode only: comma-separated IPv4 addresses / CIDR ranges to
    /// pre-exclude from the TUN routes, e.g. "203.0.113.7,198.51.100.0/24".
    /// Higher priority than the chnroute file: these always stay direct. Use it
    /// to pin the VPN server's public IP(s) before any route is installed.
    #[arg(long = "precluded-ips", value_name = "LIST")]
    pub precluded_ips: Option<String>,

    /// Path to a GeoLite2/GeoIP2 country database (chinadns mode).
    #[arg(long = "geoip")]
    pub geoip: Option<PathBuf>,

    /// ISO country code to select from the GeoIP database (default CN).
    #[arg(long = "geoip-country")]
    pub geoip_country: Option<String>,

    /// Restore the system resolver from the journal left by a run that did
    /// not exit cleanly, or reset a leftover 127.0.0.1 to automatic/DHCP
    /// DNS, then exit (no tunnel is brought up). Used by the desktop app
    /// on launch to heal DNS after a crashed client.
    #[arg(long = "restore-dns")]
    pub restore_dns: bool,

    /// Do NOT pre-resolve common domains into the cache on startup.
    #[arg(long = "no-prewarm")]
    pub no_prewarm: bool,

    /// Path to persist the DNS cache across restarts.
    #[arg(long = "cache-file")]
    pub cache_file: Option<String>,

    /// Do NOT persist the DNS cache to disk.
    #[arg(long = "no-cache-persist")]
    pub no_cache_persist: bool,

    /// Keepalive interval in seconds (keep below the path's UDP NAT timeout).
    #[arg(long = "keepalive-secs")]
    pub keepalive_secs: Option<u64>,

    /// Persisted node identity + last assignment (default: next to `--config`,
    /// or a hashed path under the OS state directory).
    #[arg(long = "state-file")]
    pub state_file: Option<PathBuf>,

    /// Magic DNS hostname announced to the server (default: sanitized OS hostname).
    #[arg(long = "hostname")]
    pub hostname: Option<String>,

    /// Enable Magic DNS (the default): resolve joined peers by hostname.
    #[arg(long = "magic-dns")]
    pub magic_dns: bool,

    /// Disable Magic DNS.
    #[arg(long = "no-magic-dns")]
    pub no_magic_dns: bool,

    /// Suffix for Magic DNS names (default `svpn`).
    #[arg(long = "magic-dns-suffix")]
    pub magic_dns_suffix: Option<String>,
}

/// Resolve the number of parallel TCP subflows.
///
/// Always 1 on UDP: there is one datagram socket, not N connections. On TCP the
/// value is clamped to [`MAX_SUBFLOWS`] (and floored at 1, since a "zero
/// connection" client would be a client that never connects).
fn resolve_subflows(subflows: Option<usize>, transport: TransportKind) -> Result<usize, ConfigError> {
    if !transport.is_tcp() {
        return Ok(1);
    }
    match subflows.unwrap_or(DEFAULT_SUBFLOWS) {
        0 => Err(ConfigError::Invalid {
            field: "subflows",
            message: "must be at least 1".to_string(),
        }),
        n if n > MAX_SUBFLOWS => Err(ConfigError::Invalid {
            field: "subflows",
            message: format!("must be at most {MAX_SUBFLOWS}, got {n}"),
        }),
        n => Ok(n),
    }
}

/// Resolve the upper bound on random per-frame TCP padding.
///
/// 0 disables padding entirely, which is also what UDP gets (there is no frame
/// layout to pad there). Otherwise the value is capped at [`MAX_PADDING`] —
/// the `pad_len` field is a single `u8`, so a larger bound could not be
/// expressed on the wire.
/// Below this bound, random padding adds so few possible frame lengths that it
/// barely perturbs the size distribution a passive observer sees.
///
/// Padding is uniform over `0..=bound`, so a bound of `n` yields `n + 1`
/// possible increments. At `n = 8` (nine values, mean 4) frames still cluster
/// tightly around their true size — verified against a capture: the side
/// configured with 8 produced only 85 distinct frame lengths where the side
/// configured with 64 produced 170 over comparable traffic.
pub const MIN_USEFUL_PADDING: usize = 16;

/// Log the effective frame padding and warn when it is too small to matter.
///
/// A wrong `padding` (or one set on only one end) is otherwise invisible until
/// someone reassembles a capture and parses frames by hand, so make it part of
/// the startup banner on both ends.
pub fn report_padding(padding: usize) {
    if padding == 0 {
        warn!(
            "  frame padding  : DISABLED - on-wire frame lengths track plaintext sizes exactly"
        );
    } else if padding < MIN_USEFUL_PADDING {
        warn!(
            "  frame padding  : 0..={padding} bytes - only {} possible lengths; \
             consider at least {MIN_USEFUL_PADDING} to meaningfully vary on-wire sizes",
            padding + 1
        );
    } else {
        info!("  frame padding  : 0..={padding} random bytes per frame");
    }
}

/// Resolve the per-subflow TCP socket buffer from a MiB config value.
///
/// Validated rather than clamped: a value Linux would silently halve (or that
/// would exhaust memory across many subflows) should be rejected at startup,
/// not discovered later as an unexplained throughput ceiling.
fn resolve_tcp_window(mb: Option<usize>) -> Result<usize, ConfigError> {
    let mb = mb.unwrap_or(DEFAULT_TCP_WINDOW_MB);
    if mb == 0 || mb > MAX_TCP_WINDOW_MB {
        return Err(ConfigError::Invalid {
            field: "tcp_window_mb",
            message: format!("must be between 1 and {MAX_TCP_WINDOW_MB}, got {mb}"),
        });
    }
    Ok(mb * 1024 * 1024)
}

fn resolve_padding(padding: Option<usize>, transport: TransportKind) -> Result<usize, ConfigError> {
    if !transport.is_tcp() {
        return Ok(0);
    }
    match padding.unwrap_or(DEFAULT_PADDING_MAX) {
        n if n > MAX_PADDING => Err(ConfigError::Invalid {
            field: "padding",
            message: format!("must be at most {MAX_PADDING}, got {n}"),
        }),
        n => Ok(n),
    }
}

/// Load the optional file config referenced by a `--config` path.
fn load_file(config: &Option<PathBuf>) -> Result<FileConfig, ConfigError> {
    match config {
        Some(path) => FileConfig::load(path),
        None => Ok(FileConfig::default()),
    }
}

/// Derive cipher + master key from a (possibly file-supplied) cipher name and
/// password, applying defaults and validating presence.
fn resolve_crypto(
    cipher_name: Option<String>,
    password: Option<String>,
) -> Result<(Cipher, Vec<u8>), ConfigError> {
    let cipher_name = cipher_name.unwrap_or_else(|| DEFAULT_CIPHER.to_string());
    let cipher = Cipher::from_name(&cipher_name)?;
    // With `none` there is no key to derive, so a password is pointless — and
    // requiring one would force users to invent a secret that is never used.
    if cipher.is_none() {
        return Ok((cipher, Vec::new()));
    }
    let password = password.ok_or(ConfigError::Missing("password"))?;
    let master_key = crate::crypto::evp_bytes_to_key(password.as_bytes(), cipher.key_len());
    Ok((cipher, master_key))
}

/// Resolve the carrier protocol from a (possibly file-supplied) name,
/// defaulting to UDP.
fn resolve_transport(transport: Option<String>) -> Result<TransportKind, ConfigError> {
    match transport {
        Some(name) => TransportKind::from_name(&name).ok_or(ConfigError::Invalid {
            field: "transport",
            message: format!("expected \"udp\" or \"tcp\", got \"{name}\""),
        }),
        None => Ok(DEFAULT_TRANSPORT),
    }
}

/// Default DNS-cache path: `dns-cache.json` in the same directory as the running
/// binary (falling back to the current directory if the exe path is unknown).
fn default_cache_file() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
        .join(DEFAULT_CACHE_FILE_NAME)
}

/// The directory holding the running client binary, if it can be determined.
/// Bundled policy data files (a GeoLite2 database, a gfwlist) are looked up here
/// so a copy shipped alongside the executable (desktop `.app`, Windows zip) is
/// auto-discovered.
fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

/// The file `name` inside `dir`, if it exists as a regular file.
fn data_file_in_dir(dir: &Path, name: &str) -> Option<PathBuf> {
    let path = dir.join(name);
    path.is_file().then_some(path)
}

/// The gfwlist to use when the config sets no explicit `gfwlist` path: a bundled
/// [`DEFAULT_GFWLIST_NAME`] in `dir`. Applied in gfwlist mode (the routing list)
/// and in chinadns mode (the force-tunnel override, matching the iOS client,
/// whose network extension always injects its bundled gfwlist in chinadns mode);
/// never in full mode.
fn bundled_gfwlist(mode: Mode, dir: &Path) -> Option<PathBuf> {
    if matches!(mode, Mode::GfwList | Mode::ChinaDns) {
        data_file_in_dir(dir, DEFAULT_GFWLIST_NAME)
    } else {
        None
    }
}

/// The GeoIP database to use when the config sets no `chnroute`/`geoip` path: a
/// bundled [`DEFAULT_GEOIP_DB_NAME`] in `dir`, in chinadns and chnroute modes
/// (and only when no `chnroute` is configured, since that supplies the China
/// set instead).
fn bundled_geoip(mode: Mode, chnroute_set: bool, dir: &Path) -> Option<PathBuf> {
    if matches!(mode, Mode::ChinaDns | Mode::ChnRoute) && !chnroute_set {
        data_file_in_dir(dir, DEFAULT_GEOIP_DB_NAME)
    } else {
        None
    }
}

/// Parse a DNS endpoint that may be `ip:port` or a bare `ip` (defaulting the
/// port to `default_port`).
fn parse_dns_addr(
    field: &'static str,
    value: &str,
    default_port: u16,
) -> Result<SocketAddr, ConfigError> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(ConfigError::Invalid {
        field,
        message: format!("`{value}` is not an `ip` or `ip:port` address"),
    })
}

/// Build the validated [`PolicyConfig`] from merged file + CLI values, applying
/// defaults and validating that the active mode has the data file it needs.
fn resolve_policy(args: &ClientArgs, file: &FileConfig) -> Result<PolicyConfig, ConfigError> {
    let mode = match args.mode.clone().or_else(|| file.mode.clone()) {
        Some(name) => Mode::from_name(&name)?,
        None => Mode::Full,
    };
    // `chnroute` mode routes by destination IP only. The split-DNS proxy, DNS
    // interception, cache and pre-warming are never started, so their settings
    // are deliberately neutralised here — no need to declare any of them in
    // the config. `dns_listen`/`dns_local`/`dns_remote` keep their defaults
    // for server-hostname resolution before the tun comes up, but are ignored
    // by the routing logic.
    let chnroute_only = mode == Mode::ChnRoute;

    // `precluded_ips` pins addresses (above all the VPN server's public IP)
    // onto the direct path. Parse eagerly so a typo is a startup error rather
    // than a silently unprotected address that would loop VPN traffic back
    // into the tun.
    let precluded_raw = args
        .precluded_ips
        .clone()
        .or_else(|| file.precluded_ips.clone());
    let precluded_ips = match precluded_raw.as_deref() {
        Some(raw) => crate::policy::chnroute::parse_precluded_ips(raw).map_err(|bad| {
            ConfigError::Invalid {
                field: "precluded_ips",
                message: format!(
                    "unparsable entries: {} (expected IPv4 addresses or CIDR ranges, comma-separated; IPv6 is not supported by chnroute mode)",
                    bad.join(", ")
                ),
            }
        })?,
        None => Vec::new(),
    };
    // Excluding the whole address space would leave no tunnel route at all;
    // fail with an actionable message instead of a silently dead VPN.
    if precluded_ips.iter().any(|&(_, p)| p == 0) {
        return Err(ConfigError::Invalid {
            field: "precluded_ips",
            message:
                "0.0.0.0/0 would exclude the entire IPv4 space; list the specific server IP(s) instead"
                    .to_string(),
        });
    }
    if !precluded_ips.is_empty() && !chnroute_only {
        warn!(
            "precluded_ips is only used in chnroute mode; ignoring {} range(s) in {} mode",
            precluded_ips.len(),
            mode.name()
        );
    }

    let pick = |a: &Option<String>, f: &Option<String>, default: &str| -> String {
        a.clone()
            .or_else(|| f.clone())
            .unwrap_or_else(|| default.to_string())
    };

    let dns_listen = parse_dns_addr(
        "dns_listen",
        &pick(&args.dns_listen, &file.dns_listen, DEFAULT_DNS_LISTEN),
        53,
    )?;
    let dns_local = parse_dns_addr(
        "dns_local",
        &pick(&args.dns_local, &file.dns_local, DEFAULT_DNS_LOCAL),
        53,
    )?;
    let dns_remote = parse_dns_addr(
        "dns_remote",
        &pick(&args.dns_remote, &file.dns_remote, DEFAULT_DNS_REMOTE),
        53,
    )?;

    // Data files bundled next to the client binary are the fallback when the
    // config sets no explicit path (desktop `.app`, Windows zip). Resolve the
    // exe dir once and reuse it for both lookups.
    let bundle_dir = exe_dir();

    // Explicit `gfwlist` (CLI or file) wins; otherwise fall back to a bundled
    // gfwlist.txt (routing list in gfwlist mode, force-tunnel override in
    // chinadns mode).
    let gfwlist = args
        .gfwlist
        .clone()
        .or_else(|| file.gfwlist.clone())
        .or_else(|| bundle_dir.as_deref().and_then(|d| bundled_gfwlist(mode, d)));
    let chnroute = args.chnroute.clone().or_else(|| file.chnroute.clone());
    // Explicit `geoip` (CLI or file) wins; otherwise, in chinadns mode with no
    // `chnroute` either, fall back to a bundled GeoLite2-Country.mmdb so the
    // China set works with no configured path.
    let geoip = args
        .geoip
        .clone()
        .or_else(|| file.geoip.clone())
        .or_else(|| {
            bundle_dir
                .as_deref()
                .and_then(|d| bundled_geoip(mode, chnroute.is_some(), d))
        });

    // Pre-warm: `--no-prewarm` disables; else the file list, else the built-in.
    let prewarm = if chnroute_only || args.no_prewarm {
        Vec::new()
    } else {
        file.prewarm.clone().unwrap_or_else(|| {
            crate::policy::DEFAULT_PREWARM
                .iter()
                .map(|s| s.to_string())
                .collect()
        })
    };

    // Cache persistence: `--no-cache-persist` disables; else CLI/file path, else
    // a file next to the binary.
    let cache_file = if chnroute_only || args.no_cache_persist {
        None
    } else {
        Some(
            args.cache_file
                .clone()
                .or_else(|| file.cache_file.clone())
                .map(PathBuf::from)
                .unwrap_or_else(default_cache_file),
        )
    };

    // Fail fast if the chosen mode is missing its data file.
    if matches!(mode, Mode::GfwList) && gfwlist.is_none() {
        return Err(ConfigError::Missing("gfwlist (required by gfwlist mode)"));
    }
    if matches!(mode, Mode::ChinaDns) && chnroute.is_none() && geoip.is_none() {
        return Err(ConfigError::Missing(
            "chnroute or geoip (required by chinadns mode)",
        ));
    }
    if matches!(mode, Mode::ChnRoute) && chnroute.is_none() && geoip.is_none() {
        return Err(ConfigError::Missing(
            "chnroute or geoip (required by chnroute mode)",
        ));
    }

    Ok(PolicyConfig {
        mode,
        dns_listen,
        dns_local,
        dns_remote,
        gfwlist,
        chnroute,
        precluded_ips: if chnroute_only {
            precluded_ips
        } else {
            Vec::new()
        },
        geoip,
        geoip_country: args
            .geoip_country
            .clone()
            .or_else(|| file.geoip_country.clone())
            .unwrap_or_else(|| DEFAULT_GEOIP_COUNTRY.to_string()),
        prewarm,
        cache_file,
        dns_timeout: Duration::from_millis(file.dns_timeout_ms.unwrap_or(DEFAULT_DNS_TIMEOUT_MS)),
        // Magic DNS needs the proxy; chnroute mode never starts one.
        magic_dns: if chnroute_only {
            false
        } else {
            resolve_magic_dns(args, file)
        },
        magic_dns_suffix: resolve_magic_suffix(args, file)?,
    })
}

fn resolve_magic_dns(args: &ClientArgs, file: &FileConfig) -> bool {
    if args.no_magic_dns {
        false
    } else if args.magic_dns {
        true
    } else {
        file.magic_dns.unwrap_or(true)
    }
}

fn resolve_magic_suffix(args: &ClientArgs, file: &FileConfig) -> Result<String, ConfigError> {
    let raw = args
        .magic_dns_suffix
        .clone()
        .or_else(|| file.magic_dns_suffix.clone())
        .unwrap_or_else(|| DEFAULT_SUFFIX.to_string());
    magic::sanitize_suffix(&raw).ok_or_else(|| ConfigError::Invalid {
        field: "magic_dns_suffix",
        message: "must be a non-empty DNS label".to_string(),
    })
}

fn resolve_hostname(cli: Option<String>, file: Option<String>) -> String {
    let raw = cli.or(file).unwrap_or_else(magic::os_hostname);
    magic::sanitize_hostname(&raw)
}

/// Pick the tunnel MTU: an explicit value always wins, otherwise the carrier
/// decides (see [`DEFAULT_TUN_MTU_TCP`] for why TCP can afford 1500).
fn resolve_mtu(mtu: Option<u16>, transport: TransportKind) -> u16 {
    mtu.unwrap_or(if transport.is_tcp() {
        DEFAULT_TUN_MTU_TCP
    } else {
        DEFAULT_TUN_MTU
    })
}

/// Build the validated [`TunConfig`] from merged file + CLI values.
#[allow(clippy::too_many_arguments)]
fn resolve_tun(
    name: Option<String>,
    ip: Option<Ipv4Addr>,
    netmask: Option<Ipv4Addr>,
    peer_ip: Option<Ipv4Addr>,
    ip6: Option<Ipv6Network>,
    mtu: Option<u16>,
    transport: TransportKind,
) -> Result<TunConfig, ConfigError> {
    Ok(TunConfig {
        name,
        ip: ip.ok_or(ConfigError::Missing("tun_ip"))?,
        netmask: netmask.unwrap_or(DEFAULT_NETMASK),
        peer_ip: peer_ip.ok_or(ConfigError::Missing("peer_ip"))?,
        ip6,
        mtu: resolve_mtu(mtu, transport),
    })
}

/// Client TUN: both addresses set (static) or both omitted (auto-assign).
#[allow(clippy::too_many_arguments)]
fn resolve_client_tun(
    name: Option<String>,
    ip: Option<Ipv4Addr>,
    netmask: Option<Ipv4Addr>,
    peer_ip: Option<Ipv4Addr>,
    ip6: Option<Ipv6Network>,
    mtu: Option<u16>,
    transport: TransportKind,
) -> Result<(TunConfig, bool, bool), ConfigError> {
    let auto_tun = match (ip, peer_ip) {
        (None, None) => true,
        (Some(_), Some(_)) => false,
        _ => {
            return Err(ConfigError::Invalid {
                field: "tun_ip",
                message: "tun_ip and peer_ip must both be set, or both omitted for auto-assign"
                    .to_string(),
            });
        }
    };
    // Pre-overlay: a cached tun_ip6 must not flip this off later.
    let want_ip6 = auto_tun && ip6.is_none();
    Ok((
        TunConfig {
            name,
            ip: ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
            netmask: netmask.unwrap_or(DEFAULT_NETMASK),
            peer_ip: peer_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
            ip6,
            mtu: resolve_mtu(mtu, transport),
        },
        auto_tun,
        want_ip6,
    ))
}

/// Validate a set of advertised routes: bounded and free of degenerate
/// (default-route) entries, which must go through the normal full-tunnel
/// routing setup rather than a subnet advertisement.
fn validate_advertised(routes: &[IpNetwork]) -> Result<(), ConfigError> {
    if routes.len() > MAX_ROUTES {
        return Err(ConfigError::Invalid {
            field: "advertise_routes",
            message: format!("at most {MAX_ROUTES} routes may be advertised"),
        });
    }
    if let Some(net) = routes.iter().find(|net| net.prefix() == 0) {
        return Err(ConfigError::Invalid {
            field: "advertise_routes",
            message: format!("`{net}` is a default route; advertise specific subnets instead"),
        });
    }
    Ok(())
}

/// Default server lease-file path: `<config>.leases.json` next to `--config`,
/// else `/var/lib/shadowvpn/leases.json` (Windows: `%PROGRAMDATA%\shadowvpn\leases.json`).
fn default_lease_file(config_path: Option<&Path>) -> PathBuf {
    if let Some(cfg) = config_path {
        let mut s = cfg.as_os_str().to_os_string();
        s.push(".leases.json");
        return PathBuf::from(s);
    }
    #[cfg(windows)]
    {
        std::env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("shadowvpn")
            .join("leases.json")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/shadowvpn/leases.json")
    }
}

/// TUN IPv4 network from address + netmask, or an error if the mask is not
/// a contiguous prefix (needed for `assign_pool` subset checks).
fn tun_v4_network(ip: Ipv4Addr, netmask: Ipv4Addr) -> Result<Ipv4Network, ConfigError> {
    let mask = u32::from(netmask);
    if mask.leading_ones() + mask.trailing_zeros() != 32 {
        return Err(ConfigError::Invalid {
            field: "tun_netmask",
            message: format!("{netmask} is not a contiguous IPv4 netmask"),
        });
    }
    let prefix = mask.leading_ones() as u8;
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    Ipv4Network::new(network, prefix).map_err(|e| ConfigError::Invalid {
        field: "tun_ip",
        message: e.to_string(),
    })
}

/// Validate `assign_pool`: IPv4 only, canonical subset of `tun`, at least one
/// host left after network/broadcast/server/reserved exclusions.
fn validate_assign_pool(
    pool: IpNetwork,
    tun: Ipv4Network,
    server_ip: Ipv4Addr,
    reserved: &[Ipv4Addr],
) -> Result<Ipv4Network, ConfigError> {
    let IpNetwork::V4(pool) = canonical(pool) else {
        return Err(ConfigError::Invalid {
            field: "assign_pool",
            message: "must be an IPv4 CIDR".to_string(),
        });
    };
    if pool.prefix() < tun.prefix() || !tun.contains(pool.ip()) {
        return Err(ConfigError::Invalid {
            field: "assign_pool",
            message: format!("{pool} is not a subset of the TUN network {tun}"),
        });
    }
    let (start, end) = host_range(pool.network(), pool.mask());
    let mut usable = 0usize;
    if start <= end {
        for host in start..=end {
            let addr = Ipv4Addr::from(host);
            if addr != server_ip && !reserved.contains(&addr) {
                usable += 1;
            }
        }
    }
    if usable == 0 {
        return Err(ConfigError::Invalid {
            field: "assign_pool",
            message: format!(
                "{pool} has no assignable hosts after excluding the network, \
                 broadcast, server IP, and reserved addresses"
            ),
        });
    }
    Ok(pool)
}

impl ServerArgs {
    /// Merge these CLI args over the (optional) JSON file and produce a
    /// validated [`ServerConfig`]. CLI flags take precedence over file values.
    pub fn resolve(self) -> Result<ServerConfig, ConfigError> {
        let file = load_file(&self.config)?;

        let listen = self
            .listen
            .or(file.server)
            .ok_or(ConfigError::Missing("listen"))?;

        let transport = resolve_transport(self.transport.or(file.transport))?;
        let padding = resolve_padding(self.padding.or(file.padding), transport)?;
        let tcp_window = resolve_tcp_window(self.tcp_window_mb.or(file.tcp_window_mb))?;
        let tcp_rotate_every = self
            .tcp_rotate_every
            .or(file.tcp_rotate_every)
            .unwrap_or(DEFAULT_ORDERED_ROTATE);
        let udp_rotate_every = self
            .udp_rotate_every
            .or(file.udp_rotate_every)
            .unwrap_or(DEFAULT_UNORDERED_ROTATE);
        let workers = crate::worker_count(self.workers.or(file.workers));

        let (cipher, master_key) =
            resolve_crypto(self.cipher.or(file.cipher), self.password.or(file.password))?;

        let tun = resolve_tun(
            self.tun_name.or(file.tun_name),
            self.tun_ip.or(file.tun_ip),
            self.tun_netmask.or(file.tun_netmask),
            self.peer_ip.or(file.peer_ip),
            self.tun_ip6.or(file.tun_ip6),
            self.mtu.or(file.mtu),
            transport,
        )?;

        let obfs = file.obfs.filter(|s| !s.is_empty() && s != "none");

        let nat = self.nat || file.nat.unwrap_or(false);
        let lease_ttl = Duration::from_secs(
            self.lease_ttl_secs
                .or(file.lease_ttl_secs)
                .unwrap_or(DEFAULT_LEASE_TTL_SECS),
        );

        let route_approval = RouteApproval {
            auto: self.auto_approve_routes || file.auto_approve_routes.unwrap_or(false),
            allowlist: self
                .approve_routes
                .or(file.approve_routes)
                .unwrap_or_default(),
        };

        // Mesh routing identifies clients by their distinct tunnel IPs; NAT
        // mode deliberately erases that distinction (one shared config), so
        // the two cannot be combined.
        if nat && (route_approval.auto || !route_approval.allowlist.is_empty() || tun.ip6.is_some())
        {
            return Err(ConfigError::Invalid {
                field: "nat",
                message: "mesh subnet routing (approve_routes / auto_approve_routes / tun_ip6) \
                          requires learning mode; remove --nat"
                    .to_string(),
            });
        }

        // `peer_ip` is always reserved so mixed static/auto fleets keep .2.
        let extra_reserved = self.reserved_ips.or(file.reserved_ips).unwrap_or_default();
        let mut reserved_ips = Vec::with_capacity(extra_reserved.len() + 1);
        reserved_ips.push(tun.peer_ip);
        for ip in extra_reserved {
            if !reserved_ips.contains(&ip) {
                reserved_ips.push(ip);
            }
        }

        let assign_pool = match self.assign_pool.or(file.assign_pool) {
            Some(pool) => {
                let tun_net = tun_v4_network(tun.ip, tun.netmask)?;
                Some(validate_assign_pool(pool, tun_net, tun.ip, &reserved_ips)?)
            }
            None => None,
        };
        let assign_ttl = Duration::from_secs(
            self.assign_ttl_secs
                .or(file.assign_ttl_secs)
                .unwrap_or(DEFAULT_ASSIGN_TTL_SECS),
        );
        let lease_file = match self.lease_file.as_deref().or(file.lease_file.as_deref()) {
            Some("-") => None,
            Some(path) => Some(PathBuf::from(path)),
            None => Some(default_lease_file(self.config.as_deref())),
        };

        let hostname = resolve_hostname(self.hostname, file.hostname);

        Ok(ServerConfig {
            listen,
            transport,
            padding,
            tcp_window,
            tcp_rotate_every,
            udp_rotate_every,
            workers,
            cipher,
            master_key,
            tun,
            obfs,
            nat,
            lease_ttl,
            route_approval,
            assign_pool,
            reserved_ips,
            assign_ttl,
            lease_file,
            hostname,
        })
    }
}

impl ClientArgs {
    /// Merge these CLI args over the (optional) JSON file and produce a
    /// validated [`ClientConfig`]. CLI flags take precedence over file values.
    pub fn resolve(self) -> Result<ClientConfig, ConfigError> {
        let file = load_file(&self.config)?;

        // Resolve policy first: it borrows `self`/`file`, which the moves below
        // would otherwise partially consume.
        let policy = resolve_policy(&self, &file)?;

        let server = self
            .server
            .or(file.server)
            .ok_or(ConfigError::Missing("server"))?;

        let transport = resolve_transport(self.transport.or(file.transport))?;
        let subflows = resolve_subflows(self.subflows.or(file.subflows), transport)?;
        let padding = resolve_padding(self.padding.or(file.padding), transport)?;
        let tcp_window = resolve_tcp_window(self.tcp_window_mb.or(file.tcp_window_mb))?;
        let tcp_rotate_every = self
            .tcp_rotate_every
            .or(file.tcp_rotate_every)
            .unwrap_or(DEFAULT_ORDERED_ROTATE);
        let udp_rotate_every = self
            .udp_rotate_every
            .or(file.udp_rotate_every)
            .unwrap_or(DEFAULT_UNORDERED_ROTATE);
        let workers = crate::worker_count(self.workers.or(file.workers));
        // `0` means "unset" for the interval (use the default), but means
        // "retry forever" for the attempt cap — so both stay as written and
        // are interpreted at the point of use.
        let reconnect_interval = self.reconnect_interval.or(file.reconnect_interval);
        let reconnect_max = self.reconnect_max.or(file.reconnect_max);

        let (cipher, master_key) =
            resolve_crypto(self.cipher.or(file.cipher), self.password.or(file.password))?;

        let (tun, auto_tun, want_ip6) = resolve_client_tun(
            self.tun_name.or(file.tun_name),
            self.tun_ip.or(file.tun_ip),
            self.tun_netmask.or(file.tun_netmask),
            self.peer_ip.or(file.peer_ip),
            self.tun_ip6.or(file.tun_ip6),
            self.mtu.or(file.mtu),
            transport,
        )?;

        let obfs = file.obfs.filter(|s| !s.is_empty() && s != "none");

        let keepalive_secs = self
            .keepalive_secs
            .or(file.keepalive_secs)
            .unwrap_or(DEFAULT_KEEPALIVE_SECS);
        if keepalive_secs == 0 {
            return Err(ConfigError::Invalid {
                field: "keepalive_secs",
                message: "must be at least 1 second".to_string(),
            });
        }

        let advertise_routes = self
            .advertise_routes
            .or(file.advertise_routes)
            .unwrap_or_default();
        validate_advertised(&advertise_routes)?;
        let accept_routes = self.accept_routes || file.accept_routes.unwrap_or(false);

        // Path only; the file is not read here.
        let state_file = Some(
            self.state_file
                .or_else(|| file.state_file.map(PathBuf::from))
                .unwrap_or_else(|| default_client_state_path(self.config.as_deref(), &server)),
        );

        let hostname = resolve_hostname(self.hostname, file.hostname);
        let magic_dns = policy.magic_dns;
        let magic_dns_suffix = policy.magic_dns_suffix.clone();

        Ok(ClientConfig {
            server,
            transport,
            subflows,
            padding,
            tcp_window,
            tcp_rotate_every,
            udp_rotate_every,
            workers,
            reconnect_interval: reconnect_interval.unwrap_or(0),
            reconnect_max: reconnect_max.unwrap_or(0),
            cipher,
            master_key,
            tun,
            auto_tun,
            want_ip6,
            state_file,
            policy,
            obfs,
            keepalive: Duration::from_secs(keepalive_secs),
            advertise_routes,
            accept_routes,
            hostname,
            magic_dns,
            magic_dns_suffix,
        })
    }
}

impl ClientConfig {
    /// Overlay a cached assignment onto `tun`. Does not change [`Self::want_ip6`].
    pub fn overlay_cached_assignment(
        &mut self,
        tun_ip: Ipv4Addr,
        netmask: Ipv4Addr,
        peer_ip: Ipv4Addr,
        tun_ip6: Option<Ipv6Network>,
    ) {
        self.tun.ip = tun_ip;
        self.tun.netmask = netmask;
        self.tun.peer_ip = peer_ip;
        if self.want_ip6 {
            self.tun.ip6 = tun_ip6;
        }
    }

    /// `AssignRequest` bytes. `FLAG_WANT_IP6` follows [`Self::want_ip6`], not `tun.ip6`.
    pub fn assign_request(&self, node_id: [u8; 16]) -> Vec<u8> {
        AssignReq {
            flags: if self.want_ip6 { FLAG_WANT_IP6 } else { 0 },
            node_id,
            hint_ip4: self.tun.ip,
            hint_ip6: self.tun.ip6.map(|n| n.ip()),
        }
        .encode()
    }

    /// True when this client advertises or accepts mesh subnet routes.
    pub fn mesh_active(&self) -> bool {
        self.accept_routes || !self.advertise_routes.is_empty()
    }

    /// Mesh advert carrying the addresses currently on `tun`.
    pub fn route_advert(&self) -> RouteAdvert {
        RouteAdvert {
            tunnel_ip: self.tun.ip,
            tunnel_ip6: self.tun.ip6.map(|n| n.ip()),
            accept_routes: self.accept_routes,
            routes: self.advertise_routes.clone(),
        }
    }

    /// Periodic auto-mode payloads after Assign Ok. Never a 5-byte keepalive.
    pub fn auto_tick_payloads(&self, node_id: [u8; 16]) -> Vec<Vec<u8>> {
        let mut out = vec![self.assign_request(node_id)];
        if self.mesh_active() {
            out.push(self.route_advert().encode());
        }
        if self.magic_dns {
            out.push(self.name_advert().encode());
        }
        out
    }

    /// Magic DNS name advert carrying the addresses currently on `tun`.
    pub fn name_advert(&self) -> NameAdvert {
        magic::name_advert(
            &self.hostname,
            self.tun.ip,
            self.tun.ip6.map(|n| n.ip()),
            self.magic_dns,
        )
    }

    /// Static-mode tick payloads (mesh advert and/or name advert). Empty when
    /// the caller should fall back to the 5-byte keepalive.
    pub fn static_tick_payloads(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.mesh_active() {
            out.push(self.route_advert().encode());
        }
        if self.magic_dns {
            out.push(self.name_advert().encode());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl ServerArgs {
        /// All-`None` server args, for building test cases with struct update
        /// syntax (`..ServerArgs::empty()`).
        fn empty() -> Self {
            ServerArgs {
                config: None,
                listen: None,
                password: None,
                cipher: None,
                transport: None,
                padding: None,
                workers: None,
                tcp_window_mb: None,
                tcp_rotate_every: Some(256),
                udp_rotate_every: None,
                reconnect_interval: None,
                reconnect_max: None,
                tun_name: None,
                tun_ip: None,
                tun_netmask: None,
                peer_ip: None,
                tun_ip6: None,
                mtu: None,
                nat: false,
                lease_ttl_secs: None,
                approve_routes: None,
                auto_approve_routes: false,
                assign_pool: None,
                reserved_ips: None,
                assign_ttl_secs: None,
                lease_file: None,
                hostname: None,
            }
        }

        fn test_base() -> Self {
            ServerArgs {
                listen: Some("0.0.0.0:1".to_string()),
                password: Some("pw".to_string()),
                tun_ip: Some(Ipv4Addr::new(10, 9, 0, 1)),
                peer_ip: Some(Ipv4Addr::new(10, 9, 0, 2)),
                ..Self::empty()
            }
        }
    }

    impl ClientArgs {
        /// All-`None` client args, for building test cases with struct update
        /// syntax (`..ClientArgs::empty()`).
        fn empty() -> Self {
            ClientArgs {
                config: None,
                server: None,
                password: None,
                cipher: None,
                transport: None,
                subflows: None,
                padding: None,
                workers: None,
                tcp_window_mb: None,
                tcp_rotate_every: Some(256),
                udp_rotate_every: None,
                reconnect_interval: None,
                reconnect_max: None,
                tun_name: None,
                tun_ip: None,
                tun_netmask: None,
                peer_ip: None,
                tun_ip6: None,
                mtu: None,
                advertise_routes: None,
                accept_routes: false,
                mode: None,
                dns_listen: None,
                dns_local: None,
                dns_remote: None,
                gfwlist: None,
                chnroute: None,
                precluded_ips: None,
                geoip: None,
                geoip_country: None,
                restore_dns: false,
                no_prewarm: false,
                cache_file: None,
                no_cache_persist: false,
                keepalive_secs: None,
                state_file: None,
                hostname: None,
                magic_dns: false,
                no_magic_dns: false,
                magic_dns_suffix: None,
            }
        }
    }

    #[test]
    fn cli_overrides_file_and_resolves() {
        let args = ServerArgs {
            config: None,
            listen: Some("0.0.0.0:9000".to_string()),
            password: Some("test".to_string()),
            cipher: Some("aes-128-gcm".to_string()),
            transport: None,
            padding: None,
            workers: None,
            tcp_window_mb: None,
            tcp_rotate_every: Some(256),
            udp_rotate_every: None,
            reconnect_interval: None,
            reconnect_max: None,
            tun_name: Some("utun9".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 9, 0, 1)),
            tun_netmask: None,
            peer_ip: Some(Ipv4Addr::new(10, 9, 0, 2)),
            tun_ip6: None,
            mtu: None,
            nat: false,
            lease_ttl_secs: None,
            approve_routes: None,
            auto_approve_routes: false,
            assign_pool: None,
            reserved_ips: None,
            assign_ttl_secs: None,
            lease_file: None,
            hostname: None,
        };
        let cfg = args.resolve().expect("resolve");
        assert_eq!(cfg.listen, "0.0.0.0:9000");
        // Unspecified transport defaults to UDP, preserving 0.6.x behaviour.
        assert_eq!(cfg.transport, TransportKind::Udp);
        assert_eq!(cfg.cipher, Cipher::Aes128Gcm);
        // password "test" + aes-128-gcm => MD5("test").
        assert_eq!(cfg.master_key.len(), 16);
        assert_eq!(cfg.tun.netmask, DEFAULT_NETMASK);
        assert_eq!(cfg.tun.mtu, DEFAULT_TUN_MTU);
        assert_eq!(cfg.tun.name.as_deref(), Some("utun9"));
    }

    #[test]
    fn tcp_transport_defaults_to_a_larger_tun_mtu() {
        // UDP must keep 1400 so the outer datagram fits the path MTU; TCP has no
        // such constraint (the stream is segmented to its own MSS), so it can
        // carry a full 1500 — which is what stops UDP applications' usual
        // 1460-byte datagrams from being IP-fragmented inside the tunnel.
        let udp = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            transport: Some("udp".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        assert_eq!(udp.resolve().unwrap().tun.mtu, DEFAULT_TUN_MTU);

        let tcp = ClientArgs {
            transport: Some("tcp".to_string()),
            ..udp
        };
        assert_eq!(tcp.resolve().unwrap().tun.mtu, DEFAULT_TUN_MTU_TCP);

        // An explicit MTU always wins, on either carrier.
        let explicit = ClientArgs {
            mtu: Some(1300),
            ..ClientArgs {
                config: None,
                server: Some("host:1".to_string()),
                password: Some("pw".to_string()),
                transport: Some("tcp".to_string()),
                tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
                peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
                ..ClientArgs::empty()
            }
        };
        assert_eq!(explicit.resolve().unwrap().tun.mtu, 1300);
    }

    #[test]
    fn padding_defaults_on_tcp_and_is_off_on_udp() {
        // Padding reshapes the frame, so it only applies to the TCP carrier —
        // and a UDP config asking for it must not silently change the datagram.
        let base = || ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };

        assert_eq!(
            ClientArgs {
                transport: Some("tcp".to_string()),
                ..base()
            }
            .resolve()
            .unwrap()
            .padding,
            DEFAULT_PADDING_MAX
        );
        assert_eq!(
            ClientArgs {
                transport: Some("udp".to_string()),
                ..base()
            }
            .resolve()
            .unwrap()
            .padding,
            0
        );

        // An explicit value wins on TCP, and 0 disables it.
        assert_eq!(
            ClientArgs {
                transport: Some("tcp".to_string()),
                padding: Some(200),
                ..base()
            }
            .resolve()
            .unwrap()
            .padding,
            200
        );
        assert_eq!(
            ClientArgs {
                transport: Some("tcp".to_string()),
                padding: Some(0),
                ..base()
            }
            .resolve()
            .unwrap()
            .padding,
            0
        );
    }

    #[test]
    /// The TCP window is what caps a *single* subflow, since
    /// `rate <= window / RTT`. Defaults and bounds must be sane.
    #[test]
    fn tcp_window_default_and_bounds() {
        assert_eq!(resolve_tcp_window(None).unwrap(), DEFAULT_TCP_WINDOW_MB * 1024 * 1024);
        assert_eq!(resolve_tcp_window(Some(8)).unwrap(), 8 * 1024 * 1024);
        // 0 and oversized values are rejected, not clamped: a silently halved
        // window is an unexplained throughput ceiling.
        for bad in [0usize, MAX_TCP_WINDOW_MB + 1, 4096] {
            assert!(
                matches!(
                    resolve_tcp_window(Some(bad)),
                    Err(ConfigError::Invalid {
                        field: "tcp_window_mb",
                        ..
                    })
                ),
                "should reject {bad}"
            );
        }
    }

    /// Ordered-flow rotation defaults to **pinned**: rotation buys throughput
    /// only when `window / RTT` is the limiter, and costs reordering (which
    /// inner TCP reads as loss) otherwise.
    #[test]
    fn tcp_rotate_default_is_pinned() {
        assert_eq!(DEFAULT_ORDERED_ROTATE, 0);
        let args = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            transport: Some("tcp".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        assert_eq!(args.resolve().unwrap().tcp_rotate_every, 256);
        // QUIC/video aggregates all subflows in long, in-order runs by
        // default: pinning it to one connection caps a single stream at
        // `window / RTT` and leaves the other subflows idle.
        assert_eq!(args.resolve().unwrap().udp_rotate_every, DEFAULT_UNORDERED_ROTATE);
    }

    #[test]
    fn udp_rotate_is_configurable_and_defaults_to_long_runs() {
        let base = || ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            transport: Some("tcp".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        assert_eq!(base().resolve().unwrap().udp_rotate_every, DEFAULT_UNORDERED_ROTATE);

        // `resolve()` reads the file itself via --config, so exercise the
        // merge path through a JSON file on disk.
        let dir = std::env::temp_dir().join("shadowvpn_udp_rotate_test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("c.json");
        std::fs::write(&path, r#"{"udp_rotate_every":4}"#).unwrap();
        let mut args = base();
        args.config = Some(path.clone());
        assert_eq!(args.resolve().unwrap().udp_rotate_every, 4);

        // CLI overrides JSON.
        let mut cli = base();
        cli.config = Some(path.clone());
        cli.udp_rotate_every = Some(0);
        assert_eq!(cli.resolve().unwrap().udp_rotate_every, 0, "0 restores pinning");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The bound below which padding stops being worth anything. A capture
    /// showed `padding: 8` producing 85 distinct frame lengths where
    /// `padding: 64` produced 170 over comparable traffic — hence the warning
    /// rather than silence.
    #[test]
    fn weak_padding_bound_is_meaningful() {
        // 0 is "off" (warn: exact sizes leak), anything below the bound gets
        // the "too small" warning, and the default is comfortably above it.
        assert!(DEFAULT_PADDING_MAX >= MIN_USEFUL_PADDING);
        assert_eq!(MIN_USEFUL_PADDING, 16);
    }

    /// Two ends may use *different* bounds: the pad length is per-frame and
    /// self-describing, so they interoperate — only the frame layout (on/off)
    /// must match.
    #[test]
    fn padding_bounds_may_differ_between_ends() {
        let build = |pad: usize| ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            transport: Some("tcp".to_string()),
            padding: Some(pad),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        assert_eq!(build(8).resolve().unwrap().padding, 8);
        assert_eq!(build(64).resolve().unwrap().padding, 64);
    }

    fn padding_beyond_the_u8_field_is_rejected() {
        // The pad length is written as a single u8; anything larger cannot be
        // represented and must be a config error, not a silent clamp.
        let args = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            transport: Some("tcp".to_string()),
            padding: Some(MAX_PADDING + 1),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        assert!(matches!(
            args.resolve(),
            Err(ConfigError::Invalid { field: "padding", .. })
        ));
    }

    #[test]
    fn missing_password_is_an_error() {
        let args = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: None,
            cipher: None,
            tun_name: None,
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            tun_netmask: None,
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            mtu: None,
            ..ClientArgs::empty()
        };
        assert!(matches!(
            args.resolve(),
            Err(ConfigError::Missing("password"))
        ));
    }

    #[test]
    fn none_cipher_needs_no_password() {
        let args = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: None,
            cipher: Some("none".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        let cfg = args.resolve().expect("none cipher must not require a password");
        assert_eq!(cfg.cipher, Cipher::None);
        assert!(cfg.master_key.is_empty());
        assert_eq!(cfg.transport, TransportKind::Udp);
    }

    #[test]
    fn transport_defaults_to_udp_and_parses_tcp() {
        assert_eq!(TransportKind::from_name("udp"), Some(TransportKind::Udp));
        assert_eq!(TransportKind::from_name("TCP"), Some(TransportKind::Tcp));
        assert_eq!(TransportKind::from_name("quic"), None);
        assert_eq!(TransportKind::Udp.name(), "udp");
        assert_eq!(TransportKind::Tcp.name(), "tcp");
        assert!(!TransportKind::Udp.is_tcp());
        assert!(TransportKind::Tcp.is_tcp());

        let base = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        assert_eq!(base.resolve().unwrap().transport, TransportKind::Udp);

        let mut tcp = ClientArgs::empty();
        tcp.config = None;
        tcp.server = Some("host:1".to_string());
        tcp.password = Some("pw".to_string());
        tcp.transport = Some("tcp".to_string());
        tcp.tun_ip = Some(Ipv4Addr::new(10, 0, 0, 2));
        tcp.peer_ip = Some(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(tcp.resolve().unwrap().transport, TransportKind::Tcp);
    }

    #[test]
    fn subflows_default_and_bounds() {
        let base = || ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            transport: Some("tcp".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };

        // Unspecified => the default, and it only applies to TCP.
        assert_eq!(base().resolve().unwrap().subflows, DEFAULT_SUBFLOWS);
        let udp = ClientArgs {
            transport: Some("udp".to_string()),
            subflows: Some(8),
            ..base()
        };
        assert_eq!(udp.resolve().unwrap().subflows, 1, "udp ignores subflows");

        // In-range values pass through.
        let many = ClientArgs {
            subflows: Some(MAX_SUBFLOWS),
            ..base()
        };
        assert_eq!(many.resolve().unwrap().subflows, MAX_SUBFLOWS);
    }

    #[test]
    fn out_of_range_subflows_are_rejected() {
        let base = || ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            transport: Some("tcp".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        for n in [0, MAX_SUBFLOWS + 1] {
            let args = ClientArgs {
                subflows: Some(n),
                ..base()
            };
            assert!(
                matches!(
                    args.resolve(),
                    Err(ConfigError::Invalid { field: "subflows", .. })
                ),
                "subflows={n} must be rejected"
            );
        }
    }

    #[test]
    fn invalid_transport_is_rejected() {
        let args = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            transport: Some("sctp".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        assert!(matches!(
            args.resolve(),
            Err(ConfigError::Invalid { field: "transport", .. })
        ));
    }

    #[test]
    fn policy_defaults_to_full_and_validates() {
        // Default mode is full; no DNS/gfwlist needed.
        let base = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        let cfg = base.clone().resolve().expect("resolve full");
        assert_eq!(cfg.policy.mode, Mode::Full);
        assert_eq!(cfg.policy.dns_listen.to_string(), "127.0.0.1:53");

        // prewarm defaults to the built-in list; --no-prewarm empties it.
        assert!(!cfg.policy.prewarm.is_empty());
        let mut np = base.clone();
        np.no_prewarm = true;
        assert!(np.resolve().unwrap().policy.prewarm.is_empty());

        // cache persistence on by default; --no-cache-persist disables it.
        assert!(cfg.policy.cache_file.is_some());
        let mut nc = base.clone();
        nc.no_cache_persist = true;
        assert!(nc.resolve().unwrap().policy.cache_file.is_none());

        // gfwlist mode without a gfwlist file is rejected.
        let mut g = base.clone();
        g.mode = Some("gfwlist".to_string());
        assert!(matches!(g.resolve(), Err(ConfigError::Missing(_))));

        // chinadns mode without a chnroute file or geoip database is rejected.
        let mut c = base.clone();
        c.mode = Some("chinadns".to_string());
        assert!(matches!(c.resolve(), Err(ConfigError::Missing(_))));

        // chinadns mode is satisfied by a geoip database alone (default CN).
        let mut cg = base.clone();
        cg.mode = Some("chinadns".to_string());
        cg.geoip = Some(PathBuf::from("/tmp/GeoLite2-Country.mmdb"));
        let cfg = cg.resolve().expect("resolve chinadns+geoip");
        assert_eq!(cfg.policy.mode, Mode::ChinaDns);
        assert_eq!(cfg.policy.geoip_country, "CN");

        // A bare DNS IP gets the default port; bad mode is an error.
        let mut d = base.clone();
        d.dns_local = Some("1.2.3.4".to_string());
        assert_eq!(
            d.resolve().unwrap().policy.dns_local.to_string(),
            "1.2.3.4:53"
        );
        let mut m = base;
        m.mode = Some("bogus".to_string());
        assert!(matches!(m.resolve(), Err(ConfigError::Policy(_))));
    }

    #[test]
    fn chnroute_mode_needs_no_dns_declarations() {
        let base = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };

        // A China set is still mandatory (otherwise the complement is the
        // whole internet), but nothing else is.
        let mut missing = base.clone();
        missing.mode = Some("chnroute".to_string());
        assert!(matches!(missing.resolve(), Err(ConfigError::Missing(_))));

        let mut c = base.clone();
        c.mode = Some("chnroute".to_string());
        c.chnroute = Some(PathBuf::from("/tmp/chnroute.txt"));
        let cfg = c.clone().resolve().expect("resolve chnroute");
        assert_eq!(cfg.policy.mode, Mode::ChnRoute);
        assert!(!cfg.policy.mode.needs_dns_proxy());
        assert!(cfg.policy.prewarm.is_empty());
        assert!(cfg.policy.cache_file.is_none());
        assert!(!cfg.policy.magic_dns);
        // dns_* retain harmless defaults but this mode never binds/uses them.
        assert_eq!(cfg.policy.dns_listen.to_string(), "127.0.0.1:53");

        // Even if the user declares them explicitly, chnroute mode ignores
        // every DNS-related setting.
        let file: FileConfig = serde_json::from_str(
            r#"{"prewarm":["example.com"],"cache_file":"/tmp/dns-cache.json","magic_dns":true}"#,
        )
        .unwrap();
        let cfg2 = resolve_policy(&c, &file).unwrap();
        assert!(cfg2.policy.prewarm.is_empty());
        assert!(cfg2.policy.cache_file.is_none());
        assert!(!cfg2.policy.magic_dns);

        // chinadns behaviour is unchanged: all DNS settings still apply.
        let mut d = base;
        d.mode = Some("chinadns".to_string());
        d.chnroute = Some(PathBuf::from("/tmp/chnroute.txt"));
        let cfg3 = d.resolve().unwrap();
        assert_eq!(cfg3.policy.mode, Mode::ChinaDns);
        assert!(cfg3.policy.mode.needs_dns_proxy());
        assert!(!cfg3.policy.prewarm.is_empty());
        assert!(cfg3.policy.cache_file.is_some());
    }

    #[test]
    fn precluded_ips_parses_overrides_and_validates() {
        let base = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            mode: Some("chnroute".to_string()),
            chnroute: Some(PathBuf::from("/tmp/chnroute.txt")),
            ..ClientArgs::empty()
        };

        // JSON: bare IP, CIDR with host bits, whitespace, trailing comma.
        let file: FileConfig = serde_json::from_str(
            r#"{"precluded_ips":"203.0.113.7, 198.51.100.4/24, 8.8.8.8/32,"}"#,
        )
        .unwrap();
        let cfg = resolve_policy(&base, &file).unwrap();
        assert_eq!(
            cfg.policy.precluded_ips,
            vec![
                (Ipv4Addr::new(203, 0, 113, 7), 32),
                (Ipv4Addr::new(198, 51, 100, 0), 24),
                (Ipv4Addr::new(8, 8, 8, 8), 32),
            ]
        );

        // CLI takes precedence over the JSON value (no merging).
        let mut cli = base.clone();
        cli.precluded_ips = Some("1.1.1.1".to_string());
        let cfg2 = resolve_policy(&cli, &file).unwrap();
        assert_eq!(
            cfg2.policy.precluded_ips,
            vec![(Ipv4Addr::new(1, 1, 1, 1), 32)]
        );

        // A typo is a hard error: silently dropping a server IP would loop
        // the client's encrypted datagrams back through the tun.
        let mut bad = base.clone();
        bad.precluded_ips = Some("1.1.1.1, oops, ::1, 2.2.2.0/33".to_string());
        assert!(matches!(
            resolve_policy(&bad, &FileConfig::default()),
            Err(ConfigError::Invalid {
                field: "precluded_ips",
                ..
            })
        ));

        // /0 would leave no tunnel route at all.
        let mut zero = base.clone();
        zero.precluded_ips = Some("0.0.0.0/0".to_string());
        assert!(matches!(
            resolve_policy(&zero, &FileConfig::default()),
            Err(ConfigError::Invalid {
                field: "precluded_ips",
                ..
            })
        ));

        // Other modes ignore it entirely — chinadns behaviour stays intact.
        let mut dns = base;
        dns.mode = Some("chinadns".to_string());
        dns.precluded_ips = Some("9.9.9.9".to_string());
        let cfg3 = resolve_policy(&dns, &FileConfig::default()).unwrap();
        assert!(cfg3.policy.precluded_ips.is_empty());
        assert_eq!(cfg3.policy.mode, Mode::ChinaDns);
        assert!(cfg3.policy.mode.needs_dns_proxy());
        assert!(!cfg3.policy.prewarm.is_empty());
    }

    #[test]
    fn keepalive_defaults_overrides_and_validates() {
        let base = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 0, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ..ClientArgs::empty()
        };
        let cfg = base.clone().resolve().expect("resolve default");
        assert_eq!(cfg.keepalive, Duration::from_secs(DEFAULT_KEEPALIVE_SECS));

        let mut k = base.clone();
        k.keepalive_secs = Some(10);
        assert_eq!(
            k.resolve().unwrap().keepalive,
            Duration::from_secs(10),
            "CLI override wins"
        );

        let mut z = base;
        z.keepalive_secs = Some(0);
        assert!(matches!(
            z.resolve(),
            Err(ConfigError::Invalid {
                field: "keepalive_secs",
                ..
            })
        ));
    }

    #[test]
    fn bundled_data_fallbacks_match_mode() {
        // A unique scratch dir with both bundled data files present.
        let dir = std::env::temp_dir().join(format!(
            "svpn-bundle-test-{}-{:p}",
            std::process::id(),
            &0u8 as *const u8
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let gfw = dir.join(DEFAULT_GFWLIST_NAME);
        let db = dir.join(DEFAULT_GEOIP_DB_NAME);
        std::fs::write(&gfw, b"example.com\n").expect("write dummy gfwlist");
        std::fs::write(&db, b"not a real mmdb").expect("write dummy db");

        // gfwlist fallback: applied in gfwlist and chinadns modes, not full.
        assert_eq!(
            bundled_gfwlist(Mode::GfwList, &dir).as_deref(),
            Some(gfw.as_path())
        );
        assert_eq!(
            bundled_gfwlist(Mode::ChinaDns, &dir).as_deref(),
            Some(gfw.as_path()),
            "chinadns must auto-apply a bundled gfwlist (iOS-aligned force-tunnel override)"
        );
        assert!(bundled_gfwlist(Mode::Full, &dir).is_none());

        // geoip fallback: chinadns only, and only when no chnroute is set.
        assert_eq!(
            bundled_geoip(Mode::ChinaDns, false, &dir).as_deref(),
            Some(db.as_path())
        );
        assert!(bundled_geoip(Mode::ChinaDns, true, &dir).is_none());
        assert!(bundled_geoip(Mode::GfwList, false, &dir).is_none());
        assert!(bundled_geoip(Mode::Full, false, &dir).is_none());

        // An empty dir yields nothing for any mode.
        let empty = dir.join("empty");
        std::fs::create_dir_all(&empty).expect("create empty subdir");
        assert!(bundled_gfwlist(Mode::ChinaDns, &empty).is_none());
        assert!(bundled_geoip(Mode::ChinaDns, false, &empty).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_config_parses() {
        let json = r#"{
            "server": "1.2.3.4:8388",
            "password": "pw",
            "cipher": "aes-256-gcm",
            "tun_ip": "10.1.0.2",
            "peer_ip": "10.1.0.1",
            "set_dns": true
        }"#;
        let fc: FileConfig = serde_json::from_str(json).expect("parse");
        assert_eq!(fc.server.as_deref(), Some("1.2.3.4:8388"));
        assert_eq!(fc.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(fc.tun_ip, Some(Ipv4Addr::new(10, 1, 0, 2)));
        assert_eq!(fc.set_dns, Some(true));
    }

    #[test]
    fn server_nat_flag_and_default_ttl() {
        let args = ServerArgs {
            config: None,
            listen: Some("0.0.0.0:1".to_string()),
            password: Some("pw".to_string()),
            cipher: None,
            transport: None,
            padding: None,
            workers: None,
            tcp_window_mb: None,
            tcp_rotate_every: Some(256),
            udp_rotate_every: None,
            reconnect_interval: None,
            reconnect_max: None,
            tun_name: None,
            tun_ip: Some(Ipv4Addr::new(10, 9, 0, 1)),
            tun_netmask: None,
            peer_ip: Some(Ipv4Addr::new(10, 9, 0, 2)),
            tun_ip6: None,
            mtu: None,
            nat: true,
            lease_ttl_secs: None,
            approve_routes: None,
            auto_approve_routes: false,
            assign_pool: None,
            reserved_ips: None,
            assign_ttl_secs: None,
            lease_file: None,
            hostname: None,
        };
        let cfg = args.resolve().expect("resolve");
        assert!(cfg.nat);
        assert_eq!(cfg.lease_ttl, Duration::from_secs(DEFAULT_LEASE_TTL_SECS));
    }

    #[test]
    fn mesh_config_resolves_and_validates() {
        let base = ClientArgs {
            config: None,
            server: Some("host:1".to_string()),
            password: Some("pw".to_string()),
            tun_ip: Some(Ipv4Addr::new(10, 77, 0, 2)),
            peer_ip: Some(Ipv4Addr::new(10, 77, 0, 1)),
            ..ClientArgs::empty()
        };

        // Defaults: no mesh.
        let cfg = base.clone().resolve().expect("resolve");
        assert!(cfg.advertise_routes.is_empty());
        assert!(!cfg.accept_routes);
        assert!(cfg.tun.ip6.is_none());

        // Advertise + accept + tun_ip6 resolve through.
        let mut m = base.clone();
        m.advertise_routes = Some(vec![
            "192.168.200.0/24".parse().unwrap(),
            "fd42:cafe::/64".parse().unwrap(),
        ]);
        m.accept_routes = true;
        m.tun_ip6 = Some("fd07:7::2/64".parse().unwrap());
        let cfg = m.resolve().expect("resolve mesh");
        assert_eq!(cfg.advertise_routes.len(), 2);
        assert!(cfg.accept_routes);
        assert_eq!(cfg.tun.ip6.unwrap().to_string(), "fd07:7::2/64");

        // A default route may not be advertised.
        let mut d = base.clone();
        d.advertise_routes = Some(vec!["0.0.0.0/0".parse().unwrap()]);
        assert!(matches!(
            d.resolve(),
            Err(ConfigError::Invalid {
                field: "advertise_routes",
                ..
            })
        ));

        // More than MAX_ROUTES is rejected.
        let mut o = base;
        o.advertise_routes = Some(
            (0..=MAX_ROUTES)
                .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256).parse().unwrap())
                .collect(),
        );
        assert!(matches!(
            o.resolve(),
            Err(ConfigError::Invalid {
                field: "advertise_routes",
                ..
            })
        ));
    }

    #[test]
    fn server_mesh_approval_resolves_and_rejects_nat_combo() {
        let base = ServerArgs {
            config: None,
            listen: Some("0.0.0.0:1".to_string()),
            password: Some("pw".to_string()),
            cipher: None,
            transport: None,
            padding: None,
            workers: None,
            tcp_window_mb: None,
            tcp_rotate_every: Some(256),
            udp_rotate_every: None,
            reconnect_interval: None,
            reconnect_max: None,
            tun_name: None,
            tun_ip: Some(Ipv4Addr::new(10, 77, 0, 1)),
            tun_netmask: None,
            peer_ip: Some(Ipv4Addr::new(10, 77, 0, 2)),
            tun_ip6: None,
            mtu: None,
            nat: false,
            lease_ttl_secs: None,
            approve_routes: None,
            auto_approve_routes: false,
            assign_pool: None,
            reserved_ips: None,
            assign_ttl_secs: None,
            lease_file: None,
            hostname: None,
        };

        let cfg = base.clone().resolve().expect("resolve");
        assert!(!cfg.route_approval.auto);
        assert!(cfg.route_approval.allowlist.is_empty());

        let mut a = base.clone();
        a.approve_routes = Some(vec!["192.168.0.0/16".parse().unwrap()]);
        a.tun_ip6 = Some("fd07:7::1/64".parse().unwrap());
        let cfg = a.resolve().expect("resolve approval");
        assert_eq!(cfg.route_approval.allowlist.len(), 1);
        assert_eq!(cfg.tun.ip6.unwrap().prefix(), 64);

        // Mesh settings + NAT mode are mutually exclusive.
        let mut n = base;
        n.nat = true;
        n.auto_approve_routes = true;
        assert!(matches!(
            n.resolve(),
            Err(ConfigError::Invalid { field: "nat", .. })
        ));
    }

    #[test]
    fn assign_pool_ipv4_subset_and_defaults() {
        let cfg = ServerArgs::test_base().resolve().expect("resolve");
        assert!(cfg.assign_pool.is_none());
        assert_eq!(cfg.reserved_ips, vec![Ipv4Addr::new(10, 9, 0, 2)]);
        assert_eq!(cfg.assign_ttl, Duration::from_secs(DEFAULT_ASSIGN_TTL_SECS));
        #[cfg(not(windows))]
        assert_eq!(
            cfg.lease_file.as_deref(),
            Some(Path::new("/var/lib/shadowvpn/leases.json"))
        );
        #[cfg(windows)]
        {
            let p = cfg.lease_file.expect("default lease file");
            assert_eq!(p.file_name().unwrap(), "leases.json");
            assert!(p.to_string_lossy().contains("shadowvpn"));
        }

        let mut a = ServerArgs::test_base();
        a.assign_pool = Some("10.9.0.128/25".parse().unwrap());
        a.reserved_ips = Some(vec![Ipv4Addr::new(10, 9, 0, 10)]);
        a.assign_ttl_secs = Some(3600);
        a.lease_file = Some("/tmp/leases.json".into());
        let cfg = a.resolve().expect("valid subset");
        assert_eq!(cfg.assign_pool.unwrap().to_string(), "10.9.0.128/25");
        assert_eq!(
            cfg.reserved_ips,
            vec![Ipv4Addr::new(10, 9, 0, 2), Ipv4Addr::new(10, 9, 0, 10)]
        );
        assert_eq!(cfg.assign_ttl, Duration::from_secs(3600));
        assert_eq!(
            cfg.lease_file.as_deref(),
            Some(Path::new("/tmp/leases.json"))
        );

        let mut d = ServerArgs::test_base();
        d.lease_file = Some("-".into());
        assert!(d.resolve().unwrap().lease_file.is_none());

        assert_eq!(
            default_lease_file(Some(Path::new("/etc/shadowvpn/server.json"))),
            PathBuf::from("/etc/shadowvpn/server.json.leases.json")
        );
    }

    #[test]
    fn assign_pool_rejects_ipv6_non_subset_and_degenerate() {
        let mut v6 = ServerArgs::test_base();
        v6.assign_pool = Some("fd07:7::/64".parse().unwrap());
        assert!(matches!(
            v6.resolve(),
            Err(ConfigError::Invalid {
                field: "assign_pool",
                ..
            })
        ));

        let mut outside = ServerArgs::test_base();
        outside.assign_pool = Some("10.8.0.0/24".parse().unwrap());
        assert!(matches!(
            outside.resolve(),
            Err(ConfigError::Invalid {
                field: "assign_pool",
                ..
            })
        ));

        let mut supernet = ServerArgs::test_base();
        supernet.assign_pool = Some("10.9.0.0/16".parse().unwrap());
        assert!(matches!(
            supernet.resolve(),
            Err(ConfigError::Invalid {
                field: "assign_pool",
                ..
            })
        ));

        // /30 = network, server, reserved peer, broadcast → no hosts.
        let mut empty = ServerArgs::test_base();
        empty.assign_pool = Some("10.9.0.0/30".parse().unwrap());
        assert!(matches!(
            empty.resolve(),
            Err(ConfigError::Invalid {
                field: "assign_pool",
                ..
            })
        ));
    }

    #[test]
    fn tun_ip6_prefix_over_96_still_resolves() {
        let mut args = ServerArgs::test_base();
        args.tun_ip6 = Some("fd07:7::1/128".parse().unwrap());
        let cfg = args
            .resolve()
            .expect("static-only /128 hub must still start");
        assert_eq!(cfg.tun.ip6.unwrap().prefix(), 128);
    }

    #[test]
    fn file_config_parses_assign_keys() {
        let json = r#"{
            "server": "0.0.0.0:8388",
            "assign_pool": "10.9.0.128/25",
            "reserved_ips": ["10.9.0.10"],
            "assign_ttl_secs": 3600,
            "lease_file": "-"
        }"#;
        let fc: FileConfig = serde_json::from_str(json).expect("parse");
        assert_eq!(fc.assign_pool.unwrap().to_string(), "10.9.0.128/25");
        assert_eq!(fc.reserved_ips.unwrap(), vec![Ipv4Addr::new(10, 9, 0, 10)]);
        assert_eq!(fc.assign_ttl_secs, Some(3600));
        assert_eq!(fc.lease_file.as_deref(), Some("-"));
    }

    fn auto_client_base() -> ClientArgs {
        ClientArgs {
            server: Some("vpn.example.com:8388".to_string()),
            password: Some("pw".to_string()),
            ..ClientArgs::empty()
        }
    }

    #[test]
    fn tun_ip_and_peer_ip_both_omitted_is_auto_tun() {
        let cfg = auto_client_base().resolve().expect("resolve auto");
        assert!(cfg.auto_tun);
        assert!(cfg.want_ip6);
        assert_eq!(cfg.tun.ip, Ipv4Addr::UNSPECIFIED);
        assert_eq!(cfg.tun.peer_ip, Ipv4Addr::UNSPECIFIED);
        assert_eq!(cfg.tun.netmask, DEFAULT_NETMASK);
        assert!(cfg.tun.ip6.is_none());
        assert!(cfg.state_file.is_some());
    }

    #[test]
    fn tun_ip_or_peer_ip_alone_is_an_error() {
        let mut ip_only = auto_client_base();
        ip_only.tun_ip = Some(Ipv4Addr::new(10, 9, 0, 2));
        assert!(matches!(
            ip_only.resolve(),
            Err(ConfigError::Invalid {
                field: "tun_ip",
                ..
            })
        ));

        let mut peer_only = auto_client_base();
        peer_only.peer_ip = Some(Ipv4Addr::new(10, 9, 0, 1));
        assert!(matches!(
            peer_only.resolve(),
            Err(ConfigError::Invalid {
                field: "tun_ip",
                ..
            })
        ));
    }

    #[test]
    fn auto_with_static_tun_ip6_clears_want_ip6() {
        let mut args = auto_client_base();
        args.tun_ip6 = Some("fd07:7::2/64".parse().unwrap());
        let cfg = args.resolve().expect("auto + static v6");
        assert!(cfg.auto_tun);
        assert!(!cfg.want_ip6);
        assert_eq!(cfg.tun.ip6.unwrap().to_string(), "fd07:7::2/64");
    }

    #[test]
    fn both_tun_addresses_stay_static() {
        let mut args = auto_client_base();
        args.tun_ip = Some(Ipv4Addr::new(10, 9, 0, 2));
        args.peer_ip = Some(Ipv4Addr::new(10, 9, 0, 1));
        let cfg = args.resolve().expect("static");
        assert!(!cfg.auto_tun);
        assert!(!cfg.want_ip6);
        assert_eq!(cfg.tun.ip, Ipv4Addr::new(10, 9, 0, 2));
        assert_eq!(cfg.tun.peer_ip, Ipv4Addr::new(10, 9, 0, 1));
    }

    #[test]
    fn cache_overlay_still_sends_flag_want_ip6() {
        let mut cfg = auto_client_base().resolve().expect("resolve auto");
        assert!(cfg.want_ip6);
        cfg.overlay_cached_assignment(
            Ipv4Addr::new(10, 9, 0, 37),
            DEFAULT_NETMASK,
            Ipv4Addr::new(10, 9, 0, 1),
            Some("fd07:7::a09:25/64".parse().unwrap()),
        );
        // Overlay wrote tun_ip6; the request flag must still follow want_ip6.
        assert!(cfg.want_ip6);
        assert!(cfg.tun.ip6.is_some());
        let node_id = [
            0xc0, 0xff, 0xee, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        let bytes = cfg.assign_request(node_id);
        assert_eq!(bytes[0], 0x00);
        assert_eq!(bytes[1], 0x03);
        assert_eq!(bytes[2] & FLAG_WANT_IP6, FLAG_WANT_IP6);
        assert_eq!(&bytes[3..19], &node_id);
    }

    #[test]
    fn auto_tick_is_assign_request_not_five_byte_keepalive() {
        let mut cfg = auto_client_base().resolve().expect("resolve auto");
        cfg.overlay_cached_assignment(
            Ipv4Addr::new(10, 9, 0, 37),
            DEFAULT_NETMASK,
            Ipv4Addr::new(10, 9, 0, 1),
            None,
        );
        let node_id = [0x11u8; 16];
        // Magic DNS defaults on, so the tick is AssignRequest + NameAdvert.
        let ticks = cfg.auto_tick_payloads(node_id);
        assert_eq!(ticks.len(), 2, "AssignRequest + NameAdvert");
        assert!(ticks[0].starts_with(&[0x00, 0x03]));
        assert_eq!(&ticks[0][3..19], &node_id);
        assert!(ticks[1].starts_with(&[0x00, 0x05]));
        assert!(
            ticks.iter().all(|p| p.len() != 5),
            "auto mode must not send a 5-byte keepalive"
        );

        cfg.magic_dns = false;
        let ticks = cfg.auto_tick_payloads(node_id);
        assert_eq!(ticks.len(), 1, "no mesh, no magic → AssignRequest only");
        assert!(ticks[0].starts_with(&[0x00, 0x03]));

        cfg.accept_routes = true;
        cfg.magic_dns = true;
        let mesh_ticks = cfg.auto_tick_payloads(node_id);
        assert_eq!(mesh_ticks.len(), 3);
        assert!(mesh_ticks[0].starts_with(&[0x00, 0x03]));
        assert_eq!(&mesh_ticks[0][3..19], &node_id);
        assert!(mesh_ticks.iter().all(|p| p.len() != 5));
    }

    #[test]
    fn magic_dns_defaults_and_hostname_sanitize() {
        let cfg = auto_client_base().resolve().expect("resolve");
        assert!(cfg.magic_dns);
        assert_eq!(cfg.magic_dns_suffix, "svpn");
        assert!(!cfg.hostname.is_empty());

        let mut args = auto_client_base();
        args.hostname = Some("My-Laptop.local".into());
        args.no_magic_dns = true;
        args.magic_dns_suffix = Some("SVPN".into());
        let cfg = args.resolve().expect("resolve");
        assert_eq!(cfg.hostname, "my-laptop");
        assert!(!cfg.magic_dns);
        assert_eq!(cfg.magic_dns_suffix, "svpn");

        let mut bad = auto_client_base();
        bad.magic_dns_suffix = Some("   ".into());
        assert!(matches!(
            bad.resolve(),
            Err(ConfigError::Invalid {
                field: "magic_dns_suffix",
                ..
            })
        ));
    }

    #[test]
    fn state_file_override_and_default() {
        let mut args = auto_client_base();
        args.state_file = Some(PathBuf::from("/tmp/node.state"));
        let cfg = args.resolve().expect("override");
        assert_eq!(
            cfg.state_file.as_deref(),
            Some(Path::new("/tmp/node.state"))
        );

        let dir = std::env::temp_dir().join(format!(
            "svpn-state-cfg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let cfg_path = dir.join("client.json");
        std::fs::write(&cfg_path, b"{}").expect("write empty config");
        let mut with_cfg = auto_client_base();
        with_cfg.config = Some(cfg_path.clone());
        let cfg = with_cfg.resolve().expect("default next to config");
        let mut expect = cfg_path.into_os_string();
        expect.push(".state");
        assert_eq!(cfg.state_file.as_deref(), Some(Path::new(&expect)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
