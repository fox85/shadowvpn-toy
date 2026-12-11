//! Lightweight policy routing for the ShadowVPN **client**.
//!
//! Instead of pushing *all* traffic through the tunnel, policy routing sends
//! only selected destinations through it and leaves the rest on the direct path.
//! A small split-DNS [`proxy`] decides, per query, whether a name should be
//! tunneled and hands the resolved addresses to a user-mode [`route`]r, which
//! programs a host route for each one into the tun device using the OS's native
//! routing interface (rtnetlink on Linux, `PF_ROUTE` on macOS, the IP Helper API
//! on Windows). There is no dependency on `ipset`, `iptables`/nft, or `fwmark`,
//! so it runs on **Linux, macOS, and Windows** alike; direct traffic stays on
//! the normal kernel path.
//!
//! Two modes are offered (see [`Mode`]):
//!
//! * **gfwlist** — tunnel names listed in a [`gfwlist`] file; everything else
//!   resolves and routes directly.
//! * **chinadns** — query a domestic and a clean resolver in parallel and tunnel
//!   anything that does not resolve to an in-China address ([`chnroute`], which
//!   can also be built from a GeoIP database via [`geoip`]).
//!
//! [`Mode::Full`] disables all of this (the historical behavior: the whole TUN
//! is the tunnel and routing is the operator's job).

pub mod cache;
pub mod chnroute;
pub mod dns;
pub mod dnsconf;
pub mod geoip;
pub mod gfwlist;
pub mod intercept;
pub mod proxy;
pub mod route;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

pub use intercept::{attract_destinations, build_reply, classify, DnsQuery};
pub use proxy::{chinadns_decision, Decision, IpSink, Resolver};

/// Which policy-routing strategy the client should run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// No policy routing: the entire TUN is the tunnel (routing is manual).
    Full,
    /// Tunnel only the domains listed in the gfwlist file.
    GfwList,
    /// Tunnel anything that does not resolve to an in-China address.
    ChinaDns,
    /// Route purely by destination IP: everything outside the China CIDR set
    /// goes into the tun, everything inside it stays direct. No DNS proxy, no
    /// DNS interception, no DNS cache.
    ChnRoute,
}

impl Mode {
    /// Parse a mode name. Accepts `full`/`off`/`none`, `gfwlist`,
    /// `chinadns`/`china`, and `chnroute` (case-insensitive).
    pub fn from_name(name: &str) -> Result<Self, PolicyError> {
        match name.to_ascii_lowercase().as_str() {
            "full" | "off" | "none" => Ok(Mode::Full),
            "gfwlist" => Ok(Mode::GfwList),
            "chinadns" | "china" => Ok(Mode::ChinaDns),
            "chnroute" => Ok(Mode::ChnRoute),
            other => Err(PolicyError::UnknownMode(other.to_string())),
        }
    }

    /// The canonical name of this mode.
    pub fn name(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::GfwList => "gfwlist",
            Mode::ChinaDns => "chinadns",
            Mode::ChnRoute => "chnroute",
        }
    }

    /// Whether this mode installs destination routes (i.e. not `full`).
    pub fn is_enabled(self) -> bool {
        !matches!(self, Mode::Full)
    }

    /// Whether this mode needs the split-DNS proxy, TUN DNS interception, DNS
    /// cache, and pre-warming. `chnroute` mode routes by IP alone and needs none
    /// of them.
    pub fn needs_dns_proxy(self) -> bool {
        matches!(self, Mode::GfwList | Mode::ChinaDns)
    }
}

/// Errors specific to policy-routing configuration.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The mode name was not recognized.
    #[error("unknown policy mode: {0} (expected full|gfwlist|chinadns|chnroute)")]
    UnknownMode(String),
}

/// Common (mostly outside-China) domains pre-resolved on startup so their first
/// real lookup is served from cache and their routes are pre-installed.
pub const DEFAULT_PREWARM: &[&str] = &[
    "google.com",
    "www.google.com",
    "www.gstatic.com",
    "fonts.gstatic.com",
    "ssl.gstatic.com",
    "www.googleapis.com",
    "ajax.googleapis.com",
    "accounts.google.com",
    "www.youtube.com",
    "youtube.com",
    "i.ytimg.com",
    "googlevideo.com",
    "twitter.com",
    "x.com",
    "abs.twimg.com",
    "pbs.twimg.com",
    "www.facebook.com",
    "static.xx.fbcdn.net",
    "www.instagram.com",
    "www.wikipedia.org",
    "en.wikipedia.org",
    "upload.wikimedia.org",
    "github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "telegram.org",
    "web.telegram.org",
    "www.reddit.com",
    "duckduckgo.com",
];

/// Fully resolved policy-routing configuration for the client.
#[derive(Debug, Clone)]
pub struct PolicyConfig {
    /// Active mode.
    pub mode: Mode,
    /// Address the split-DNS proxy listens on (point the resolver here).
    pub dns_listen: SocketAddr,
    /// Domestic / direct DNS upstream.
    pub dns_local: SocketAddr,
    /// Clean DNS upstream, reached through the tunnel.
    pub dns_remote: SocketAddr,
    /// gfwlist domain file: required in gfwlist mode; an optional force-tunnel
    /// override in chinadns mode.
    pub gfwlist: Option<PathBuf>,
    /// China route (CIDR) file (one source for chinadns / chnroute mode).
    pub chnroute: Option<PathBuf>,
    /// IPv4 CIDR ranges pinned onto the direct path in `chnroute` mode.
    /// Parsed from the `precluded_ips` config key (comma-separated IPs/CIDRs);
    /// these take precedence over the chnroute file regardless of whether the
    /// file lists them as domestic. Empty in every other mode.
    pub precluded_ips: Vec<(Ipv4Addr, u8)>,
    /// GeoLite2/GeoIP2 country database; when set, chinadns mode builds the
    /// China set from it (takes precedence over `chnroute`).
    pub geoip: Option<PathBuf>,
    /// ISO 3166-1 alpha-2 country code selected from the GeoIP database.
    pub geoip_country: String,
    /// Domains to pre-resolve into the cache on startup (empty = disabled).
    pub prewarm: Vec<String>,
    /// Where to persist the DNS cache across restarts (`None` = don't persist).
    pub cache_file: Option<PathBuf>,
    /// Per-query upstream timeout.
    pub dns_timeout: Duration,
    /// Answer joined-peer hostnames from the local Magic DNS table.
    pub magic_dns: bool,
    /// Suffix for Magic DNS names (`laptop` and `laptop.<suffix>`).
    pub magic_dns_suffix: String,
}

/// A running policy-routing setup: the (optional) DNS proxy task plus a guard
/// that removes the installed routes when dropped.
pub struct PolicyHandle {
    /// The DNS proxy serve loop; resolves only on a fatal socket error.
    /// `None` in `chnroute` mode, which runs no DNS proxy.
    pub task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
    /// Shared resolver used by the UDP stub and by TUN DNS intercept.
    /// `None` in `chnroute` mode, so TUN DNS interception stays off.
    pub resolver: Option<std::sync::Arc<Resolver>>,
    _guard: route::RouteGuard,
    /// Persists the DNS cache to disk on drop (when a cache file is configured).
    _cache_guard: Option<CacheGuard>,
}

/// Saves the shared DNS cache to disk when dropped.
struct CacheGuard {
    cache: std::sync::Arc<cache::DnsCache>,
    path: PathBuf,
}

impl Drop for CacheGuard {
    fn drop(&mut self) {
        self.cache.save(&self.path);
    }
}

/// Start policy routing and the split-DNS resolver.
///
/// Loads the mode's data file, builds the [`route::TunRouter`] (seeding a route
/// for the clean DNS upstream so it is reached through the tunnel, plus host
/// routes that attract public resolver IPs onto the TUN), and spawns the
/// optional UDP stub on `dns_listen`. DNS queries that appear on the TUN as
/// IPv4 UDP/53 are intercepted in user-mode by the same [`Resolver`]. The
/// returned [`PolicyHandle`] owns the teardown guard, so keep it alive for as
/// long as policy routing should remain in effect. Works on Linux, macOS, and
/// Windows.
///
/// `chnroute` mode takes a separate path ([`spawn_chnroute_only`]): it installs
/// the complement of the China CIDR set as tunnel routes and starts no DNS
/// subsystem at all. The `gfwlist` and `chinadns` paths below are unchanged.
pub async fn spawn(
    cfg: &PolicyConfig,
    tun_name: &str,
    tun_ip: std::net::Ipv4Addr,
    server_ip: std::net::IpAddr,
    direct_src: std::net::IpAddr,
    peers: std::sync::Arc<crate::magic::PeerTable>,
) -> anyhow::Result<PolicyHandle> {
    use anyhow::Context;
    use std::net::IpAddr;
    use std::sync::Arc;

    let policy_on = cfg.mode.is_enabled();
    let magic_on = cfg.magic_dns;
    if !policy_on && !magic_on {
        anyhow::bail!("policy::spawn called with neither policy routing nor magic DNS");
    }

    // IP-only mode: no DNS proxy, no interception, no cache, no prewarm.
    // Keeping this as an early, self-contained branch guarantees the gfwlist
    // and chinadns paths below keep their exact original behaviour.
    if cfg.mode == Mode::ChnRoute {
        return spawn_chnroute_only(cfg, tun_name, tun_ip, server_ip, direct_src).await;
    }

    let gfwlist = match cfg.mode {
        // Required in gfwlist mode: it is the sole routing decision.
        Mode::GfwList => {
            let p = cfg
                .gfwlist
                .as_ref()
                .context("gfwlist mode requires a gfwlist file")?;
            let list = gfwlist::GfwList::load(p)
                .with_context(|| format!("loading gfwlist from {}", p.display()))?;
            log::info!("loaded {} gfwlist domains from {}", list.len(), p.display());
            list
        }
        // Optional in chinadns mode: a force-tunnel override for names the
        // local-vs-clean race would otherwise misclassify as domestic.
        Mode::ChinaDns if cfg.gfwlist.is_some() => {
            let p = cfg.gfwlist.as_ref().unwrap();
            let list = gfwlist::GfwList::load(p)
                .with_context(|| format!("loading gfwlist from {}", p.display()))?;
            log::info!(
                "loaded {} gfwlist force-tunnel domains from {}",
                list.len(),
                p.display()
            );
            list
        }
        _ => gfwlist::GfwList::default(),
    };

    let chnroute = if matches!(cfg.mode, Mode::ChinaDns) {
        // GeoIP, when provided, takes precedence over a plain CIDR file.
        if let Some(db) = cfg.geoip.as_ref() {
            let routes = geoip::load_country_routes(db, &cfg.geoip_country).with_context(|| {
                format!(
                    "building {} routes from {}",
                    cfg.geoip_country,
                    db.display()
                )
            })?;
            log::info!(
                "loaded {} {} routes from GeoIP database {}",
                routes.len(),
                cfg.geoip_country,
                db.display()
            );
            routes
        } else {
            let p = cfg
                .chnroute
                .as_ref()
                .context("chinadns mode requires a chnroute file or a geoip database")?;
            let routes = chnroute::ChnRoute::load(p)
                .with_context(|| format!("loading chnroute from {}", p.display()))?;
            log::info!("loaded {} china routes from {}", routes.len(), p.display());
            routes
        }
    } else {
        chnroute::ChnRoute::default()
    };

    // Build the router that programs per-destination routes into the tun. The
    // server's own address is pinned as never-tunneled: its name typically
    // classifies as tunnel-worthy (a foreign IP), but routing it into the tun
    // would loop the client's own encrypted traffic back through the tunnel.
    let mut router = route::TunRouter::new(tun_name, tun_ip)
        .with_context(|| format!("setting up routing for tun device {tun_name}"))?;
    if let IpAddr::V4(v4) = server_ip {
        router = router.exclude(v4);
    }
    let router = Arc::new(router);

    // The clean upstream must itself be reached through the tunnel, so route it
    // there up front (before any query is forwarded to it). Full-mode Magic DNS
    // only forwards to dns_local and does not install per-dest routes.
    if policy_on {
        if let IpAddr::V4(v4) = cfg.dns_remote.ip() {
            router
                .add_route(v4)
                .with_context(|| format!("routing clean DNS upstream {v4} through the tunnel"))?;
        }
    }

    // Attract host DNS onto the TUN without rewriting the OS nameserver to
    // 127.0.0.1: /32 routes for well-known public resolvers, configured
    // upstreams, and the host's current non-loopback nameservers.
    let extra_dns = [cfg.dns_local.ip(), cfg.dns_remote.ip()]
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            _ => None,
        });
    let attract = intercept::attract_destinations(extra_dns);
    log::info!(
        "DNS intercept: attracting {} resolver IP(s) onto the tun",
        attract.len()
    );
    for ip in attract {
        if let Err(e) = router.add_route(ip) {
            log::debug!("DNS attract {ip}/32: {e}");
        }
    }

    // Shared DNS cache, pre-loaded from disk if persistence is enabled.
    let dns_cache = Arc::new(cache::DnsCache::new());
    if let Some(path) = cfg.cache_file.as_ref() {
        dns_cache.load(path);
    }

    // Source addresses to bind upstream DNS queries to. On Windows, with the tun
    // up, the OS otherwise mis-selects the tun as the source for the direct
    // (domestic) query — sending it through the tunnel so the domestic resolver
    // sees the server's foreign IP and returns foreign answers. Pinning the
    // direct query to the physical source and the tunneled query to the tun
    // address makes each path deterministic. Other platforms select correctly on
    // their own, so they keep the unspecified defaults.
    let sink: Arc<dyn IpSink> = router.clone();
    let resolver = Resolver::new(
        cfg.mode,
        gfwlist,
        chnroute,
        cfg.dns_local,
        cfg.dns_remote,
        cfg.dns_timeout,
        sink,
        Arc::clone(&dns_cache),
    );
    // Pin direct queries to the physical source (and, on Unix, the physical
    // interface) so they do not follow a tun /32 installed to attract host
    // DNS. Pin tunneled queries to the tun address so they take the tunnel.
    let resolver = resolver.with_bind_sources(direct_src, IpAddr::V4(tun_ip));
    let resolver = if let Some(dev) = intercept::interface_name_for_ip(direct_src) {
        resolver.with_direct_device(dev)
    } else {
        resolver
    };
    let resolver = if magic_on {
        resolver.with_magic(peers, cfg.magic_dns_suffix.clone())
    } else {
        let _ = peers;
        resolver
    };
    let resolver = Arc::new(resolver);

    let listener = tokio::net::UdpSocket::bind(cfg.dns_listen)
        .await
        .with_context(|| format!("binding DNS proxy on {}", cfg.dns_listen))?;
    if policy_on {
        log::info!(
            "policy routing active (mode={}); DNS intercept on TUN, UDP stub on {}",
            cfg.mode.name(),
            cfg.dns_listen
        );
    }
    if magic_on {
        log::info!(
            "magic DNS active (suffix={}); DNS intercept on TUN, UDP stub on {}",
            cfg.magic_dns_suffix,
            cfg.dns_listen
        );
    }

    // Pre-warm common domains in the background so their first real lookup is hot.
    // Full-mode Magic DNS is a forwarder, not a policy cache — skip.
    if policy_on && !cfg.prewarm.is_empty() {
        log::info!("pre-warming {} common domains", cfg.prewarm.len());
        tokio::spawn(proxy::prewarm(Arc::clone(&resolver), cfg.prewarm.clone()));
    }

    let cache_guard = cfg.cache_file.as_ref().map(|path| CacheGuard {
        cache: Arc::clone(&dns_cache),
        path: path.clone(),
    });

    let task = tokio::spawn(proxy::serve(listener, Arc::clone(&resolver)));
    Ok(PolicyHandle {
        task: Some(task),
        resolver: Some(resolver),
        _guard: route::RouteGuard::new(router),
        _cache_guard: cache_guard,
    })
}

/// Start `chnroute` mode: route purely by destination IP.
///
/// Loads the China CIDR set (a GeoIP database takes precedence over a plain
/// CIDR file), computes its complement, installs that complement as tunnel
/// routes, and returns a handle with **no DNS proxy, no TUN DNS interception,
/// no DNS cache and no pre-warming**. Every destination outside the China set
/// therefore reaches the tun immediately, with no DNS lookup involved.
///
/// A guard is created before the first routing syscall so that any early error
/// still removes the routes that were installed.
async fn spawn_chnroute_only(
    cfg: &PolicyConfig,
    tun_name: &str,
    tun_ip: std::net::Ipv4Addr,
    server_ip: std::net::IpAddr,
    direct_src: std::net::IpAddr,
) -> anyhow::Result<PolicyHandle> {
    use anyhow::Context;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    // 1. Load the China set. GeoIP takes precedence, exactly as in chinadns.
    let china = if let Some(db) = cfg.geoip.as_ref() {
        let routes = geoip::load_country_routes(db, &cfg.geoip_country).with_context(|| {
            format!(
                "building {} routes from {}",
                cfg.geoip_country,
                db.display()
            )
        })?;
        log::info!(
            "loaded {} {} routes from GeoIP database {}",
            routes.len(),
            cfg.geoip_country,
            db.display()
        );
        routes
    } else {
        let p = cfg
            .chnroute
            .as_ref()
            .context("chnroute mode requires a chnroute file or a geoip database")?;
        let routes = chnroute::ChnRoute::load(p)
            .with_context(|| format!("loading chnroute from {}", p.display()))?;
        log::info!("loaded {} china routes from {}", routes.len(), p.display());
        routes
    };
    // An empty set would invert into "the whole internet", which is almost
    // certainly a misconfigured/empty file. Refuse rather than tunnel the LAN.
    anyhow::ensure!(
        !china.is_empty(),
        "chnroute mode: the China route set is empty (check the chnroute/geoip file)"
    );

    // 2. Build the router. The VPN server's own address is always excluded:
    // routing it into the tun would loop the client's encrypted datagrams.
    let mut router = route::TunRouter::new(tun_name, tun_ip)
        .with_context(|| format!("setting up routing for tun device {tun_name}"))?;
    if let IpAddr::V4(v4) = server_ip {
        router = router.exclude(v4);
    }
    // Bare /32 entries also feed the router's single-address exclusion set,
    // so the "prefix covers an excluded address" guard in install_prefixes
    // protects them independently of the complement calculation.
    for &(base, prefix) in &cfg.precluded_ips {
        if prefix == 32 {
            router = router.exclude(base);
        }
    }
    let router = Arc::new(router);
    let guard = route::RouteGuard::new(Arc::clone(&router));

    // 3. Carve out what must never be tunnelled. The China set already keeps
    // domestic destinations direct; these are the local/technical ranges whose
    // complement membership would break networking or create a feedback loop.
    let mut deny = chnroute::protected_v4_cidrs();
    if let IpAddr::V4(v4) = server_ip {
        deny.push((v4, 32));
    }
    let host_net = |ip: Ipv4Addr| -> (Ipv4Addr, u8) {
        (Ipv4Addr::from(u32::from(ip) & 0xffff_ff00), 24)
    };
    if let IpAddr::V4(v4) = direct_src {
        deny.push(host_net(v4));
    }
    deny.push(host_net(tun_ip));
    // User-declared exclusions win over the chnroute / GeoIP set. They are
    // carved out of the complement BEFORE any prefix is produced, so even a
    // range the file classifies as foreign stays on the direct path. This is
    // where the VPN server IP(s) are pinned up front.
    deny.extend(cfg.precluded_ips.iter().copied());
    if !cfg.precluded_ips.is_empty() {
        log::info!(
            "chnroute mode: {} precluded_ips range(s) pinned to the direct path (override chnroute)",
            cfg.precluded_ips.len()
        );
    }

    let prefixes = china.complement_prefixes(&deny);
    let prefix_count = prefixes.len();
    anyhow::ensure!(
        prefix_count > 0,
        "chnroute mode: no non-China prefixes left to install (check the chnroute file \
         and precluded_ips — excluding the whole IPv4 space leaves no tunnel route)"
    );
    log::info!(
        "chnroute mode: installing {} non-China prefixes into {} (DNS subsystem disabled)",
        prefix_count,
        tun_name
    );
    let started = std::time::Instant::now();
    // Thousands of routing syscalls must not block the async runtime. The
    // precluded ranges travel with the installer as a final overlap guard.
    let worker = Arc::clone(&router);
    let blocked = cfg.precluded_ips.clone();
    let installed = match tokio::task::spawn_blocking(move || {
        worker.install_prefixes(&prefixes, &blocked)
    })
    .await
    {
        Ok(n) => n,
        Err(e) => {
            log::warn!("chnroute route installer failed: {e}");
            0
        }
    };
    log::info!(
        "chnroute mode: {installed}/{prefix_count} prefixes installed in {:?}",
        started.elapsed()
    );
    if installed == 0 {
        anyhow::bail!(
            "chnroute mode could not install any tunnel route; check routing permissions \
             (root / CAP_NET_ADMIN on Linux, administrator on Windows)"
        );
    }

    Ok(PolicyHandle {
        task: None,
        resolver: None,
        _guard: guard,
        _cache_guard: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_modes() {
        assert_eq!(Mode::from_name("full").unwrap(), Mode::Full);
        assert_eq!(Mode::from_name("OFF").unwrap(), Mode::Full);
        assert_eq!(Mode::from_name("gfwlist").unwrap(), Mode::GfwList);
        assert_eq!(Mode::from_name("ChinaDNS").unwrap(), Mode::ChinaDns);
        assert_eq!(Mode::from_name("china").unwrap(), Mode::ChinaDns);
        assert_eq!(Mode::from_name("CHNROUTE").unwrap(), Mode::ChnRoute);
        assert_eq!(Mode::ChnRoute.name(), "chnroute");
        assert!(Mode::from_name("bogus").is_err());
    }

    #[test]
    fn enabled_flag() {
        assert!(!Mode::Full.is_enabled());
        assert!(Mode::GfwList.is_enabled());
        assert!(Mode::ChinaDns.is_enabled());
        assert!(Mode::ChnRoute.is_enabled());
    }

    #[test]
    fn dns_proxy_only_for_dns_based_modes() {
        assert!(!Mode::Full.needs_dns_proxy());
        assert!(Mode::GfwList.needs_dns_proxy());
        assert!(Mode::ChinaDns.needs_dns_proxy());
        // The whole point of chnroute mode: no split DNS at all.
        assert!(!Mode::ChnRoute.needs_dns_proxy());
    }
}
