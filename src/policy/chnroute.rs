//! China IPv4 route table for **chinadns / chnroute mode**.
//!
//! A [`ChnRoute`] is the set of IPv4 ranges allocated to China (the classic
//! `chnroute.txt` derived from APNIC delegations). chinadns mode uses it to
//! decide whether a DNS answer points at a domestic address: if the local
//! resolver returns an in-China IP the domain is treated as domestic and left on
//! the direct path; otherwise the clean upstream's answer is trusted and routed
//! through the tunnel. `chnroute` mode instead takes its complement
//! ([`ChnRoute::complement_prefixes`]) and installs that as tunnel routes, so
//! routing is decided purely by destination IP with no DNS lookup.
//!
//! # File format
//!
//! One CIDR per line, e.g. `1.0.1.0/24`. Blank lines and `#` comments are
//! ignored. Ranges are merged on load, so lookups are a binary search over a
//! compact, sorted, non-overlapping set.

use std::net::Ipv4Addr;
use std::path::Path;

/// A merged, sorted set of China IPv4 ranges (inclusive `[start, end]` as
/// `u32`).
#[derive(Debug, Default, Clone)]
pub struct ChnRoute {
    ranges: Vec<(u32, u32)>,
}

impl ChnRoute {
    /// Build a route table from an iterator of raw `a.b.c.d/len` lines.
    ///
    /// Unparsable lines, blanks, and `#` comments are skipped. Overlapping or
    /// adjacent ranges are merged.
    pub fn from_lines<I, S>(lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for line in lines {
            if let Some(r) = parse_cidr(line.as_ref()) {
                ranges.push(r);
            }
        }
        Self {
            ranges: merge(ranges),
        }
    }

    /// Load a route table from a newline-delimited CIDR file.
    pub fn load(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(Self::from_lines(text.lines()))
    }

    /// Build a route table directly from inclusive `[start, end]` `u32` ranges
    /// (used by the GeoIP loader). Ranges are sorted and merged.
    pub fn from_ranges(ranges: Vec<(u32, u32)>) -> Self {
        Self {
            ranges: merge(ranges),
        }
    }

    /// Number of merged ranges.
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Whether the table has no ranges.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Whether `ip` falls inside any China range.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        // Find the last range whose start <= v, then check its end.
        match self.ranges.binary_search_by(|&(start, _)| start.cmp(&v)) {
            Ok(_) => true, // v is exactly a range start
            Err(0) => false,
            Err(idx) => {
                let (_, end) = self.ranges[idx - 1];
                v <= end
            }
        }
    }

    /// Return the minimal set of CIDR prefixes covering every IPv4 address
    /// **outside** this table, minus `extra_deny`.
    ///
    /// Used by `chnroute` mode: installing the result as tunnel routes sends
    /// all non-China traffic into the tun by destination IP, without waiting
    /// for a DNS lookup, while China addresses (and anything in `extra_deny`)
    /// stay on the direct path. The result is sorted and non-overlapping.
    ///
    /// Callers must supply the addresses that may never be tunnelled in
    /// `extra_deny` (see [`protected_v4_cidrs`]); an empty table with no deny
    /// ranges would otherwise yield `0.0.0.0/0`.
    pub fn complement_prefixes(&self, extra_deny: &[(Ipv4Addr, u8)]) -> Vec<(Ipv4Addr, u8)> {
        let mut ranges = self.ranges.clone();
        for &(addr, prefix) in extra_deny {
            if let Some(r) = cidr_to_range(addr, prefix) {
                ranges.push(r);
            }
        }
        let gaps = invert(&merge(ranges));
        let mut out = Vec::new();
        for (start, end) in gaps {
            out.extend(range_to_cidrs(start, end));
        }
        out
    }
}

/// Parse a comma-separated list of bare IPv4 addresses and/or IPv4 CIDR
/// ranges into `(network_addr, prefix)` pairs.
///
/// Bare addresses count as `/32`; whitespace and empty items are ignored;
/// host bits in a CIDR are masked off (e.g. `1.2.3.4/24` → `1.2.3.0/24`).
/// Used for the `precluded_ips` config key, which pins addresses — above all
/// the VPN server's public IP — onto the direct path ahead of the chnroute
/// set.
///
/// Returns `Err` listing **every** unparsable item so the caller can fail
/// loudly: silently dropping one entry here would leave a server address
/// unprotected, and routing it into the tun creates an amplification loop.
pub fn parse_precluded_ips(input: &str) -> Result<Vec<(Ipv4Addr, u8)>, Vec<String>> {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for raw in input.split(',') {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        match parse_ip_or_cidr(item) {
            Some(v) => ok.push(v),
            None => bad.push(item.to_string()),
        }
    }
    if bad.is_empty() {
        Ok(ok)
    } else {
        Err(bad)
    }
}

/// Parse `a.b.c.d` (as `/32`) or `a.b.c.d/len`, normalizing to the network
/// address. IPv6 is intentionally rejected: the chnroute/route machinery is
/// IPv4-only and never installs IPv6 tunnel routes in this mode.
fn parse_ip_or_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a.trim(), p.trim().parse::<u8>().ok()?),
        None => (s, 32),
    };
    let ip = addr.parse::<Ipv4Addr>().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Some((Ipv4Addr::from(u32::from(ip) & mask), prefix))
}

/// Convert an IPv4 CIDR into an inclusive `[start, end]` `u32` range.
pub fn prefix_range(base: Ipv4Addr, prefix: u8) -> Option<(u32, u32)> {
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = u32::from(base) & mask;
    Some((start, start | !mask))
}

/// Whether two IPv4 CIDR prefixes share at least one address.
///
/// Used as the last line of defence before installing a tunnel route: a
/// `precluded_ips` range must never be covered, even partially, by a prefix
/// produced by the complement calculation.
pub fn prefixes_intersect(a: Ipv4Addr, a_len: u8, b: Ipv4Addr, b_len: u8) -> bool {
    let (a_s, a_e) = match prefix_range(a, a_len) {
        Some(r) => r,
        None => return false,
    };
    let (b_s, b_e) = match prefix_range(b, b_len) {
        Some(r) => r,
        None => return false,
    };
    a_s <= b_e && b_s <= a_e
}

/// IPv4 ranges that must **never** be routed into the tun.
///
/// Without these, the complement of a China route table would also contain
/// loopback, the LAN carrying the encrypted datagrams to the server,
/// link-local and multicast space. Installing those into the tun either breaks
/// local networking or feeds the client's own VPN traffic back into the tunnel
/// (an amplification loop). The server address is added separately at runtime
/// because it is not known here.
pub fn protected_v4_cidrs() -> Vec<(Ipv4Addr, u8)> {
    vec![
        (Ipv4Addr::new(0, 0, 0, 0), 8),      // "this" network
        (Ipv4Addr::new(10, 0, 0, 0), 8),     // RFC1918 (also the default TUN subnet)
        (Ipv4Addr::new(100, 64, 0, 0), 10),  // CGNAT / carrier-grade NAT
        (Ipv4Addr::new(127, 0, 0, 0), 8),    // loopback
        (Ipv4Addr::new(169, 254, 0, 0), 16), // link-local
        (Ipv4Addr::new(172, 16, 0, 0), 12),  // RFC1918
        (Ipv4Addr::new(192, 168, 0, 0), 16), // RFC1918
        (Ipv4Addr::new(198, 18, 0, 0), 15),  // benchmarking
        (Ipv4Addr::new(224, 0, 0, 0), 4),    // multicast
        (Ipv4Addr::new(240, 0, 0, 0), 4),    // reserved (incl. 255.255.255.255)
    ]
}

/// Convert a CIDR into an inclusive `[start, end]` `u32` range.
fn cidr_to_range(addr: Ipv4Addr, prefix: u8) -> Option<(u32, u32)> {
    prefix_range(addr, prefix)
}

/// Complement of a sorted, merged range list: the gaps between ranges.
fn invert(merged: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut next: u64 = 0;
    for &(start, end) in merged {
        let s = start as u64;
        let e = end as u64;
        if s > next {
            out.push((next as u32, (s - 1) as u32));
        }
        if e >= u32::MAX as u64 {
            return out;
        }
        if e + 1 > next {
            next = e + 1;
        }
    }
    if next <= u32::MAX as u64 {
        out.push((next as u32, u32::MAX));
    }
    out
}

/// Split one inclusive range into the fewest possible CIDR prefixes.
///
/// At each step take the largest power-of-two block that is aligned at the
/// current address and fits in what remains. Arithmetic is done in `u64` so a
/// block covering the whole space (`0.0.0.0/0`) cannot overflow `u32`.
fn range_to_cidrs(start: u32, end: u32) -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    let mut cur = start as u64;
    let last = end as u64;
    while cur <= last {
        let align = if cur == 0 {
            32
        } else {
            cur.trailing_zeros().min(32)
        };
        let mut size = 1u64 << align;
        while size > last - cur + 1 {
            size >>= 1;
        }
        let prefix = 32u8 - size.trailing_zeros() as u8;
        out.push((Ipv4Addr::from(cur as u32), prefix));
        cur += size;
        if cur > u32::MAX as u64 {
            break;
        }
    }
    out
}

/// Parse one `a.b.c.d/len` line into an inclusive `[start, end]` u32 range.
fn parse_cidr(line: &str) -> Option<(u32, u32)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (addr, len) = line.split_once('/')?;
    let base = u32::from(addr.trim().parse::<Ipv4Addr>().ok()?);
    let len: u32 = len.trim().parse().ok()?;
    if len > 32 {
        return None;
    }
    // mask with `len` leading ones; len==0 means the whole space.
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    let start = base & mask;
    let end = start | !mask;
    Some((start, end))
}

/// Sort and merge overlapping/adjacent ranges into a minimal set.
fn merge(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = out.last_mut() {
            // Merge when overlapping or directly adjacent (last.1 + 1 == start).
            if start <= last.1 || (last.1 != u32::MAX && start == last.1 + 1) {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        out.push((start, end));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_merges() {
        let r = ChnRoute::from_lines([
            "# comment",
            "1.0.1.0/24",
            "1.0.2.0/23", // adjacent to 1.0.1.0/24 -> merges
            "8.8.8.0/24",
            "garbage",
            "",
        ]);
        // 1.0.1.0/24 + 1.0.2.0/23 are contiguous (1.0.1.0 - 1.0.3.255) -> 1 range,
        // plus 8.8.8.0/24 -> 2 total.
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn contains_china_and_excludes_others() {
        let r = ChnRoute::from_lines(["1.0.1.0/24", "114.114.114.0/24"]);
        assert!(r.contains(ip("1.0.1.0")));
        assert!(r.contains(ip("1.0.1.255")));
        assert!(r.contains(ip("114.114.114.114")));
        assert!(!r.contains(ip("1.0.2.0")));
        assert!(!r.contains(ip("8.8.8.8"))); // Google DNS: not in China
        assert!(!r.contains(ip("0.0.0.0")));
        assert!(!r.contains(ip("255.255.255.255")));
    }

    #[test]
    fn from_ranges_merges_and_looks_up() {
        // Two adjacent ranges merge; lookups still work.
        let r = ChnRoute::from_ranges(vec![
            (u32::from(ip("1.0.0.0")), u32::from(ip("1.0.0.255"))),
            (u32::from(ip("1.0.1.0")), u32::from(ip("1.0.1.255"))),
            (u32::from(ip("8.8.8.0")), u32::from(ip("8.8.8.255"))),
        ]);
        assert_eq!(r.len(), 2);
        assert!(r.contains(ip("1.0.0.7")));
        assert!(r.contains(ip("1.0.1.7")));
        assert!(r.contains(ip("8.8.8.8")));
        assert!(!r.contains(ip("1.0.2.0")));
    }

    #[test]
    fn full_space_contains_everything() {
        let r = ChnRoute::from_lines(["0.0.0.0/0"]);
        assert!(r.contains(ip("0.0.0.0")));
        assert!(r.contains(ip("255.255.255.255")));
        assert!(r.contains(ip("123.45.67.89")));
    }

    /// Whether `addr` is covered by any prefix in the list.
    fn covered(prefixes: &[(Ipv4Addr, u8)], addr: Ipv4Addr) -> bool {
        let v = u32::from(addr);
        prefixes.iter().any(|&(base, len)| {
            let (s, e) = cidr_to_range(base, len).unwrap();
            v >= s && v <= e
        })
    }

    #[test]
    fn range_to_cidrs_splits_minimally() {
        // Whole space is a single /0 and must not overflow.
        assert_eq!(range_to_cidrs(0, u32::MAX), vec![(ip("0.0.0.0"), 0)]);
        // An aligned /24.
        assert_eq!(
            range_to_cidrs(u32::from(ip("1.1.1.0")), u32::from(ip("1.1.1.255"))),
            vec![(ip("1.1.1.0"), 24)]
        );
        // Unaligned start forces a descending split: 1.1.1.1 .. 1.1.1.8.
        let got = range_to_cidrs(u32::from(ip("1.1.1.1")), u32::from(ip("1.1.1.8")));
        assert_eq!(got.len(), 4);
        for &(base, len) in &got {
            let (s, _) = cidr_to_range(base, len).unwrap();
            assert_eq!(s, u32::from(base), "prefix must be a network address");
        }
    }

    #[test]
    fn invert_handles_empty_and_full() {
        assert_eq!(invert(&[]), vec![(0, u32::MAX)]);
        assert!(invert(&[(0, u32::MAX)]).is_empty());
        assert_eq!(invert(&[(100, 200)]), vec![(0, 99), (201, u32::MAX)]);
    }

    #[test]
    fn complement_excludes_china_and_deny_but_covers_the_rest() {
        let china = ChnRoute::from_lines(["1.0.1.0/24", "114.114.114.0/24"]);
        let mut deny = protected_v4_cidrs();
        deny.push((ip("203.0.113.5"), 32)); // stand-in for the VPN server IP

        let prefixes = china.complement_prefixes(&deny);
        assert!(!prefixes.is_empty());
        assert!(!covered(&prefixes, ip("1.0.1.7")), "China IP must stay direct");
        assert!(!covered(&prefixes, ip("114.114.114.114")));
        assert!(!covered(&prefixes, ip("192.168.1.1")), "LAN must stay direct");
        assert!(!covered(&prefixes, ip("127.0.0.1")), "loopback must stay direct");
        assert!(!covered(&prefixes, ip("203.0.113.5")), "server IP must stay direct");
        assert!(covered(&prefixes, ip("8.8.8.8")), "foreign IP must be tunnelled");
        assert!(covered(&prefixes, ip("1.1.1.1")));
        assert!(covered(&prefixes, ip("8.8.4.4")));
        assert!(covered(&prefixes, ip("1.0.0.1")));
        assert!(covered(&prefixes, ip("1.0.2.0")));

        for &(base, len) in &prefixes {
            assert!(len <= 32);
            let (s, _) = cidr_to_range(base, len).unwrap();
            assert_eq!(s, u32::from(base));
        }
    }

    #[test]
    fn complement_of_full_table_is_empty() {
        let china = ChnRoute::from_lines(["0.0.0.0/0"]);
        assert!(china.complement_prefixes(&protected_v4_cidrs()).is_empty());
    }

    #[test]
    fn cidr_to_range_rejects_bad_prefix() {
        assert_eq!(cidr_to_range(ip("0.0.0.0"), 0), Some((0, u32::MAX)));
        assert_eq!(
            cidr_to_range(ip("8.8.8.8"), 32),
            Some((u32::from(ip("8.8.8.8")), u32::from(ip("8.8.8.8"))))
        );
        assert_eq!(cidr_to_range(ip("8.8.8.8"), 33), None);
    }

    #[test]
    fn parses_precluded_ips_mixed_list() {
        let got = parse_precluded_ips(
            " 203.0.113.7 , 198.51.100.0/24, ,1.2.3.4/24,8.8.8.8/32,9.9.9.9 ",
        )
        .unwrap();
        assert_eq!(
            got,
            vec![
                (ip("203.0.113.7"), 32),
                (ip("198.51.100.0"), 24),
                // host bits masked off
                (ip("1.2.3.0"), 24),
                (ip("8.8.8.8"), 32),
                (ip("9.9.9.9"), 32),
            ]
        );
        assert!(parse_precluded_ips("").unwrap().is_empty());
        assert!(parse_precluded_ips("  , , ").unwrap().is_empty());
    }

    #[test]
    fn rejects_every_bad_precluded_entry() {
        // A silent skip here would leave the server address unprotected.
        let bad = parse_precluded_ips("1.1.1.1, not-an-ip, 2.2.2.0/33, ::1, 3.3.3.3").unwrap_err();
        assert_eq!(bad, vec!["not-an-ip", "2.2.2.0/33", "::1"]);
    }

    #[test]
    fn prefixes_intersect_detects_partial_overlap() {
        assert!(prefixes_intersect(ip("8.8.8.0"), 24, ip("8.8.8.8"), 32));
        assert!(prefixes_intersect(ip("0.0.0.0"), 0, ip("203.0.113.7"), 32));
        assert!(!prefixes_intersect(
            ip("8.8.8.0"),
            24,
            ip("8.8.9.0"),
            24
        ));
    }

    #[test]
    fn precluded_ips_override_the_chnroute_file() {
        // Both the bare IP and the CIDR lie OUTSIDE the China set, so without
        // the override they would be installed as tunnel routes.
        let china = ChnRoute::from_lines(["1.0.1.0/24"]);
        let precluded = parse_precluded_ips("8.8.8.8, 203.0.113.0/24").unwrap();

        let without = china.complement_prefixes(&protected_v4_cidrs());
        assert!(covered(&without, ip("8.8.8.8")));
        assert!(covered(&without, ip("203.0.113.7")));

        let mut deny = protected_v4_cidrs();
        deny.extend(precluded.iter().copied());
        let with = china.complement_prefixes(&deny);
        assert!(!covered(&with, ip("8.8.8.8")), "bare /32 must stay direct");
        assert!(
            !covered(&with, ip("203.0.113.7")),
            "CIDR range must stay direct"
        );
        // Other foreign destinations are unaffected.
        assert!(covered(&with, ip("1.1.1.1")));
        assert!(covered(&with, ip("8.8.4.4")));
        // No installed prefix may intersect a precluded range (belt+braces).
        for &(base, len) in &with {
            assert!(
                !precluded
                    .iter()
                    .any(|&(b, p)| prefixes_intersect(base, len, b, p))
            );
        }
    }
}
