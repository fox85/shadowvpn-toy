//! IPv4 CIDR sets used by **chinadns mode** and by the policy **exclude list**.
//!
//! Two distinct sets share one parser and one lookup engine in this module:
//!
//! * [`ChnRoute`] — the IPv4 ranges allocated to China (the classic
//!   `chnroute.txt` derived from APNIC delegations). chinadns mode uses it to
//!   decide whether a DNS answer points at a domestic address: if the local
//!   resolver returns an in-China IP the domain is treated as domestic and left
//!   on the direct path; otherwise the clean upstream's answer is trusted and
//!   routed through the tunnel.
//! * [`ExcludeList`] — destination addresses that must **never** be routed
//!   into the tun. Loaded from an external CIDR file (see
//!   [`ExcludeList::load`]); anything matching stays on the direct path.
//!
//! # File format
//!
//! One CIDR per line, e.g. `1.0.1.0/24` or `8.8.8.8/32`. Blank lines, `#`
//! comments (whole-line or trailing), and a bare IPv4 address (treated as
//! `/32`) are accepted. Malformed lines are skipped. Ranges are merged on load,
//! so lookups are a binary search over a compact, sorted, non-overlapping set.
//!
//! ```text
//! # exclude.txt — one CIDR per line
//! 8.8.8.8/32
//! 1.1.1.0/24        # trailing comment
//! 10.0.0.0/8
//! ```

use std::net::Ipv4Addr;
use std::path::Path;

use log::warn;

/// A merged, sorted set of IPv4 ranges (inclusive `[start, end]` as `u32`).
///
/// Used for the China route table; [`ExcludeList`] is a thin wrapper with the
/// same lookup semantics but a different meaning at the call site.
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
        let (ranges, _) = parse_lines(lines);
        Self { ranges }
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

    /// Whether `ip` falls inside any range of this table.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        range_contains(&self.ranges, ip)
    }
}

/// A set of destination IPv4 CIDRs that must never be tunneled.
///
/// Loaded from an external file via [`ExcludeList::load`]; one CIDR per line.
/// The server's own address is *always* excluded separately by
/// [`crate::policy::route::TunRouter`] — this list is an additional,
/// operator-supplied set that is unioned with it, never a replacement.
#[derive(Debug, Default, Clone)]
pub struct ExcludeList {
    ranges: Vec<(u32, u32)>,
}

impl ExcludeList {
    /// Build an exclude list from an iterator of CIDR lines.
    ///
    /// Blank lines / comments are ignored and malformed lines are skipped,
    /// exactly like [`ChnRoute::from_lines`].
    pub fn from_lines<I, S>(lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (ranges, _) = parse_lines(lines);
        Self { ranges }
    }

    /// Load an exclude list from a newline-delimited CIDR file.
    ///
    /// This is the "external import" entry point. Unlike
    /// [`ChnRoute::load`], it warns about malformed, non-comment lines: a typo
    /// in an exclude list silently *un*-excludes an address, so it must be
    /// visible at startup rather than discovered as unexpected tunnelled
    /// traffic. A missing/unreadable file is still a hard error.
    pub fn load(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)?;
        let (ranges, skipped) = parse_lines(text.lines());
        if skipped > 0 {
            warn!(
                "exclude list {}: skipped {skipped} malformed line(s); \
                 those addresses will NOT be excluded",
                path.display()
            );
        }
        Ok(Self { ranges })
    }

    /// Number of merged CIDR ranges in the list.
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    /// Whether the list has no ranges.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Whether `ip` is excluded, i.e. falls inside any imported CIDR.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        range_contains(&self.ranges, ip)
    }
}

/// Parse CIDR lines into merged ranges, also reporting how many non-comment
/// lines failed to parse.
fn parse_lines<I, S>(lines: I) -> (Vec<(u32, u32)>, usize)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut skipped = 0usize;
    for line in lines {
        let raw = line.as_ref();
        // Whole-line comment or blank: ignore without counting as an error.
        let code = raw.split('#').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        match parse_cidr(code) {
            Some(r) => ranges.push(r),
            None => skipped += 1,
        }
    }
    (merge(ranges), skipped)
}

/// Parse one `a.b.c.d/len` line (or a bare `a.b.c.d`, meaning `/32`) into an
/// inclusive `[start, end]` u32 range.
fn parse_cidr(line: &str) -> Option<(u32, u32)> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let (addr, len) = match line.split_once('/') {
        Some((a, l)) => (a, l.trim().parse::<u32>().ok()?),
        // Bare address is a convenience shorthand for a /32 host route.
        None => (line, 32),
    };
    let base = u32::from(addr.trim().parse::<Ipv4Addr>().ok()?);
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

/// Binary-search membership over merged, non-overlapping ranges.
fn range_contains(ranges: &[(u32, u32)], ip: Ipv4Addr) -> bool {
    let v = u32::from(ip);
    // Find the last range whose start <= v, then check its end.
    match ranges.binary_search_by(|&(start, _)| start.cmp(&v)) {
        Ok(_) => true, // v is exactly a range start
        Err(0) => false,
        Err(idx) => {
            let (_, end) = ranges[idx - 1];
            v <= end
        }
    }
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

    #[test]
    fn exclude_list_accepts_single_host_cidr() {
        // The format asked for: one CIDR per line, e.g. 8.8.8.8/32.
        let x = ExcludeList::from_lines(["8.8.8.8/32"]);
        assert_eq!(x.len(), 1);
        assert!(x.contains(ip("8.8.8.8")));
        assert!(!x.contains(ip("8.8.8.7")));
        assert!(!x.contains(ip("8.8.8.9")));
        assert!(!x.contains(ip("8.8.4.4")));
    }

    #[test]
    fn exclude_list_merges_subnets_and_ignores_comments() {
        let x = ExcludeList::from_lines([
            "# exclude.txt",
            "",
            "10.0.0.0/8",
            "10.1.0.0/16", // fully inside the /8 -> merged away
            "192.168.1.0/24   # LAN",
            "1.1.1.1", // bare address shorthand == /32
        ]);
        assert_eq!(x.len(), 3);
        assert!(x.contains(ip("10.255.255.255")));
        assert!(x.contains(ip("192.168.1.42")));
        assert!(!x.contains(ip("192.168.2.1")));
        assert!(x.contains(ip("1.1.1.1")));
        assert!(!x.contains(ip("1.1.1.2")));
    }

    #[test]
    fn exclude_list_counts_malformed_lines() {
        let (ranges, skipped) = parse_lines([
            "8.8.8.8/32",
            "not-a-cidr",
            "999.1.1.1/24",
            "1.2.3.4/33",
            "# only a comment",
            "  ",
        ]);
        assert_eq!(ranges.len(), 1);
        assert_eq!(skipped, 3);
    }

    #[test]
    fn exclude_list_full_space() {
        let x = ExcludeList::from_lines(["0.0.0.0/0"]);
        assert!(x.contains(ip("0.0.0.0")));
        assert!(x.contains(ip("8.8.8.8")));
        assert!(x.contains(ip("255.255.255.255")));
    }

    #[test]
    fn exclude_list_load_from_file() {
        // Exercises the external-import path end to end.
        let mut path = std::env::temp_dir();
        path.push(format!("shadowvpn-exclude-test-{}.txt", std::process::id()));
        std::fs::write(
            &path,
            "# one CIDR per line\n8.8.8.8/32\n1.1.1.0/24\n\nbroken line\n",
        )
        .unwrap();
        let x = ExcludeList::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(x.len(), 2);
        assert!(x.contains(ip("8.8.8.8")));
        assert!(x.contains(ip("1.1.1.200")));
        assert!(!x.contains(ip("1.1.2.1")));
    }
}
