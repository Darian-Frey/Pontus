//! Standalone traceroute with per-hop RTTs and AS-path enrichment (F-039).
//!
//! Distinct from the scan-time raw-ICMP topology recording (F-009): this shells
//! out to the user's own `traceroute` (D-006), so it handles IPv4/IPv6 and RTTs
//! without raw-socket privilege in our process, then annotates each hop that
//! answered from a public IP with its ASN/owner via the enrichment lookup (F-027).

use crate::enrich::enrich_ip;
use crate::error::Result;
use serde::Serialize;
use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

/// One hop on the path: the router/host that answered at this TTL (or none), its
/// round-trip times, and — for a public IP — its AS/owner.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TraceHop {
    pub ttl: u8,
    pub host: Option<String>,
    pub ip: Option<IpAddr>,
    pub rtts_ms: Vec<f64>,
    pub asn: Option<u32>,
    pub asn_name: Option<String>,
    pub country: Option<String>,
}

/// Run `traceroute` (`-6` for IPv6) to `target` and parse the hops. A missing
/// `traceroute` surfaces as an I/O error — this command needs the user's tool (D-006).
pub fn run(target: &str, ipv6: bool, max_hops: u8, wait_s: u64) -> Result<Vec<TraceHop>> {
    let mut cmd = Command::new("traceroute");
    if ipv6 {
        cmd.arg("-6");
    }
    cmd.args(["-m", &max_hops.to_string(), "-w", &wait_s.max(1).to_string(), "-q", "3", target]);
    let out = cmd.output()?;
    Ok(parse(&String::from_utf8_lossy(&out.stdout)))
}

/// Enrich each hop that answered from a public IP with its ASN/owner/country (F-027).
pub fn enrich(hops: &mut [TraceHop], timeout: Duration) {
    for h in hops.iter_mut() {
        if let Some(ip) = h.ip {
            if let Ok(e) = enrich_ip(ip, timeout) {
                h.asn = e.asn;
                h.asn_name = e.asn_name;
                h.country = e.country;
            }
        }
    }
}

/// Parse `traceroute` stdout into hops (non-hop lines, e.g. the header, are skipped).
fn parse(output: &str) -> Vec<TraceHop> {
    output.lines().filter_map(parse_line).collect()
}

/// Parse one hop line — `<ttl>  host (ip)  r1 ms  r2 ms  r3 ms`, or `*` for no
/// reply. Tolerant of numeric (`-n`) output and load-balanced multi-IP hops (the
/// first responder wins).
fn parse_line(line: &str) -> Option<TraceHop> {
    let mut it = line.split_whitespace();
    let ttl: u8 = it.next()?.parse().ok()?;
    let mut host = None;
    let mut ip: Option<IpAddr> = None;
    let mut rtts = Vec::new();
    for tok in it {
        if tok == "*" || tok == "ms" {
            continue;
        }
        if let Ok(v) = tok.parse::<f64>() {
            rtts.push(v);
        } else if let Some(inner) = tok.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
            if let Ok(a) = inner.parse::<IpAddr>() {
                ip.get_or_insert(a);
            }
        } else if let Ok(a) = tok.parse::<IpAddr>() {
            ip.get_or_insert(a);
        } else if ip.is_none() && host.is_none() {
            host = Some(tok.to_string());
        }
    }
    Some(TraceHop { ttl, host, ip, rtts_ms: rtts, asn: None, asn_name: None, country: None })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_hop() {
        let h = parse_line(" 1  _gateway (192.168.1.1)  0.481 ms  0.503 ms  0.472 ms").unwrap();
        assert_eq!(h.ttl, 1);
        assert_eq!(h.host.as_deref(), Some("_gateway"));
        assert_eq!(h.ip, Some("192.168.1.1".parse().unwrap()));
        assert_eq!(h.rtts_ms, vec![0.481, 0.503, 0.472]);
    }

    #[test]
    fn parses_numeric_and_ipv6_hops() {
        let h = parse_line(" 3  93.184.216.34  8.2 ms  9.1 ms  8.8 ms").unwrap();
        assert_eq!(h.ip, Some("93.184.216.34".parse().unwrap()));
        assert!(h.host.is_none());
        assert_eq!(h.rtts_ms, vec![8.2, 9.1, 8.8]);

        let v6 = parse_line(" 4  dns.google (2001:4860:4860::8888)  10.1 ms").unwrap();
        assert_eq!(v6.ip, Some("2001:4860:4860::8888".parse().unwrap()));
        assert_eq!(v6.host.as_deref(), Some("dns.google"));
    }

    #[test]
    fn no_reply_and_header_lines() {
        let star = parse_line(" 2  * * *").unwrap();
        assert_eq!(star.ttl, 2);
        assert!(star.ip.is_none() && star.rtts_ms.is_empty());
        // The banner line is not a hop.
        assert!(parse_line("traceroute to example.com (93.184.216.34), 30 hops max, 60 byte packets").is_none());
    }

    #[test]
    fn parse_skips_the_header() {
        let out = "traceroute to h (1.1.1.1), 30 hops max\n 1  a (10.0.0.1)  1.0 ms\n 2  * * *\n";
        let hops = parse(out);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].ttl, 1);
        assert_eq!(hops[1].ip, None);
    }
}
