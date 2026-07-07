//! Passive host discovery (F-047, ratified by D-013).
//!
//! A listen-only discovery mode: join the standard self-announcement multicast
//! groups — **mDNS** (224.0.0.251:5353) and **SSDP** (239.255.255.250:1900) — for
//! a bounded window and record the hosts that announce *themselves*, seeding them
//! as assets. Near-zero packets sent; suited to sensitive networks.
//!
//! Strictly within the D-013 boundary: the sockets are **not** promiscuous, only
//! the discovery groups are joined, and nothing beyond a host's self-declared
//! name/service is read. This is the passive dual of the active discovery in
//! F-001, not traffic capture.

use socket2::{Domain, Protocol, Socket, Type};
use std::collections::BTreeMap;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const SSDP_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// A host observed announcing itself on the local segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub ip: IpAddr,
    /// The announce protocols it was heard on (`mdns`, `ssdp`).
    pub protocols: Vec<String>,
    /// Self-declared hostname (from an mDNS A/AAAA record), if any.
    pub hostname: Option<String>,
    /// A service type (mDNS) or device/server string (SSDP), if any.
    pub info: Option<String>,
}

/// Listen for host self-announcements for `duration`, returning one merged
/// [`Sighting`] per source IP (sorted). Best-effort: a group that can't be joined
/// (e.g. no multicast route) is skipped rather than failing the whole listen.
pub fn listen(duration: Duration) -> Vec<Sighting> {
    let mut sockets = Vec::new();
    if let Ok(s) = multicast_listener(MDNS_GROUP, 5353) {
        sockets.push(("mdns", s));
    }
    if let Ok(s) = multicast_listener(SSDP_GROUP, 1900) {
        sockets.push(("ssdp", s));
    }

    let mut seen: BTreeMap<IpAddr, Sighting> = BTreeMap::new();
    let deadline = Instant::now() + duration;
    let mut buf = [MaybeUninit::<u8>::uninit(); 4096];

    while Instant::now() < deadline {
        let mut got_any = false;
        for (proto, sock) in &sockets {
            match sock.recv_from(&mut buf) {
                Ok((n, addr)) => {
                    got_any = true;
                    let Some(src) = addr.as_socket().map(|s| s.ip()) else { continue };
                    // SAFETY: recv_from initialised the first `n` bytes.
                    let data = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                    let (hostname, info) = match *proto {
                        "mdns" => parse_mdns(data, src),
                        _ => (None, parse_ssdp(data)),
                    };
                    merge(&mut seen, src, proto, hostname, info);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => {}
            }
        }
        if !got_any {
            std::thread::sleep(Duration::from_millis(20)); // idle: don't busy-spin
        }
    }
    seen.into_values().collect()
}

/// Fold one packet's findings into the per-IP sighting map.
fn merge(
    seen: &mut BTreeMap<IpAddr, Sighting>,
    ip: IpAddr,
    proto: &str,
    hostname: Option<String>,
    info: Option<String>,
) {
    let entry = seen.entry(ip).or_insert_with(|| Sighting {
        ip,
        protocols: Vec::new(),
        hostname: None,
        info: None,
    });
    if !entry.protocols.iter().any(|p| p == proto) {
        entry.protocols.push(proto.to_string());
    }
    if entry.hostname.is_none() {
        entry.hostname = hostname;
    }
    if entry.info.is_none() {
        entry.info = info;
    }
}

/// A non-blocking IPv4 multicast listener joined to `group` on `port`, sharable
/// with other listeners on the host (e.g. avahi on 5353) via REUSEADDR/REUSEPORT.
fn multicast_listener(group: Ipv4Addr, port: u16) -> io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    sock.set_reuse_port(true)?;
    sock.bind(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port).into())?;
    sock.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Extract a host's self-declared name (from an A/AAAA record matching the source)
/// and best-effort service type from an mDNS packet. Tolerant of truncation.
fn parse_mdns(pkt: &[u8], source: IpAddr) -> (Option<String>, Option<String>) {
    if pkt.len() < 12 {
        return (None, None);
    }
    let counts = |i: usize| u16::from_be_bytes([pkt[i], pkt[i + 1]]) as usize;
    let (qd, an, ns, ar) = (counts(4), counts(6), counts(8), counts(10));
    let mut pos = 12;

    // Skip the question section (name + qtype + qclass).
    for _ in 0..qd {
        let Some((_, next)) = read_name(pkt, pos) else { return (None, None) };
        pos = next + 4;
    }

    let mut hostname = None;
    let mut service = None;
    for _ in 0..(an + ns + ar) {
        let Some((name, next)) = read_name(pkt, pos) else { break };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        let rdata = &pkt[pos..pos + rdlen];
        match rtype {
            1 if rdlen == 4 => {
                let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
                if ip == source && hostname.is_none() {
                    hostname = Some(strip_local(&name));
                }
            }
            28 if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                if IpAddr::V6(Ipv6Addr::from(octets)) == source && hostname.is_none() {
                    hostname = Some(strip_local(&name));
                }
            }
            12 if service.is_none() && name.starts_with('_') => {
                // A PTR whose owner is a service type (`_http._tcp.local`).
                service = Some(strip_local(&name));
            }
            _ => {}
        }
        pos += rdlen;
    }
    (hostname, service)
}

/// Decode a DNS name at `pos`, following compression pointers, returning the
/// dotted name and the offset just past the name *in the record stream*.
fn read_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut next = start;
    let mut jumped = false;
    let mut hops = 0;
    loop {
        let len = *pkt.get(pos)?;
        if len & 0xC0 == 0xC0 {
            let ptr = (((len & 0x3f) as usize) << 8) | *pkt.get(pos + 1)? as usize;
            if !jumped {
                next = pos + 2;
            }
            pos = ptr;
            jumped = true;
            hops += 1;
            if hops > 32 {
                return None; // compression loop guard
            }
        } else if len == 0 {
            if !jumped {
                next = pos + 1;
            }
            break;
        } else {
            let s = pos + 1;
            let e = s + len as usize;
            if e > pkt.len() {
                return None;
            }
            labels.push(String::from_utf8_lossy(&pkt[s..e]).into_owned());
            pos = e;
        }
    }
    Some((labels.join("."), next))
}

/// Drop a trailing `.local`/`.local.` and any trailing dot from an mDNS name.
fn strip_local(name: &str) -> String {
    let n = name.trim_end_matches('.');
    n.strip_suffix(".local").unwrap_or(n).to_string()
}

/// Extract a device/server description from an SSDP NOTIFY/response (plain text).
/// Prefers the `SERVER` header, falling back to `NT`/`USN`.
fn parse_ssdp(pkt: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(pkt);
    let header = |name: &str| {
        text.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    header("SERVER").or_else(|| header("NT")).or_else(|| header("USN")).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Build a compressed DNS name: labels then a pointer back to `ptr_to`.
    fn dns_name(labels: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for l in labels {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn reads_a_plain_name() {
        let name = dns_name(&["host", "local"]);
        let (n, next) = read_name(&name, 0).unwrap();
        assert_eq!(n, "host.local");
        assert_eq!(next, name.len());
    }

    #[test]
    fn reads_a_compressed_name() {
        // Packet: at offset 0 "local"\0, then at offset 7 "host" + pointer to 0.
        let mut pkt = dns_name(&["local"]); // 0: 05 'local' 00  (len 7)
        let base = pkt.len();
        pkt.push(4);
        pkt.extend_from_slice(b"host");
        pkt.push(0xC0);
        pkt.push(0x00); // pointer to offset 0
        let (n, next) = read_name(&pkt, base).unwrap();
        assert_eq!(n, "host.local");
        assert_eq!(next, pkt.len(), "offset resumes past the pointer, not the target");
    }

    #[test]
    fn strips_the_local_suffix() {
        assert_eq!(strip_local("nas.local."), "nas");
        assert_eq!(strip_local("_http._tcp.local"), "_http._tcp");
    }

    #[test]
    fn ssdp_server_header_is_extracted_case_insensitively() {
        let pkt = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\
                    server: Linux/4.9 UPnP/1.0 MiniDLNA/1.2\r\nNT: upnp:rootdevice\r\n\r\n";
        assert_eq!(parse_ssdp(pkt).as_deref(), Some("Linux/4.9 UPnP/1.0 MiniDLNA/1.2"));
        // Falls back to NT when there's no SERVER.
        let no_server = b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\n\r\n";
        assert_eq!(parse_ssdp(no_server).as_deref(), Some("upnp:rootdevice"));
    }

    #[test]
    fn mdns_extracts_hostname_from_matching_a_record() {
        // Header: id=0, flags=0x8400 (response), QD=0, AN=1, NS=0, AR=0.
        let mut pkt = vec![0x00, 0x00, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        pkt.extend(dns_name(&["nas", "local"])); // RR owner name
        pkt.extend_from_slice(&[0x00, 0x01]); // TYPE A
        pkt.extend_from_slice(&[0x80, 0x01]); // CLASS (cache-flush | IN)
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x78]); // TTL
        pkt.extend_from_slice(&[0x00, 0x04]); // RDLENGTH
        pkt.extend_from_slice(&[192, 168, 1, 50]); // A rdata

        let src: IpAddr = "192.168.1.50".parse().unwrap();
        let (host, _svc) = parse_mdns(&pkt, src);
        assert_eq!(host.as_deref(), Some("nas"));
        // A different source → no hostname claimed (the record isn't about it).
        let (other, _) = parse_mdns(&pkt, "192.168.1.99".parse().unwrap());
        assert!(other.is_none());
    }
}
