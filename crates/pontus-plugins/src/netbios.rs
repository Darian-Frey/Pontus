//! A minimal, clean-room NetBIOS Name Service codec (F-046) — just enough to send
//! a node-status (NBSTAT) request and parse the name table a host returns over
//! UDP 137. No third-party dependency; built from the public NetBIOS-over-TCP/IP
//! spec (RFC 1002), not any vendored data (C-001).

/// One entry in a host's NetBIOS name table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NbName {
    /// The (trimmed) 15-character NetBIOS name.
    pub name: String,
    /// The 16th byte — the service/suffix code (0x00 workstation, 0x20 server, …).
    pub suffix: u8,
    /// A group (vs unique) name.
    pub group: bool,
}

impl NbName {
    /// A human label for the common suffix codes.
    pub fn service(&self) -> &'static str {
        match (self.suffix, self.group) {
            (0x00, false) => "workstation",
            (0x00, true) => "domain/workgroup",
            (0x20, false) => "file server",
            (0x03, false) => "messenger",
            (0x1b, false) => "domain master browser",
            (0x1c, true) => "domain controllers",
            (0x1d, false) => "master browser",
            (0x1e, true) => "browser elections",
            _ => "other",
        }
    }
}

/// Encode the NetBIOS name `*` (a wildcard node-status query) in first-level
/// encoding: each byte becomes two nibble characters offset from 'A'.
fn encoded_wildcard_name() -> Vec<u8> {
    // The 16-byte NetBIOS name for a node-status query is '*' then 15 NULs.
    let mut name = vec![b'*'];
    name.extend(std::iter::repeat_n(0u8, 15));
    let mut out = vec![0x20]; // length of the encoded label (32 bytes)
    for b in name {
        out.push(b'A' + (b >> 4));
        out.push(b'A' + (b & 0x0f));
    }
    out.push(0x00); // root label terminator
    out
}

/// Build an NBSTAT (node status) request for the wildcard name, with `txid` as the
/// transaction id.
pub fn build_nbstat_request(txid: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&txid.to_be_bytes()); // transaction id
    pkt.extend_from_slice(&[0x00, 0x00]); // flags: standard query, broadcast off
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    pkt.extend(encoded_wildcard_name()); // QNAME
    pkt.extend_from_slice(&[0x00, 0x21]); // QTYPE = NBSTAT
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    pkt
}

/// Parse an NBSTAT response's name table. Walks past the header, echoed question
/// and answer RR fixed fields to the RDATA, then reads `num_names` 18-byte entries
/// (each a 15-byte name, a suffix byte and 2 flag bytes). Tolerant of a short tail.
pub fn parse_nbstat_response(pkt: &[u8]) -> Vec<NbName> {
    // Header is 12 bytes; ANCOUNT (offset 6) must be ≥ 1.
    if pkt.len() < 12 || u16::from_be_bytes([pkt[6], pkt[7]]) == 0 {
        return Vec::new();
    }
    let mut i = 12;
    // Skip the question/answer NAME: a sequence of length-prefixed labels ending in
    // a 0x00 byte (the node-status name is a single 0x20 label + terminator).
    while i < pkt.len() {
        let len = pkt[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        i += len;
    }
    // Answer RR fixed fields: TYPE(2) CLASS(2) TTL(4) RDLENGTH(2) then RDATA.
    i += 2 + 2 + 4 + 2;
    if i >= pkt.len() {
        return Vec::new();
    }
    let num = pkt[i] as usize;
    i += 1;

    let mut names = Vec::new();
    for _ in 0..num {
        if i + 18 > pkt.len() {
            break; // truncated
        }
        let raw = &pkt[i..i + 15];
        let suffix = pkt[i + 15];
        let flags = u16::from_be_bytes([pkt[i + 16], pkt[i + 17]]);
        let name = String::from_utf8_lossy(raw).trim_end().to_string();
        if !name.is_empty() {
            names.push(NbName { name, suffix, group: flags & 0x8000 != 0 });
        }
        i += 18;
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_the_wildcard_query() {
        let req = build_nbstat_request(0x1234);
        assert_eq!(&req[0..2], &[0x12, 0x34], "transaction id");
        // QTYPE NBSTAT (0x0021) + QCLASS IN (0x0001) close the packet.
        assert_eq!(&req[req.len() - 4..], &[0x00, 0x21, 0x00, 0x01]);
        // The wildcard '*' (0x2A) encodes to 'C''K' at the front of the label.
        assert_eq!(&req[13..15], b"CK", "'*' → CK in first-level encoding");
    }

    #[test]
    fn parses_a_name_table() {
        // Build a minimal NBSTAT response: header (ANCOUNT=1), a 0x20 name label +
        // terminator, RR fixed fields, then two names.
        let mut pkt = vec![0x12, 0x34, 0x84, 0x00]; // id + response flags
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // QD=0,AN=1,NS=0,AR=0
        pkt.push(0x20); // name label length
        pkt.extend(std::iter::repeat_n(b'A', 32)); // encoded name (content irrelevant to parse)
        pkt.push(0x00); // terminator
        pkt.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // TYPE, CLASS
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // TTL
        pkt.extend_from_slice(&[0x00, 0x00]); // RDLENGTH (ignored by the tolerant parser)
        pkt.push(0x02); // num_names = 2
        // Name 1: "FILESRV" padded to 15, suffix 0x20 (server), unique.
        let mut n1 = b"FILESRV".to_vec();
        n1.resize(15, b' ');
        pkt.extend(n1);
        pkt.extend_from_slice(&[0x20, 0x00, 0x00]);
        // Name 2: "WORKGROUP" suffix 0x00, group.
        let mut n2 = b"WORKGROUP".to_vec();
        n2.resize(15, b' ');
        pkt.extend(n2);
        pkt.extend_from_slice(&[0x00, 0x80, 0x00]); // group flag set

        let names = parse_nbstat_response(&pkt);
        assert_eq!(names.len(), 2);
        assert_eq!(names[0], NbName { name: "FILESRV".into(), suffix: 0x20, group: false });
        assert_eq!(names[0].service(), "file server");
        assert_eq!(names[1], NbName { name: "WORKGROUP".into(), suffix: 0x00, group: true });
        assert_eq!(names[1].service(), "domain/workgroup");
    }

    #[test]
    fn a_response_with_no_answers_yields_nothing() {
        let pkt = vec![0x12, 0x34, 0x84, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]; // ANCOUNT=0
        assert!(parse_nbstat_response(&pkt).is_empty());
        assert!(parse_nbstat_response(&[]).is_empty());
    }
}
