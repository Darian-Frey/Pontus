//! DNS enumeration & hygiene (F-041) over the user's `dig` (D-006, no vendored
//! resolver library). Enumerates a domain's records and DNSSEC status, and checks
//! two misconfigurations: whether a nameserver allows a full zone transfer (AXFR),
//! and whether a server answers recursive queries for unrelated names (an open
//! recursive resolver).

use crate::error::Result;
use serde::Serialize;
use std::process::Command;
use std::time::Duration;

/// A domain's common resource records plus whether it is DNSSEC-signed.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DnsRecords {
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub ns: Vec<String>,
    pub mx: Vec<String>,
    pub txt: Vec<String>,
    pub caa: Vec<String>,
    pub soa: Option<String>,
    pub dnssec: bool,
}

/// Query the common record types for `domain` (through `server` if given).
pub fn records(domain: &str, server: Option<&str>, timeout: Duration) -> Result<DnsRecords> {
    let short = |rtype: &str| dig_short(domain, rtype, server, timeout);
    Ok(DnsRecords {
        a: short("A")?,
        aaaa: short("AAAA")?,
        ns: short("NS")?,
        mx: short("MX")?,
        txt: short("TXT")?,
        caa: short("CAA")?,
        soa: short("SOA")?.into_iter().next(),
        dnssec: parse_dnssec(&dig_full(domain, "A", server, &["+dnssec"], timeout)?),
    })
}

/// Attempt a zone transfer of `domain` from nameserver `ns`. Returns the
/// transferred records if the server allowed it (a misconfiguration), or `None`
/// if it refused/failed.
pub fn axfr(domain: &str, ns: &str, timeout: Duration) -> Result<Option<Vec<String>>> {
    Ok(parse_axfr(&dig_full(domain, "AXFR", Some(ns), &[], timeout)?))
}

/// Whether `server` answers a recursive query for an unrelated external name
/// (i.e. acts as an open resolver). Queries a well-known external domain.
pub fn open_resolver(server: &str, timeout: Duration) -> Result<bool> {
    Ok(parse_open_resolver(&dig_full("example.com", "A", Some(server), &[], timeout)?))
}

// ---- dig plumbing ---------------------------------------------------------

fn dig_short(name: &str, rtype: &str, server: Option<&str>, timeout: Duration) -> Result<Vec<String>> {
    let out = dig(name, rtype, server, &["+short"], timeout)?;
    Ok(out.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
}

fn dig_full(name: &str, rtype: &str, server: Option<&str>, extra: &[&str], timeout: Duration) -> Result<String> {
    dig(name, rtype, server, extra, timeout)
}

fn dig(name: &str, rtype: &str, server: Option<&str>, extra: &[&str], timeout: Duration) -> Result<String> {
    let secs = timeout.as_secs().max(1).to_string();
    let mut cmd = Command::new("dig");
    if let Some(s) = server {
        cmd.arg(format!("@{s}"));
    }
    cmd.args([format!("+time={secs}"), "+tries=1".to_string()]);
    for e in extra {
        cmd.arg(e);
    }
    cmd.args([rtype, name]);
    let out = cmd.output()?; // dig missing → I/O error, surfaced to the caller
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

// ---- parsers (pure, unit-tested) ------------------------------------------

/// A domain is DNSSEC-signed if a `+dnssec` response carries an RRSIG.
fn parse_dnssec(dig_output: &str) -> bool {
    dig_output.contains("RRSIG")
}

/// A successful AXFR returns the zone's resource records; a refused one prints a
/// failure and no records.
fn parse_axfr(dig_output: &str) -> Option<Vec<String>> {
    if dig_output.contains("Transfer failed") || dig_output.contains("failed:")
        || dig_output.contains("timed out") || dig_output.contains("refused")
    {
        return None;
    }
    let records: Vec<String> = dig_output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with(';'))
        .filter(|l| l.contains(" IN ") || l.contains("\tIN\t"))
        .map(str::to_string)
        .collect();
    // A real zone opens and closes with the SOA, so a genuine transfer has ≥ 2 RRs.
    (records.len() >= 2).then_some(records)
}

/// A server recursed for us if the reply is NOERROR with a non-empty answer.
fn parse_open_resolver(dig_output: &str) -> bool {
    let noerror = dig_output.contains("status: NOERROR");
    let answers = dig_output
        .lines()
        .find_map(|l| l.split_once("ANSWER: ").and_then(|(_, r)| r.split(',').next()).and_then(|n| n.trim().parse::<u32>().ok()))
        .unwrap_or(0);
    noerror && answers > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dnssec() {
        assert!(parse_dnssec("example.com. 300 IN A 1.2.3.4\nexample.com. 300 IN RRSIG A 8 2 ..."));
        assert!(!parse_dnssec("example.com. 300 IN A 1.2.3.4"));
    }

    #[test]
    fn detects_allowed_and_refused_axfr() {
        let ok = "; <<>> DiG <<>> @ns1 AXFR example.com\n\
example.com.\t3600\tIN\tSOA\tns1.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
example.com.\t3600\tIN\tNS\tns1.example.com.\n\
www.example.com.\t3600\tIN\tA\t93.184.216.34\n\
example.com.\t3600\tIN\tSOA\tns1.example.com. admin.example.com. 1 7200 3600 1209600 3600\n";
        let leaked = parse_axfr(ok).unwrap();
        assert!(leaked.len() >= 3, "leaked records: {leaked:?}");

        assert!(parse_axfr("; Transfer failed.\n").is_none());
        assert!(parse_axfr(";; Connection to 1.2.3.4#53 for example.com failed: connection refused.\n").is_none());
    }

    #[test]
    fn detects_open_resolver() {
        let recursed = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n\
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n\
example.com. 3600 IN A 93.184.216.34\n";
        assert!(parse_open_resolver(recursed));
        // REFUSED (authoritative-only server won't recurse) → not open.
        let refused = ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1\n\
;; flags: qr; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0\n";
        assert!(!parse_open_resolver(refused));
        // NOERROR but no answer → not open.
        assert!(!parse_open_resolver(";; status: NOERROR\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0,\n"));
    }
}
