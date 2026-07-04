//! Asset enrichment (F-027) — tag a public-IP asset with its ASN, network owner,
//! country and (where inferable) cloud provider.
//!
//! Data source is **Team Cymru's IP-to-ASN mapping over DNS** — `origin.asn.cymru.com`
//! for IPv4, `origin6.asn.cymru.com` for IPv6, and `asn.cymru.com` for the ASN name
//! — queried via the user's own `dig` (D-006). No dataset is vendored (C-001), and
//! there's no MaxMind/GeoIP dependency — country comes free from Cymru; city-level
//! geo and full WHOIS are follow-ups. The cloud provider is inferred clean-room from
//! the ASN's network name.

use crate::error::Result;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::time::Duration;

/// Enrichment facts for one IP. All optional — a lookup may find nothing. The
/// `whois_*` fields come from the user's `whois` (F-027 WHOIS), the rest from
/// Cymru's IP-to-ASN over DNS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Enrichment {
    pub asn: Option<u32>,
    pub asn_name: Option<String>,
    pub country: Option<String>,
    pub prefix: Option<String>,
    pub cloud: Option<String>,
    /// WHOIS network name (`NetName:`/`netname:`).
    pub whois_netname: Option<String>,
    /// WHOIS registrant organisation (`OrgName:`/`org-name:`/`owner:`/`descr:`).
    pub whois_org: Option<String>,
    /// WHOIS abuse contact email.
    pub whois_abuse: Option<String>,
    /// City-level geolocation (F-027 geo) from the user's local GeoIP database.
    pub geo_city: Option<String>,
    /// Region / subdivision (state, province).
    pub geo_region: Option<String>,
    /// `"<lat>,<lon>"` where available.
    pub geo_latlon: Option<String>,
}

impl Enrichment {
    /// True if the lookup found anything worth recording.
    pub fn is_empty(&self) -> bool {
        self.asn.is_none()
            && self.asn_name.is_none()
            && self.country.is_none()
            && self.cloud.is_none()
            && self.whois_netname.is_none()
            && self.whois_org.is_none()
            && self.whois_abuse.is_none()
            && self.geo_city.is_none()
            && self.geo_region.is_none()
            && self.geo_latlon.is_none()
    }

    /// Fold WHOIS ownership facts onto this enrichment (F-027).
    pub fn with_whois(mut self, w: WhoisInfo) -> Self {
        self.whois_netname = w.netname;
        self.whois_org = w.org;
        self.whois_abuse = w.abuse;
        self
    }

    /// Fold city-level geolocation onto this enrichment (F-027).
    pub fn with_geo(mut self, g: GeoInfo) -> Self {
        self.geo_city = g.city;
        self.geo_region = g.region;
        self.geo_latlon = g.latlon;
        self
    }
}

/// WHOIS ownership facts for an IP (F-027): the network name, the registrant
/// organisation and an abuse contact, parsed from the user's `whois` output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WhoisInfo {
    pub netname: Option<String>,
    pub org: Option<String>,
    pub abuse: Option<String>,
}

impl WhoisInfo {
    pub fn is_empty(&self) -> bool {
        self.netname.is_none() && self.org.is_none() && self.abuse.is_none()
    }
}

/// City-level geolocation for an IP (F-027 geo), read from the user's own local
/// GeoIP database (`geoiplookup` / `mmdblookup`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoInfo {
    pub city: Option<String>,
    pub region: Option<String>,
    pub latlon: Option<String>,
}

impl GeoInfo {
    pub fn is_empty(&self) -> bool {
        self.city.is_none() && self.region.is_none() && self.latlon.is_none()
    }
}

/// Enrich a single IP (IPv4 or IPv6). Private/loopback/reserved addresses return
/// an empty result (nothing to look up).
pub fn enrich_ip(ip: IpAddr, timeout: Duration) -> Result<Enrichment> {
    // The Cymru origin zone differs by family; the prefix/country parse and the ASN
    // name lookup are identical for both.
    let origin = match ip {
        IpAddr::V4(v4) => {
            if !is_public(v4) {
                return Ok(Enrichment::default());
            }
            format!("{}.origin.asn.cymru.com", reverse_ipv4(v4))
        }
        IpAddr::V6(v6) => {
            // An IPv4-mapped v6 address (::ffff:a.b.c.d) is really a v4 address.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return enrich_ip(IpAddr::V4(v4), timeout);
            }
            if !is_public_v6(v6) {
                return Ok(Enrichment::default());
            }
            format!("{}.origin6.asn.cymru.com", reverse_ipv6(v6))
        }
    };

    let mut e = Enrichment::default();
    if let Some(line) = dig_txt(&origin, timeout)?.into_iter().next() {
        if let Some((asn, prefix, country)) = parse_origin(&line) {
            e.asn = Some(asn);
            e.prefix = prefix;
            e.country = country;
        }
    }
    if let Some(asn) = e.asn {
        let name_q = format!("AS{asn}.asn.cymru.com");
        if let Some(line) = dig_txt(&name_q, timeout)?.into_iter().next() {
            if let Some(name) = parse_asname(&line) {
                e.cloud = infer_cloud(&name);
                e.asn_name = Some(name);
            }
        }
    }
    Ok(e)
}

/// Look up an IP's WHOIS ownership via the user's own `whois` (D-006, no vendored
/// data). Non-public addresses return empty. The lookup is bounded with `timeout(1)`
/// when present so a slow/hung RIR server can't stall a bulk enrich.
pub fn whois_ip(ip: IpAddr, timeout: Duration) -> Result<WhoisInfo> {
    let public = match ip {
        IpAddr::V4(v4) => is_public(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| is_public_v6(v6), is_public),
    };
    if !public {
        return Ok(WhoisInfo::default());
    }
    Ok(parse_whois(&run_tool("whois", &[&ip.to_string()], timeout.as_secs().max(1))))
}

/// Run `program args`, preferring `timeout <secs> program args` so a slow/hung tool
/// can't stall enrichment; falls back to running it directly if the `timeout`
/// coreutil isn't present. A missing tool is not an error — it yields empty output
/// (D-006: the user's tools are optional).
fn run_tool(program: &str, args: &[&str], secs: u64) -> String {
    let mut wrapped: Vec<String> = vec![secs.to_string(), program.to_string()];
    wrapped.extend(args.iter().map(|s| s.to_string()));
    let out = Command::new("timeout")
        .args(&wrapped)
        .output()
        .or_else(|_| Command::new(program).args(args).output());
    out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

/// Look up an IP's city-level geolocation from the user's own local GeoIP database
/// (D-006, no vendored dataset). Tries `geoiplookup` (its configured DB) first, then
/// `mmdblookup` against a GeoIP2 city DB named by `$PONTUS_GEOIP_DB`. Non-public
/// addresses and a missing tool/DB return empty.
pub fn geo_ip(ip: IpAddr, timeout: Duration) -> Result<GeoInfo> {
    let public = match ip {
        IpAddr::V4(v4) => is_public(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(|| is_public_v6(v6), is_public),
    };
    if !public {
        return Ok(GeoInfo::default());
    }
    let secs = timeout.as_secs().max(1);
    let ip_s = ip.to_string();

    let g = parse_geoiplookup(&run_tool("geoiplookup", &[&ip_s], secs));
    if !g.is_empty() {
        return Ok(g);
    }
    if let Ok(db) = std::env::var("PONTUS_GEOIP_DB") {
        let g = mmdb_geo(&db, &ip_s, secs);
        if !g.is_empty() {
            return Ok(g);
        }
    }
    Ok(GeoInfo::default())
}

/// Parse `geoiplookup`'s City-Edition line:
/// `GeoIP City Edition, Rev 1: US, CA, California, Mountain View, 94043, 37.4, -122.0, …`
/// → country, region-code, region-name, city, postal, lat, lon, …
fn parse_geoiplookup(output: &str) -> GeoInfo {
    let clean = |s: Option<&&str>| {
        s.map(|v| v.trim()).filter(|v| !v.is_empty() && *v != "N/A").map(str::to_string)
    };
    for line in output.lines() {
        let Some(rest) = line.trim().strip_prefix("GeoIP City Edition") else { continue };
        let Some((_, data)) = rest.split_once(':') else { continue };
        if data.contains("not found") {
            continue;
        }
        let f: Vec<&str> = data.split(',').map(str::trim).collect();
        let mut g = GeoInfo { region: clean(f.get(2)), city: clean(f.get(3)), latlon: None };
        if let (Some(lat), Some(lon)) = (f.get(5), f.get(6)) {
            let (lat, lon) = (lat.trim(), lon.trim());
            if lat.parse::<f64>().is_ok() && lon.parse::<f64>().is_ok() {
                g.latlon = Some(format!("{lat},{lon}"));
            }
        }
        return g;
    }
    GeoInfo::default()
}

/// Look up city/region/lat/lon from a GeoIP2 city DB via targeted `mmdblookup`
/// queries (one clean value each — more robust than parsing the whole-record dump).
fn mmdb_geo(db: &str, ip: &str, secs: u64) -> GeoInfo {
    let val = |path: &[&str]| -> Option<String> {
        let mut args = vec!["--file", db, "--ip", ip];
        args.extend_from_slice(path);
        parse_mmdb_value(&run_tool("mmdblookup", &args, secs))
    };
    let latlon = match (val(&["location", "latitude"]), val(&["location", "longitude"])) {
        (Some(lat), Some(lon)) => Some(format!("{lat},{lon}")),
        _ => None,
    };
    GeoInfo { city: val(&["city", "names", "en"]), region: val(&["subdivisions", "0", "names", "en"]), latlon }
}

/// Extract the single value `mmdblookup` prints, e.g. `  "Mountain View" <utf8_string>`
/// or `  37.386052 <double>`. None if the lookup found nothing.
fn parse_mmdb_value(output: &str) -> Option<String> {
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.contains("No entry") || line.contains("not found")
            || line.starts_with("Could not")
        {
            continue;
        }
        // A quoted string value ("<name>").
        if let Some(start) = line.find('"') {
            if let Some(len) = line[start + 1..].find('"') {
                return Some(line[start + 1..start + 1 + len].to_string());
            }
        }
        // A bare numeric value (latitude/longitude).
        if let Some(tok) = line.split_whitespace().next() {
            if tok.parse::<f64>().is_ok() {
                return Some(tok.to_string());
            }
        }
    }
    None
}

/// Parse `key: value` WHOIS output into ownership facts, tolerant of RIR
/// differences (ARIN/RIPE/APNIC/LACNIC/AFRINIC). First value wins per field;
/// comment (`%`/`#`) lines are ignored.
fn parse_whois(text: &str) -> WhoisInfo {
    let mut w = WhoisInfo::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('%') || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "netname" if w.netname.is_none() => w.netname = Some(val.to_string()),
            // Registrant org across RIRs, best label first (first line still wins).
            "orgname" | "organization" | "org-name" | "owner" | "descr" if w.org.is_none() => {
                w.org = Some(val.to_string());
            }
            "orgabuseemail" | "abuse-mailbox" if w.abuse.is_none() => w.abuse = Some(val.to_string()),
            // Generic fallback: any abuse-keyed line carrying an email.
            _ if w.abuse.is_none() && key.contains("abuse") && val.contains('@') => {
                w.abuse = Some(val.to_string());
            }
            _ => {}
        }
    }
    w
}

/// Whether an IPv4 address is a routable, public address worth enriching.
pub fn is_public(a: Ipv4Addr) -> bool {
    let [b0, b1, ..] = a.octets();
    let cgnat = b0 == 100 && (0x40..=0x7f).contains(&b1); // 100.64.0.0/10
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_broadcast()
        || a.is_documentation()
        || a.is_unspecified()
        || a.is_multicast()
        || b0 == 0
        || cgnat)
}

/// `1.2.3.4` → `4.3.2.1` (the label order Cymru's origin zone expects).
fn reverse_ipv4(a: Ipv4Addr) -> String {
    let o = a.octets();
    format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0])
}

/// Whether an IPv6 address is a routable, public (global-unicast) address worth
/// enriching — excludes loopback/unspecified/multicast, link-local (`fe80::/10`),
/// unique-local (`fc00::/7`) and documentation (`2001:db8::/32`).
pub fn is_public_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let link_local = (s[0] & 0xffc0) == 0xfe80; // fe80::/10
    let unique_local = (s[0] & 0xfe00) == 0xfc00; // fc00::/7
    let documentation = s[0] == 0x2001 && s[1] == 0x0db8; // 2001:db8::/32
    !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || link_local || unique_local
        || documentation)
}

/// Expand an IPv6 address to its 32 reversed nibbles, dot-joined — the label order
/// Cymru's `origin6` zone expects (same nibble order as ip6.arpa).
fn reverse_ipv6(a: Ipv6Addr) -> String {
    let mut nibbles = Vec::with_capacity(32);
    for byte in a.octets() {
        nibbles.push(byte >> 4);
        nibbles.push(byte & 0x0f);
    }
    nibbles.reverse();
    nibbles.iter().map(|n| format!("{n:x}")).collect::<Vec<_>>().join(".")
}

/// Run `dig +short TXT <name>`, returning each TXT value with quotes stripped.
fn dig_txt(name: &str, timeout: Duration) -> Result<Vec<String>> {
    let secs = timeout.as_secs().max(1).to_string();
    let out = Command::new("dig")
        .args(["+short", &format!("+time={secs}"), "+tries=1", "TXT", name])
        .output()?; // dig missing → I/O error, surfaced to the caller
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().trim_matches('"').to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Parse a Cymru origin TXT: `"<asn[ asn…]> | <prefix> | <country> | <registry> | <date>"`.
fn parse_origin(txt: &str) -> Option<(u32, Option<String>, Option<String>)> {
    let f: Vec<&str> = txt.split('|').map(str::trim).collect();
    // The ASN field can list several origins ("13335 174"); take the first.
    let asn = f.first()?.split_whitespace().next()?.parse::<u32>().ok()?;
    let prefix = f.get(1).filter(|s| !s.is_empty()).map(|s| s.to_string());
    let country = f.get(2).filter(|s| !s.is_empty()).map(|s| s.to_string());
    Some((asn, prefix, country))
}

/// Parse a Cymru ASN TXT: the network name is the last `|`-field.
fn parse_asname(txt: &str) -> Option<String> {
    let name = txt.rsplit('|').next()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// Infer a cloud provider from an ASN network name (clean-room keyword map).
fn infer_cloud(asn_name: &str) -> Option<String> {
    let n = asn_name.to_ascii_uppercase();
    const MAP: &[(&str, &str)] = &[
        ("AMAZON", "AWS"),
        ("AWS", "AWS"),
        ("GOOGLE", "Google Cloud"),
        ("MICROSOFT", "Azure"),
        ("AZURE", "Azure"),
        ("DIGITALOCEAN", "DigitalOcean"),
        ("ORACLE", "Oracle Cloud"),
        ("CLOUDFLARE", "Cloudflare"),
        ("HETZNER", "Hetzner"),
        ("OVH", "OVH"),
        ("LINODE", "Linode/Akamai"),
        ("AKAMAI", "Linode/Akamai"),
        ("ALIBABA", "Alibaba Cloud"),
        ("ALICLOUD", "Alibaba Cloud"),
        ("VULTR", "Vultr"),
        ("CHOOPA", "Vultr"),
        ("SCALEWAY", "Scaleway"),
    ];
    MAP.iter().find(|(k, _)| n.contains(k)).map(|(_, v)| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverses_ipv4_for_the_origin_zone() {
        assert_eq!(reverse_ipv4("1.2.3.4".parse().unwrap()), "4.3.2.1");
    }

    #[test]
    fn public_vs_private_classification() {
        let pub_ = |s: &str| is_public(s.parse().unwrap());
        assert!(pub_("1.1.1.1"));
        assert!(pub_("52.94.236.248"));
        assert!(!pub_("10.0.0.1"));
        assert!(!pub_("192.168.1.1"));
        assert!(!pub_("172.16.5.4"));
        assert!(!pub_("127.0.0.1"));
        assert!(!pub_("169.254.1.1"));
        assert!(!pub_("100.64.0.1")); // CGNAT
        assert!(!pub_("0.0.0.0"));
    }

    #[test]
    fn reverses_ipv6_for_the_origin6_zone() {
        let addr: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        // Independent oracle: expand to 32 hex nibbles, reverse the characters, join.
        let forward: String = addr.octets().iter().map(|b| format!("{b:02x}")).collect();
        let expected: String = forward.chars().rev().map(|c| c.to_string()).collect::<Vec<_>>().join(".");
        assert_eq!(reverse_ipv6(addr), expected);
        assert_eq!(reverse_ipv6(addr).split('.').count(), 32, "32 nibble labels");
        assert!(reverse_ipv6(addr).starts_with("1.1.1.1"), "least-significant nibble first");
    }

    #[test]
    fn public_vs_private_classification_v6() {
        let pub6 = |s: &str| is_public_v6(s.parse().unwrap());
        assert!(pub6("2606:4700:4700::1111")); // Cloudflare DNS
        assert!(pub6("2001:4860:4860::8888")); // Google DNS
        assert!(!pub6("::1")); // loopback
        assert!(!pub6("::")); // unspecified
        assert!(!pub6("fe80::1")); // link-local
        assert!(!pub6("fc00::1")); // unique-local
        assert!(!pub6("fd12:3456::1")); // unique-local
        assert!(!pub6("2001:db8::1")); // documentation
        assert!(!pub6("ff02::1")); // multicast
    }

    #[test]
    fn parses_cymru_origin_txt() {
        let (asn, prefix, country) =
            parse_origin("13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11").unwrap();
        assert_eq!(asn, 13335);
        assert_eq!(prefix.as_deref(), Some("1.1.1.0/24"));
        assert_eq!(country.as_deref(), Some("AU"));
        // Multi-origin: first ASN wins.
        assert_eq!(parse_origin("174 3356 | 8.0.0.0/9 | US | arin | x").unwrap().0, 174);
        assert!(parse_origin("garbage").is_none());
    }

    #[test]
    fn parses_arin_whois() {
        let text = "\
#\n# ARIN WHOIS data\n#\nNetRange: 1.1.1.0 - 1.1.1.255\nNetName: APNIC-LABS\nOrganization: APNIC and Cloudflare DNS Resolver project (CLOUD14)\nOrgAbuseEmail: helpdesk@apnic.net\n";
        let w = parse_whois(text);
        assert_eq!(w.netname.as_deref(), Some("APNIC-LABS"));
        assert!(w.org.as_deref().unwrap().starts_with("APNIC and Cloudflare"));
        assert_eq!(w.abuse.as_deref(), Some("helpdesk@apnic.net"));
    }

    #[test]
    fn parses_ripe_whois() {
        // RIPE uses lowercase keys, % comments, and abuse-mailbox.
        let text = "\
% This is the RIPE Database query service.\ninetnum:        193.0.0.0 - 193.0.7.255\nnetname:        RIPE-NCC\ndescr:          RIPE Network Coordination Centre\nabuse-mailbox:  abuse@ripe.net\n";
        let w = parse_whois(text);
        assert_eq!(w.netname.as_deref(), Some("RIPE-NCC"));
        assert_eq!(w.org.as_deref(), Some("RIPE Network Coordination Centre"));
        assert_eq!(w.abuse.as_deref(), Some("abuse@ripe.net"));
    }

    #[test]
    fn parses_lacnic_owner_and_generic_abuse() {
        // LACNIC labels the org `owner:`; abuse comes via a generic abuse-keyed line.
        let text = "owner:       Example Telecom\nnetname:     EXTELE\nabuse-c:     admin@example.com\n";
        let w = parse_whois(text);
        assert_eq!(w.org.as_deref(), Some("Example Telecom"));
        assert_eq!(w.netname.as_deref(), Some("EXTELE"));
        assert_eq!(w.abuse.as_deref(), Some("admin@example.com"));
        assert!(parse_whois("% no data\n").is_empty());
    }

    #[test]
    fn parses_geoiplookup_city_edition() {
        let out = "GeoIP Country Edition: US, United States\n\
GeoIP City Edition, Rev 1: US, CA, California, Mountain View, 94043, 37.419201, -122.057404, 807, 650, 06\n";
        let g = parse_geoiplookup(out);
        assert_eq!(g.city.as_deref(), Some("Mountain View"));
        assert_eq!(g.region.as_deref(), Some("California"));
        assert_eq!(g.latlon.as_deref(), Some("37.419201,-122.057404"));
        // No city DB → country-only output yields nothing.
        assert!(parse_geoiplookup("GeoIP Country Edition: US, United States\n").is_empty());
        // Explicit not-found line.
        assert!(parse_geoiplookup("GeoIP City Edition, Rev 1: IP Address not found\n").is_empty());
    }

    #[test]
    fn parses_mmdblookup_values() {
        assert_eq!(parse_mmdb_value("\n  \"Mountain View\" <utf8_string>\n").as_deref(), Some("Mountain View"));
        assert_eq!(parse_mmdb_value("\n  37.386052 <double>\n").as_deref(), Some("37.386052"));
        assert_eq!(parse_mmdb_value("  No entry for this IP address (2.2.2.2) was found\n"), None);
        assert_eq!(parse_mmdb_value(""), None);
    }

    #[test]
    fn parses_asn_name_and_infers_cloud() {
        let name = parse_asname("13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US").unwrap();
        assert!(name.starts_with("CLOUDFLARENET"));
        assert_eq!(infer_cloud(&name).as_deref(), Some("Cloudflare"));
        assert_eq!(infer_cloud("AMAZON-02 - Amazon.com, Inc., US").as_deref(), Some("AWS"));
        assert_eq!(infer_cloud("GOOGLE - Google LLC, US").as_deref(), Some("Google Cloud"));
        assert_eq!(infer_cloud("MICROSOFT-CORP-MSN-AS-BLOCK, US").as_deref(), Some("Azure"));
        assert_eq!(infer_cloud("COMCAST-7922, US"), None); // a residential ISP, not a cloud
    }
}
