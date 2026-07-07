//! Certificate-transparency asset discovery (F-043).
//!
//! Every publicly-trusted TLS certificate is logged to append-only
//! **certificate-transparency** logs. Querying them for a domain surfaces the
//! subdomains an organisation has issued certificates for — passive
//! external-attack-surface discovery that seeds the inventory with names to
//! (optionally, in-scope) scan, without sending a single packet to the target.
//!
//! Read-only queries to a public log aggregator (crt.sh) over the shared `ureq`
//! client (like the intel feeds). Nothing is vendored; no target is scanned here.

use crate::error::{Error, Result};
use std::collections::BTreeSet;
use std::time::Duration;

/// Per-query timeout — crt.sh's JSON export runs a heavy DB query that can take
/// the better part of a minute for a domain with many certificates.
const HTTP_TIMEOUT: Duration = Duration::from_secs(60);
/// crt.sh frequently returns transient 5xx/429 under load; ride them out.
const MAX_RETRIES: u32 = 3;

/// Discover the hostnames appearing in certificate-transparency logs for
/// `domain` (its subdomains included), sorted and de-duplicated. Queries crt.sh's
/// JSON API. Returns an empty list if the domain has no logged certificates.
pub fn discover(domain: &str) -> Result<Vec<String>> {
    let domain = normalise_domain(domain);
    if domain.is_empty() {
        return Err(Error::Parse("empty domain".into()));
    }
    // `%25.<domain>` is a URL-encoded `%.<domain>` SQL-LIKE wildcard: match the
    // domain and every subdomain.
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let mut attempt = 0u32;
    let body = loop {
        match ureq::get(&url).timeout(HTTP_TIMEOUT).call() {
            Ok(resp) => break resp.into_string().map_err(|e| Error::Http(e.to_string()))?,
            // crt.sh throttling / gateway hiccup: back off (1s, 2s, 4s) and retry.
            Err(ureq::Error::Status(code, _))
                if matches!(code, 429 | 502 | 503 | 504) && attempt < MAX_RETRIES =>
            {
                attempt += 1;
                std::thread::sleep(Duration::from_secs(1 << (attempt - 1)));
            }
            Err(e) => return Err(Error::Http(e.to_string())),
        }
    };
    Ok(parse_crtsh(&body, &domain))
}

/// Lower-case a domain and strip any scheme/path/leading dot a user might paste.
fn normalise_domain(domain: &str) -> String {
    let d = domain.trim().to_lowercase();
    let d = d.strip_prefix("https://").or_else(|| d.strip_prefix("http://")).unwrap_or(&d);
    let d = d.split('/').next().unwrap_or(d);
    d.trim_matches('.').to_string()
}

/// Parse crt.sh's `output=json` body (a JSON array of certificate records) into a
/// sorted, de-duplicated hostname list scoped to `domain`. Pure — unit-tested
/// without network. Each record's `common_name` and newline-separated
/// `name_value` (the SANs) are harvested; wildcards are unwrapped to their parent,
/// and only names within `domain` are kept.
pub fn parse_crtsh(body: &str, domain: &str) -> Vec<String> {
    let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(body) else {
        return Vec::new();
    };
    let suffix = format!(".{domain}");
    let mut names: BTreeSet<String> = BTreeSet::new();
    for entry in &entries {
        let mut raw = Vec::new();
        if let Some(cn) = entry.get("common_name").and_then(|v| v.as_str()) {
            raw.push(cn);
        }
        if let Some(nv) = entry.get("name_value").and_then(|v| v.as_str()) {
            raw.extend(nv.split('\n'));
        }
        for name in raw {
            let host = clean_name(name);
            // Keep the apex and any subdomain; drop unrelated names and emails.
            if !host.is_empty() && !host.contains('@') && (host == domain || host.ends_with(&suffix)) {
                names.insert(host);
            }
        }
    }
    names.into_iter().collect()
}

/// Normalise one logged name: lower-case, trim, and unwrap a `*.` wildcard to its
/// parent domain (the concrete name worth scanning).
fn clean_name(name: &str) -> String {
    let n = name.trim().to_lowercase();
    n.strip_prefix("*.").unwrap_or(&n).trim_matches('.').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalise_strips_scheme_and_dots() {
        assert_eq!(normalise_domain("HTTPS://Example.COM/path"), "example.com");
        assert_eq!(normalise_domain(" .example.com. "), "example.com");
    }

    #[test]
    fn parses_names_dedups_unwraps_wildcards_and_scopes() {
        // Two records: one with a wildcard SAN and a multi-name name_value, one an
        // unrelated domain that must be filtered out.
        let body = r#"[
            {"common_name": "www.example.com",
             "name_value": "www.example.com\n*.example.com\napi.example.com"},
            {"common_name": "example.com", "name_value": "example.com"},
            {"common_name": "other.org", "name_value": "other.org"},
            {"common_name": "admin@example.com", "name_value": "admin@example.com"}
        ]"#;
        let names = parse_crtsh(body, "example.com");
        assert_eq!(
            names,
            vec![
                "api.example.com".to_string(),
                "example.com".to_string(),
                "www.example.com".to_string(),
            ],
            "wildcard unwrapped to example.com (deduped), apex kept, other.org and the email dropped"
        );
    }

    #[test]
    fn malformed_json_yields_no_names() {
        assert!(parse_crtsh("not json", "example.com").is_empty());
        assert!(parse_crtsh("[]", "example.com").is_empty());
    }

    #[test]
    fn subdomain_scoping_is_suffix_exact() {
        // `notexample.com` must not match the `example.com` scope.
        let body = r#"[{"common_name":"a.notexample.com","name_value":"a.notexample.com"}]"#;
        assert!(parse_crtsh(body, "example.com").is_empty());
    }
}
