//! Host-mediated plugin capabilities (F-021).
//!
//! Deeper plugins need to *actively probe* a service, but plugins must never get
//! ambient network authority — that would break the sandbox (D-003). Instead the
//! host hands a plugin a [`HostCapabilities`] object whose every operation is
//! mediated and **scope-enforced** (F-007): a plugin can only reach destinations
//! the host already authorised for the scan. [`NetCapabilities`] is the real
//! implementation (scope predicate + `ureq`); [`NoCapabilities`] grants nothing.

use crate::netbios::{self, NbName};
use crate::snmp;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Fixed SNMP request-id (the codec is single-shot; uniqueness across requests
/// isn't needed for a one-off GET).
const SNMP_REQUEST_ID: u32 = 0x70_6e_74_73; // "pnts"

/// An HTTP response handed back to a plugin. Header names are lowercased so
/// plugins can look them up case-insensitively.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

/// What can go wrong when a plugin invokes a host capability.
#[derive(Debug, thiserror::Error)]
pub enum CapError {
    #[error("this plugin was not granted a network capability")]
    Unavailable,
    #[error("{0} is outside the authorised scope")]
    OutOfScope(String),
    #[error("invalid url: {0}")]
    BadUrl(String),
    #[error("http request failed: {0}")]
    Http(String),
    #[error("required tool not available: {0}")]
    Tool(String),
}

/// An SSH host key as reported by `ssh-keyscan` + `ssh-keygen -l`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostKey {
    pub algo: String,
    pub bits: u32,
    pub fingerprint: String,
}

/// An SMB share as reported by `smbclient -L -g` (Disk/IPC/Printer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbShare {
    pub kind: String,
    pub name: String,
    pub comment: String,
}

/// The result of a non-disruptive SMTP open-relay test (F-045): the server's
/// greeting and whether it accepted an external recipient for relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmtpRelay {
    pub banner: String,
    /// The server accepted `RCPT TO:` for an external domain — an open relay.
    pub relay_open: bool,
    /// Human-readable outcome (the final reply that decided it).
    pub detail: String,
}

/// Capabilities the host exposes to a plugin. Object-safe so a runner can hold a
/// `&dyn HostCapabilities` for the duration of a run.
pub trait HostCapabilities: Send + Sync {
    /// Fetch a URL over HTTP(S). The host resolves the destination and refuses
    /// anything outside the authorised scope before connecting.
    fn http_get(&self, url: &str) -> Result<HttpResponse, CapError>;

    /// SNMP v2c GET of a single scalar OID from `host` (UDP 161) with `community`.
    /// `Ok(Some(value))` on a value, `Ok(None)` when there is no answer (timeout,
    /// closed, or an SNMP exception — i.e. "SNMP not readable here"), and `Err`
    /// only for misuse (bad OID, out of scope). Default: unavailable.
    fn snmp_get(&self, _host: &str, _community: &str, _oid: &str) -> Result<Option<String>, CapError> {
        Err(CapError::Unavailable)
    }

    /// Fetch a host's SSH host keys (algorithm, bit size, SHA-256 fingerprint) from
    /// `host:port`. Default: unavailable.
    fn ssh_hostkey(&self, _host: &str, _port: u16) -> Result<Vec<SshHostKey>, CapError> {
        Err(CapError::Unavailable)
    }

    /// List a host's SMB shares via an anonymous/null session. Default: unavailable.
    fn smb_shares(&self, _host: &str) -> Result<Vec<SmbShare>, CapError> {
        Err(CapError::Unavailable)
    }

    /// Open a scope-checked TCP connection to `host:port`, optionally send
    /// `payload`, and return the first chunk of the reply (F-045) — a generic
    /// single-shot probe behind unauthenticated-service checks (Redis `PING`,
    /// memcached `stats`, …). `Ok(None)` when the port isn't open (nothing to
    /// probe); `Ok(Some(bytes))` when it connected (bytes may be empty if the
    /// service sent nothing). Default: unavailable.
    fn tcp_probe(&self, _host: &str, _port: u16, _payload: &[u8]) -> Result<Option<Vec<u8>>, CapError> {
        Err(CapError::Unavailable)
    }

    /// Non-disruptive SMTP open-relay test against `host:port` (F-045): greet,
    /// then offer an external `RCPT TO:` and observe whether it's accepted —
    /// **never** sending message DATA. `Ok(None)` when the host doesn't speak
    /// SMTP. Default: unavailable.
    fn smtp_relay_test(&self, _host: &str, _port: u16) -> Result<Option<SmtpRelay>, CapError> {
        Err(CapError::Unavailable)
    }

    /// Walk an SNMP subtree from `root` (dotted OID) with `community` (v2c GetNext
    /// over UDP 161), returning `(oid, value)` pairs (F-046). Bounded internally so
    /// a large table can't run away. Empty when nothing answers. Default: unavailable.
    fn snmp_walk(&self, _host: &str, _community: &str, _root: &str) -> Result<Vec<(String, String)>, CapError> {
        Err(CapError::Unavailable)
    }

    /// Fetch a host's NetBIOS name table via a node-status (NBSTAT) query on
    /// UDP 137 (F-046). Empty when the host doesn't answer. Default: unavailable.
    fn netbios_names(&self, _host: &str) -> Result<Vec<NbName>, CapError> {
        Err(CapError::Unavailable)
    }
}

/// A capability set that grants nothing — the default for runs that don't pass
/// capabilities (passive plugins, unit tests).
pub struct NoCapabilities;

impl HostCapabilities for NoCapabilities {
    fn http_get(&self, _url: &str) -> Result<HttpResponse, CapError> {
        Err(CapError::Unavailable)
    }
}

/// Scope-enforced network capabilities backed by `ureq`. Every request is gated by
/// the `allow` predicate on the resolved destination IP, so a plugin can only
/// reach hosts already in the scan's scope.
pub struct NetCapabilities {
    allow: Box<dyn Fn(IpAddr) -> bool + Send + Sync>,
    timeout: Duration,
}

impl NetCapabilities {
    pub fn new(allow: impl Fn(IpAddr) -> bool + Send + Sync + 'static, timeout: Duration) -> Self {
        NetCapabilities { allow: Box::new(allow), timeout }
    }
}

impl HostCapabilities for NetCapabilities {
    fn http_get(&self, url: &str) -> Result<HttpResponse, CapError> {
        let (host, port) = parse_host_port(url)?;
        // Resolve and scope-check the destination before any connection (F-007).
        let addrs = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| CapError::BadUrl(format!("{host}: {e}")))?;
        if !addrs.into_iter().any(|a| (self.allow)(a.ip())) {
            return Err(CapError::OutOfScope(host));
        }

        let agent = ureq::AgentBuilder::new().timeout(self.timeout).build();
        let resp = agent.get(url).call().map_err(|e| CapError::Http(e.to_string()))?;
        let status = resp.status();
        let mut headers = BTreeMap::new();
        for name in resp.headers_names() {
            if let Some(v) = resp.header(&name) {
                headers.insert(name.to_ascii_lowercase(), v.to_string());
            }
        }
        let body = resp.into_string().unwrap_or_default();
        Ok(HttpResponse { status, headers, body })
    }

    fn snmp_get(&self, host: &str, community: &str, oid: &str) -> Result<Option<String>, CapError> {
        let arcs = snmp::parse_oid(oid).ok_or_else(|| CapError::BadUrl(format!("oid {oid}")))?;
        // Resolve and scope-check the destination (UDP 161) before sending (F-007).
        let target = (host, 161u16)
            .to_socket_addrs()
            .map_err(|e| CapError::BadUrl(format!("{host}: {e}")))?
            .find(|a| (self.allow)(a.ip()))
            .ok_or_else(|| CapError::OutOfScope(host.to_string()))?;

        // Local/transient socket errors and timeouts mean "no SNMP answer" (Ok(None)),
        // not a hard error — a plugin probes many communities and most won't answer.
        let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let Ok(sock) = UdpSocket::bind(bind) else { return Ok(None) };
        let _ = sock.set_read_timeout(Some(self.timeout));
        let req = snmp::encode_get(community, SNMP_REQUEST_ID, &arcs);
        if sock.send_to(&req, target).is_err() {
            return Ok(None);
        }
        let mut buf = [0u8; 4096];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => Ok(snmp::parse_get_response(&buf[..n])),
            Err(_) => Ok(None), // timeout → not SNMP-readable
        }
    }

    fn ssh_hostkey(&self, host: &str, port: u16) -> Result<Vec<SshHostKey>, CapError> {
        // Resolve and scope-check before connecting (F-007).
        (host, port)
            .to_socket_addrs()
            .map_err(|e| CapError::BadUrl(format!("{host}: {e}")))?
            .find(|a| (self.allow)(a.ip()))
            .ok_or_else(|| CapError::OutOfScope(host.to_string()))?;

        // Shell out to the user's own openssh tools (D-006): ssh-keyscan fetches the
        // keys, ssh-keygen -l fingerprints them. No SSH/crypto dependency in-tree.
        let secs = self.timeout.as_secs().max(1).to_string();
        let scan = Command::new("ssh-keyscan")
            .args(["-T", &secs, "-p", &port.to_string(), host])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| CapError::Tool("ssh-keyscan".into()))?;
        if scan.stdout.is_empty() {
            return Ok(Vec::new()); // no keys offered / host unreachable
        }

        let mut child = Command::new("ssh-keygen")
            .args(["-l", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| CapError::Tool("ssh-keygen".into()))?;
        // Drop stdin after writing so ssh-keygen sees EOF (output is small — no deadlock).
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&scan.stdout);
        }
        let fp = child
            .wait_with_output()
            .map_err(|e| CapError::Tool(format!("ssh-keygen: {e}")))?;
        Ok(String::from_utf8_lossy(&fp.stdout).lines().filter_map(parse_keygen_line).collect())
    }

    fn smb_shares(&self, host: &str) -> Result<Vec<SmbShare>, CapError> {
        // Resolve and scope-check (SMB on 445) before connecting (F-007).
        (host, 445u16)
            .to_socket_addrs()
            .map_err(|e| CapError::BadUrl(format!("{host}: {e}")))?
            .find(|a| (self.allow)(a.ip()))
            .ok_or_else(|| CapError::OutOfScope(host.to_string()))?;

        // Shell out to the user's smbclient (D-006): null session, grepable list,
        // bounded by a per-operation timeout so an unresponsive host can't hang us.
        let secs = self.timeout.as_secs().max(1).to_string();
        let out = Command::new("smbclient")
            .args(["-N", "-g", "-t", &secs, "-L", &format!("//{host}")])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| CapError::Tool("smbclient".into()))?;
        // Non-zero exit (access denied / not SMB) → no shares, not a hard error.
        Ok(String::from_utf8_lossy(&out.stdout).lines().filter_map(parse_smb_line).collect())
    }

    fn tcp_probe(&self, host: &str, port: u16, payload: &[u8]) -> Result<Option<Vec<u8>>, CapError> {
        let target = (host, port)
            .to_socket_addrs()
            .map_err(|e| CapError::BadUrl(format!("{host}: {e}")))?
            .find(|a| (self.allow)(a.ip()))
            .ok_or_else(|| CapError::OutOfScope(host.to_string()))?;

        // A failed connect means the port isn't open here — nothing to probe.
        let Ok(mut stream) = TcpStream::connect_timeout(&target, self.timeout) else {
            return Ok(None);
        };
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        if !payload.is_empty() && stream.write_all(payload).is_err() {
            return Ok(Some(Vec::new())); // connected but write failed — port is open
        }
        let mut buf = vec![0u8; 4096];
        match stream.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                Ok(Some(buf))
            }
            // Connected but no data within the timeout — still "open", just quiet.
            Err(_) => Ok(Some(Vec::new())),
        }
    }

    fn smtp_relay_test(&self, host: &str, port: u16) -> Result<Option<SmtpRelay>, CapError> {
        let target = (host, port)
            .to_socket_addrs()
            .map_err(|e| CapError::BadUrl(format!("{host}: {e}")))?
            .find(|a| (self.allow)(a.ip()))
            .ok_or_else(|| CapError::OutOfScope(host.to_string()))?;

        let Ok(stream) = TcpStream::connect_timeout(&target, self.timeout) else {
            return Ok(None); // port closed → not an SMTP server here
        };
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let Ok(write) = stream.try_clone() else { return Ok(None) };
        let mut reader = BufReader::new(stream);
        let mut writer = write;

        // Greeting must be 220, or this isn't SMTP.
        let Some((220, banner)) = read_smtp_reply(&mut reader) else { return Ok(None) };
        let banner = banner.trim().to_string();

        // EHLO (fall back to HELO); MAIL FROM; then the external RCPT that decides it.
        // Never send DATA — this only tests whether relay is *accepted*, non-disruptively.
        if smtp_step(&mut writer, &mut reader, b"EHLO pontus-probe.invalid\r\n").is_none() {
            smtp_step(&mut writer, &mut reader, b"HELO pontus-probe.invalid\r\n");
        }
        smtp_step(&mut writer, &mut reader, b"MAIL FROM:<probe@pontus-probe.invalid>\r\n");
        let (relay_open, detail) =
            match smtp_step(&mut writer, &mut reader, b"RCPT TO:<relay-test@example.com>\r\n") {
                Some((code, text)) => (matches!(code, 250 | 251), text.trim().to_string()),
                None => (false, "no reply to RCPT".to_string()),
            };
        // Clean up: abandon the transaction and close politely.
        let _ = writer.write_all(b"RSET\r\nQUIT\r\n");
        Ok(Some(SmtpRelay { banner, relay_open, detail }))
    }

    fn snmp_walk(&self, host: &str, community: &str, root: &str) -> Result<Vec<(String, String)>, CapError> {
        let root_arcs = snmp::parse_oid(root).ok_or_else(|| CapError::BadUrl(format!("oid {root}")))?;
        let target = (host, 161u16)
            .to_socket_addrs()
            .map_err(|e| CapError::BadUrl(format!("{host}: {e}")))?
            .find(|a| (self.allow)(a.ip()))
            .ok_or_else(|| CapError::OutOfScope(host.to_string()))?;

        let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let Ok(sock) = UdpSocket::bind(bind) else { return Ok(Vec::new()) };
        let _ = sock.set_read_timeout(Some(self.timeout));

        // GetNext from `root`, following each returned OID, until it leaves the
        // subtree, the agent reports endOfMibView, or we hit the step cap.
        const MAX_STEPS: usize = 128;
        let mut out = Vec::new();
        let mut current = root_arcs.clone();
        for step in 0..MAX_STEPS {
            let req = snmp::encode_getnext(community, SNMP_REQUEST_ID.wrapping_add(step as u32), &current);
            if sock.send_to(&req, target).is_err() {
                break;
            }
            let mut buf = [0u8; 4096];
            let Ok((n, _)) = sock.recv_from(&mut buf) else { break };
            let Some(vb) = snmp::parse_response_varbind(&buf[..n]) else { break };
            // Stop once the walk leaves the requested subtree (or is exhausted).
            if vb.end_of_mib || !vb.oid.starts_with(&root_arcs) {
                break;
            }
            let dotted = vb.oid.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(".");
            if let Some(value) = vb.value {
                out.push((dotted, value));
            }
            current = vb.oid;
        }
        Ok(out)
    }

    fn netbios_names(&self, host: &str) -> Result<Vec<NbName>, CapError> {
        let target = (host, 137u16)
            .to_socket_addrs()
            .map_err(|e| CapError::BadUrl(format!("{host}: {e}")))?
            .find(|a| (self.allow)(a.ip()))
            .ok_or_else(|| CapError::OutOfScope(host.to_string()))?;

        let bind = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let Ok(sock) = UdpSocket::bind(bind) else { return Ok(Vec::new()) };
        let _ = sock.set_read_timeout(Some(self.timeout));
        let req = netbios::build_nbstat_request(0x504e); // "PN"
        if sock.send_to(&req, target).is_err() {
            return Ok(Vec::new());
        }
        let mut buf = [0u8; 2048];
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => Ok(netbios::parse_nbstat_response(&buf[..n])),
            Err(_) => Ok(Vec::new()), // no answer → not NetBIOS-reachable
        }
    }
}

/// Send one SMTP command line and read the server's reply (code + text).
fn smtp_step(writer: &mut TcpStream, reader: &mut impl BufRead, cmd: &[u8]) -> Option<(u16, String)> {
    writer.write_all(cmd).ok()?;
    read_smtp_reply(reader)
}

/// Read one SMTP reply (handling `250-` multiline continuations), returning the
/// final reply code and the full text. `None` on a malformed/closed stream.
fn read_smtp_reply(reader: &mut impl BufRead) -> Option<(u16, String)> {
    let mut full = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None; // connection closed
        }
        full.push_str(&line);
        let bytes = line.as_bytes();
        if bytes.len() >= 4 && bytes[..3].iter().all(u8::is_ascii_digit) {
            let code: u16 = line[..3].parse().ok()?;
            // A space after the code marks the final line; a '-' is a continuation.
            if bytes[3] == b' ' {
                return Some((code, full));
            }
        }
    }
}

/// Parse one `smbclient -L -g` line: `Type|Name|Comment`, keeping share types.
fn parse_smb_line(line: &str) -> Option<SmbShare> {
    let parts: Vec<&str> = line.splitn(3, '|').collect();
    if parts.len() != 3 {
        return None;
    }
    let kind = parts[0].trim();
    if !matches!(kind, "Disk" | "IPC" | "Printer") {
        return None; // skip Server/Workgroup info lines
    }
    Some(SmbShare {
        kind: kind.to_string(),
        name: parts[1].trim().to_string(),
        comment: parts[2].trim().to_string(),
    })
}

/// Parse one `ssh-keygen -l` line: `<bits> <SHA256:…> <comment…> (<TYPE>)`.
fn parse_keygen_line(line: &str) -> Option<SshHostKey> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return None;
    }
    // The first token must be the bit count and the last `(TYPE)` — this rejects
    // ssh-keygen's `# host:port SSH-2.0-…` comment lines (no leading number).
    let bits: u32 = parts[0].parse().ok()?;
    let last = parts.last().unwrap();
    if !(last.starts_with('(') && last.ends_with(')')) {
        return None;
    }
    Some(SshHostKey {
        bits,
        algo: last.trim_matches(['(', ')']).to_string(),
        fingerprint: parts[1].to_string(),
    })
}

/// Extract `(host, port)` from a URL for the scope check. Handles `host`,
/// `host:port` and `[ipv6]:port`, defaulting the port from the scheme.
fn parse_host_port(url: &str) -> Result<(String, u16), CapError> {
    let (scheme, after) = url.split_once("://").ok_or_else(|| CapError::BadUrl(url.to_string()))?;
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(CapError::BadUrl(url.to_string()));
    }
    let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };

    if let Some(rest) = authority.strip_prefix('[') {
        // [ipv6] or [ipv6]:port
        let (h, tail) = rest.split_once(']').ok_or_else(|| CapError::BadUrl(url.to_string()))?;
        let port = tail.strip_prefix(':').and_then(|s| s.parse().ok()).unwrap_or(default_port);
        Ok((h.to_string(), port))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(port) => Ok((h.to_string(), port)),
            Err(_) => Ok((authority.to_string(), default_port)), // colon but not a port
        }
    } else {
        Ok((authority.to_string(), default_port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_and_port_from_urls() {
        assert_eq!(parse_host_port("http://10.0.0.1/").unwrap(), ("10.0.0.1".into(), 80));
        assert_eq!(parse_host_port("https://example.com/x?y").unwrap(), ("example.com".into(), 443));
        assert_eq!(parse_host_port("http://host:8080/p").unwrap(), ("host".into(), 8080));
        assert_eq!(parse_host_port("http://[::1]:8000/").unwrap(), ("::1".into(), 8000));
        assert_eq!(parse_host_port("https://[2001:db8::1]/").unwrap(), ("2001:db8::1".into(), 443));
        assert!(parse_host_port("not-a-url").is_err());
    }

    #[test]
    fn no_capabilities_denies_http() {
        assert!(matches!(NoCapabilities.http_get("http://10.0.0.1/"), Err(CapError::Unavailable)));
    }

    #[test]
    fn out_of_scope_request_is_refused_before_fetch() {
        // allow nothing → the loopback request is refused on scope, never connecting.
        let caps = NetCapabilities::new(|_ip| false, Duration::from_millis(200));
        let err = caps.http_get("http://127.0.0.1:9/").unwrap_err();
        assert!(matches!(err, CapError::OutOfScope(_)), "got {err:?}");
    }

    #[test]
    fn parses_ssh_keygen_lines() {
        let ed = parse_keygen_line("256 SHA256:JNATBRyZ/E+abc host.example (ED25519)").unwrap();
        assert_eq!(ed, SshHostKey { algo: "ED25519".into(), bits: 256, fingerprint: "SHA256:JNATBRyZ/E+abc".into() });
        let rsa = parse_keygen_line("2048 SHA256:77ajKCbjbtq no comment (RSA)").unwrap();
        assert_eq!(rsa.algo, "RSA");
        assert_eq!(rsa.bits, 2048);
        // ssh-keygen error/comment lines (no fingerprint) are skipped.
        assert!(parse_keygen_line("# host.example:22 SSH-2.0-OpenSSH_9.6").is_none());
        assert!(parse_keygen_line("").is_none());
    }

    #[test]
    fn parses_smbclient_grepable_shares() {
        assert_eq!(
            parse_smb_line("Disk|backups|Nightly backups").unwrap(),
            SmbShare { kind: "Disk".into(), name: "backups".into(), comment: "Nightly backups".into() }
        );
        assert_eq!(parse_smb_line("IPC|IPC$|IPC Service").unwrap().name, "IPC$");
        // Server/Workgroup info lines and malformed lines are skipped.
        assert!(parse_smb_line("Server|FILESRV|comment").is_none());
        assert!(parse_smb_line("Workgroup|WORKGROUP|FILESRV").is_none());
        assert!(parse_smb_line("not piped").is_none());
    }

    // Spin up a one-shot loopback TCP server running `handler(stream)`, returning
    // the port it bound. Lets the socket capabilities be exercised end-to-end
    // without a privileged port or a real service.
    fn fake_server(handler: impl FnOnce(TcpStream) + Send + 'static) -> u16 {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handler(stream);
            }
        });
        port
    }

    #[test]
    fn tcp_probe_sends_payload_and_reads_the_reply() {
        // A stand-in for unauthenticated Redis: reply "+PONG" to any input.
        let port = fake_server(|mut s| {
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"+PONG\r\n");
        });
        let caps = NetCapabilities::new(|ip| ip.is_loopback(), Duration::from_secs(2));
        let resp = caps.tcp_probe("127.0.0.1", port, b"PING\r\n").unwrap().unwrap();
        assert_eq!(resp, b"+PONG\r\n");

        // A closed port → None (nothing to probe), not an error.
        let closed = caps.tcp_probe("127.0.0.1", 1, b"PING\r\n").unwrap();
        assert!(closed.is_none());
    }

    #[test]
    fn smtp_relay_test_detects_an_open_relay() {
        // A fake MTA that accepts every recipient — i.e. an open relay.
        let port = fake_server(|mut s| {
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let _ = s.write_all(b"220 relay.test ESMTP\r\n");
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let l = line.to_uppercase();
                if l.starts_with("EHLO") {
                    let _ = s.write_all(b"250-relay.test\r\n250 OK\r\n");
                } else if l.starts_with("QUIT") {
                    let _ = s.write_all(b"221 bye\r\n");
                    break;
                } else {
                    let _ = s.write_all(b"250 OK\r\n"); // accepts MAIL/RCPT for anyone
                }
                line.clear();
            }
        });
        let caps = NetCapabilities::new(|ip| ip.is_loopback(), Duration::from_secs(2));
        let relay = caps.smtp_relay_test("127.0.0.1", port).unwrap().unwrap();
        assert!(relay.relay_open, "server accepted an external RCPT → open relay");
        assert!(relay.banner.contains("relay.test"));
    }

    #[test]
    fn smtp_relay_test_on_a_non_smtp_port_is_none() {
        // A server that never sends a 220 greeting isn't SMTP.
        let port = fake_server(|mut s| {
            let _ = s.write_all(b"hello, not smtp\r\n");
        });
        let caps = NetCapabilities::new(|ip| ip.is_loopback(), Duration::from_secs(2));
        assert!(caps.smtp_relay_test("127.0.0.1", port).unwrap().is_none());
    }

    #[test]
    fn reads_single_and_multiline_smtp_replies() {
        use std::io::Cursor;
        // Single-line final reply.
        let mut r = Cursor::new(b"220 mail.example.com ESMTP\r\n".to_vec());
        assert_eq!(read_smtp_reply(&mut r).unwrap().0, 220);
        // Multiline: continuation lines (250-) then the final (250 ) line.
        let mut r = Cursor::new(b"250-mail greets you\r\n250-PIPELINING\r\n250 SIZE 10240000\r\n".to_vec());
        let (code, full) = read_smtp_reply(&mut r).unwrap();
        assert_eq!(code, 250);
        assert!(full.contains("PIPELINING") && full.contains("SIZE"), "full text kept: {full}");
        // A closed stream yields None.
        let mut empty = Cursor::new(Vec::new());
        assert!(read_smtp_reply(&mut empty).is_none());
    }

    #[test]
    fn out_of_scope_tcp_and_smtp_are_refused_before_connect() {
        let caps = NetCapabilities::new(|_ip| false, Duration::from_millis(200));
        assert!(matches!(caps.tcp_probe("127.0.0.1", 6379, b"PING\r\n"), Err(CapError::OutOfScope(_))));
        assert!(matches!(caps.smtp_relay_test("127.0.0.1", 25), Err(CapError::OutOfScope(_))));
    }

    #[test]
    fn out_of_scope_walk_and_netbios_are_refused() {
        let caps = NetCapabilities::new(|_ip| false, Duration::from_millis(200));
        assert!(matches!(
            caps.snmp_walk("127.0.0.1", "public", "1.3.6.1.2.1.1"),
            Err(CapError::OutOfScope(_))
        ));
        assert!(matches!(caps.netbios_names("127.0.0.1"), Err(CapError::OutOfScope(_))));
        // A malformed root OID is misuse regardless of scope.
        let any = NetCapabilities::new(|_ip| true, Duration::from_millis(200));
        assert!(matches!(any.snmp_walk("127.0.0.1", "public", "nope"), Err(CapError::BadUrl(_))));
    }

    #[test]
    fn netbios_names_parses_a_fake_node_status_reply() {
        use std::net::UdpSocket;
        // A fake NBSTAT responder on an ephemeral UDP port.
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((_, from)) = server.recv_from(&mut buf) {
                // Build a one-name response ("NAS" file server).
                let mut pkt = vec![0x50, 0x4e, 0x84, 0x00];
                pkt.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]); // ANCOUNT=1
                pkt.push(0x20);
                pkt.extend(std::iter::repeat_n(b'A', 32));
                pkt.push(0x00);
                pkt.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0, 0]); // TYPE/CLASS/TTL/RDLEN
                pkt.push(0x01); // num_names
                let mut name = b"NAS".to_vec();
                name.resize(15, b' ');
                pkt.extend(name);
                pkt.extend_from_slice(&[0x20, 0x00, 0x00]); // suffix 0x20 (server), unique
                let _ = server.send_to(&pkt, from);
            }
        });
        // netbios_names hard-codes UDP 137; test the parser path by driving the
        // capability's codec directly against the fake responder's port.
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sock.send_to(&netbios::build_nbstat_request(0x504e), ("127.0.0.1", port)).unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = sock.recv_from(&mut buf).unwrap();
        let names = netbios::parse_nbstat_response(&buf[..n]);
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].name, "NAS");
        assert_eq!(names[0].service(), "file server");
    }

    #[test]
    fn out_of_scope_snmp_is_refused_and_bad_oid_errors() {
        let caps = NetCapabilities::new(|_ip| false, Duration::from_millis(200));
        assert!(matches!(
            caps.snmp_get("127.0.0.1", "public", "1.3.6.1.2.1.1.1.0"),
            Err(CapError::OutOfScope(_))
        ));
        // A malformed OID is misuse → BadUrl, regardless of scope.
        let any = NetCapabilities::new(|_ip| true, Duration::from_millis(200));
        assert!(matches!(any.snmp_get("127.0.0.1", "public", "not-an-oid"), Err(CapError::BadUrl(_))));
    }
}
