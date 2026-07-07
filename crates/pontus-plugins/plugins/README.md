# Bundled Pontus plugins

Point a scan at this directory to run them:

```bash
pontus-cli scan 192.168.1.0/24 --scope 192.168.1.0/24 --plugins crates/pontus-plugins/plugins
pontus-cli findings            # list what they recorded
```

In the GUI, set the **Plugins** field in the New-scan dialog to this directory, then
open **View ▸ Plugin findings…** (Ctrl+F) after the scan.

Plugins are dispatched by extension: `.lua`, `.wasm`/`.wat`, and `.py` (the last
needs a `--features python` build of the CLI). Findings are recorded against the
scanned asset.

## The contract

A plugin receives a **target** and returns a list of **findings**.

- `target`: `{ ip, hostname, ports }`, where each port is
  `{ port, proto, service, version }` (`service`/`version` come from detection and
  may be absent).
- a finding: `{ title (required), severity, description, metadata }`, where
  `severity` is one of `info | low | medium | high | critical` and `metadata` is a
  flat table of string keys/values.

Lua plugins define a global `check(target)`; Python plugins define a top-level
`check(target)`; WASM plugins export `run` (see the crate docs). The runner stamps
the producing plugin's name onto each finding.

### Host capabilities (probing)

A plugin can *actively probe* a service through host-mediated, **scope-enforced**
capabilities — never raw network access (F-021, D-003). In Lua these live under the
`pontus` table:

- `pontus.http_get(url)` → `{ status, headers, body }` (header names lowercased).
  The host refuses any URL whose host resolves outside the scan's scope, so a
  plugin can only reach hosts already authorised for the scan. Wrap calls in
  `pcall` so one unreachable endpoint doesn't abort the plugin.
- `pontus.snmp_get(host, community, oid)` → value string, or `nil` when there's no
  answer (SNMP v2c GET over UDP 161).
- `pontus.ssh_hostkey(host, port)` / `pontus.smb_shares(host)` → arrays (shell out
  to the user's `ssh-keyscan`/`ssh-keygen` and `smbclient`).
- `pontus.tcp_probe(host, port, payload)` → the reply as a string, or `nil` when
  the port isn't open. A generic scope-checked TCP send/recv for line-protocol
  checks (e.g. Redis `PING`, memcached `stats`).
- `pontus.snmp_walk(host, community, root_oid)` → array of `{ oid, value }` — an
  SNMP v2c GetNext walk of the subtree under `root_oid` (UDP 161).
- `pontus.netbios_names(host)` → array of `{ name, suffix, group, service }` — a
  host's NetBIOS name table via a node-status query (UDP 137).
- `pontus.smtp_relay_test(host, port)` → `{ banner, relay_open, detail }`, or `nil`
  when the host doesn't speak SMTP. Performs the standard **non-disruptive**
  open-relay test (offers an external `RCPT TO:` and observes acceptance — never
  sends message DATA).

## Included

| File | Fires on | What it flags |
|------|----------|---------------|
| `cleartext-services.lua` | open TCP ports (HTTP, FTP, Telnet, POP3/IMAP, SNMP, LDAP, VNC, r-services) | services that carry data/credentials in the clear |
| `exposed-discovery.lua` | UPnP/SSDP, mDNS, NetBIOS, WS-Discovery, IPP (mostly UDP — scan with `--udp-ports`) | discovery/IoT services reachable on the network |
| `http-header-audit.lua` | open HTTP(S) ports (probes them via `pontus.http_get`) | missing security headers (HSTS, CSP, X-Content-Type-Options, clickjacking) and software disclosure |
| `snmp-info.lua` | 161/udp (probes via `pontus.snmp_get`; scan with `--udp-ports 161`) | SNMP readable with a default community (`public`/`private`) and the system info it discloses |
| `ssh-hostkey.lua` | SSH ports (probes via `pontus.ssh_hostkey`; needs `ssh-keyscan`/`ssh-keygen`) | each host key (algo/bits/SHA-256 fingerprint) and weak/deprecated keys (DSA, RSA <2048) |
| `smb-enum.lua` | SMB ports 445/139 (probes via `pontus.smb_shares`; needs `smbclient`) | shares listable over a null/anonymous session (information disclosure) |
| `unauth-services.lua` | Redis 6379, memcached 11211, Elasticsearch 9200, Docker API 2375 (probes via `pontus.tcp_probe`/`pontus.http_get`) | data/management services answering **without authentication** (F-045) |
| `smtp-open-relay.lua` | SMTP 25/587 (probes via `pontus.smtp_relay_test`) | an **open mail relay** — accepts an external recipient for relay (F-045, non-disruptive: never sends DATA) |
| `snmp-walk.lua` | 161/udp (walks via `pontus.snmp_walk`; scan with `--udp-ports 161`) | deep SNMP enumeration (F-046) — walks the system group + interfaces a default community discloses |
| `netbios-enum.lua` | 137/udp (probes via `pontus.netbios_names`; scan with `--udp-ports 137`) | a host's NetBIOS name table (F-046) — machine name, workgroup/domain and roles |
| `telnet.lua`, `telnet.py` | TCP/23 | minimal one-protocol examples of the API |

All signatures are clean-room — derived from public well-known-port/protocol
knowledge, not from any third-party dataset (C-001).
