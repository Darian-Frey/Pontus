> **Status:** Active
> **Provenance:** Shane Hartley (architect); Claude (document generation, primary auditor) — 2026-06-22
> **Last reviewed:** 2026-07-02
> **Why this status:** Vision and feature scope proven out through Phases 1–4 (all live-verified); acceptance criteria have tightened against reality. Phase 5 (reporting & ecosystem) is nearly complete.

# Vision

## The problem

Nmap is the field standard and will remain so for raw scanning — but it is a *point-in-time* tool. It tells you the state of a network the moment you ran it, emits text or XML, and forgets everything. It has no concept of a host as a durable entity, no built-in change tracking, no asset inventory, and no notion that the same machine seen on two different IPs across two scans is the same machine. Its official GUI, Zenmap, is effectively unmaintained (C-004), so the modern, visual, stateful experience simply does not exist.

Pontus exists to close that gap. The reframing is deliberate: **Pontus is an asset-inventory and change-monitoring platform that happens to scan**, not a scanner that happens to keep some history. Everything that makes it more useful than Nmap — drift detection, baselines, time-travel, alerting, actionable CVE triage — depends on that inversion, and the architecture is built around it (D-007).

## Target users

Network operators and security engineers who manage a known estate and need to detect change and drift; home-lab and prosumer users who want a maintained, GUI-native successor to Zenmap; and anyone running periodic authorised scans who currently glues Nmap to a pile of scripts to get an asset picture.

## What Nmap does, and where Pontus goes further

Nmap's strengths are host discovery, a deep catalogue of port-scan techniques (SYN, connect, UDP, the stealth scans, idle/zombie, ACK firewall-mapping), service/version detection against a ~11k-signature database, OS fingerprinting, the NSE Lua scripting engine, and mature timing/evasion controls. Pontus reimplements the parts that must be owned and builds the rest as genuinely new capability:

1. **Asset inventory with drift detection** — the headline. Persistent history; diffs surfacing new/vanished hosts, opened/closed ports and version drift; designated baselines; a time-travel view across scans.
2. **Actionable vulnerability intelligence** — CVE matching enriched with EPSS (exploitation probability) and CISA KEV (known-exploited), composited into a per-host risk score, so a subnet sorts by *fix this first* rather than dumping raw CVE lists (C-002).
3. **Hybrid speed** — a stateless masscan-style wide sweep feeds a stateful Nmap-style deep pass; fast and thorough rather than one or the other (C-005).
4. **Visualisation that earns its place** — live force-directed topology graph, service/port heatmaps, fingerprint clustering, all over a filterable asset table.
5. **Continuous monitoring** — a daemon running scheduled rescans with configurable alert rules and delivery to desktop/email/webhook/chat.
6. **Deeper, modern detection** — TLS inspection, HTTP tech fingerprinting, optional credentialed scanning for true inventory depth.
7. **A sandboxed multi-language plugin ecosystem** — Python (pyo3), Lua (mlua), and untrusted WASM (wasmtime).
8. **Pipeline-native integration** — JSON-first output (Nmap's glaring gap), SARIF for CI, a REST API, and Nmap XML *import* as a migration bridge.
9. **Responsible-use guardrails as a first-class feature** — mandatory scope enforcement and an audit log, so authorised, scoped scanning is the easy default rather than an afterthought.

## Design principles

- **The asset is the noun; the scan is the verb.** Durable entities first, scan runs are events that update them.
- **Own what gives advantage, borrow what's curated.** Own the packet engine (it's where hybrid speed lives); make deep detection pluggable rather than reinventing 25 years of fingerprint curation on day one (D-006).
- **Useful beats exhaustive.** "Better than Nmap" means better triage and better continuity, not a longer feature list for its own sake.
- **Scoped by default.** A tool that can map a network can disrupt one. Scope enforcement and audit logging are not optional extras.
- **The core is headless.** CLI and GUI are both clients of `pontus-core`; nothing GUI-only lives in the engine.

## Out of scope (non-goals)

- **Not an exploitation framework.** Pontus detects and triages; it does not weaponise. No exploit payloads, no Metasploit-style post-exploitation.
- **Not a credential brute-forcer.** Credentialed scanning (F-022) uses *user-supplied* credentials for inventory depth; Pontus does not guess or crack them.
- **Not a packet-capture / IDS suite.** It is an active inventory tool, not Wireshark or Suricata.
- **Not bundling Nmap.** The optional Nmap-backed detector shells out to the user's own install; Nmap is never a dependency or a bundled artefact (D-006).

---

## Constraints & load-bearing claims (C-NNN)

Append-only. These are the assumptions the design rests on; if one is falsified, the linked decisions are in play.

### C-001 Nmap's fingerprint data is restrictively licensed
**Status:** Accepted
`nmap-service-probes` and `nmap-os-db` ship under the Nmap Public Source Licence (NPSL), a GPL-derivative with commercial-redistribution restrictions. Bundling those files would create derivative-work entanglement. **Consequence:** Pontus must not vendor Nmap data; deep detection is either native (clean-room) or shells out to the user's own Nmap binary at runtime. Drives D-006.

### C-002 Exploitation likelihood, not raw severity, drives triage
**Status:** Accepted
CVSS severity alone over-reports urgency. EPSS (probability of exploitation in the wild) and CISA KEV (confirmed known-exploited) are the signals that make a CVE list actionable. **Consequence:** the intelligence layer must ingest EPSS + KEV and composite them into risk, not just match CVE IDs. Drives F-015.

### C-003 IP addresses are not stable host identifiers
**Status:** Accepted
DHCP and cloud churn reassign IPs constantly; the same host appears on different addresses across scans, and different hosts reuse the same address. **Consequence:** durable identity needs a resolution hierarchy (MAC → stable host key / TLS cert fingerprint → hostname → IP). Drives D-007, F-004.

### C-004 Zenmap is effectively unmaintained
**Status:** Accepted
Nmap's official GUI has seen no meaningful modernisation for years. **Consequence:** a maintained, GUI-native tool has an open niche; the GUI is a primary differentiator, not a wrapper afterthought.

### C-005 Stateless and stateful scanning are complementary
**Status:** Accepted
Masscan-style stateless async scanning is fast but shallow; Nmap-style stateful scanning is careful but slow. They are not competitors. **Consequence:** a hybrid pipeline (wide stateless sweep → targeted stateful deep pass) captures both. Drives F-002, and is only achievable on an owned packet engine (D-006).

---

## Feature register (F-NNN)

Append-only; withdrawn features get `Status: Withdrawn`, never deletion. MoSCoW priorities. Phase mapping lives in [ROADMAP.md](ROADMAP.md).

### F-001 Native host discovery
**Priority:** Must · **Status:** Done (core + CLI)
ARP (local), ICMP echo/timestamp/netmask, TCP SYN/ACK ping, UDP ping. **Acceptance:** discovers live hosts on a /24 with results matching Nmap host discovery on the same subnet within a small, explained delta.

### F-002 Hybrid port scanning
**Priority:** Must · **Status:** Done (core + CLI)
Stateful SYN/connect/UDP scans *and* a stateless async wide sweep, with the sweep feeding the deep pass. **Acceptance:** stateless sweep of a /16 completes in seconds; live ports are handed to the stateful pass; combined results match a full Nmap SYN scan on a reference host.

### F-003 Asset/observation data model
**Priority:** Must · **Status:** Done
Persistent SQLite store with durable `assets` and append-only `observations` (D-007). **Acceptance:** two scans of the same host produce one asset and two observation sets; no duplicate asset rows.

### F-004 Host identity resolution
**Priority:** Must · **Status:** Done
Resolve identity by MAC → host key / TLS cert fingerprint → hostname → IP (C-003). **Acceptance:** a host that changes IP between scans (forced DHCP lease change) resolves to the same asset.

### F-005 CLI front-end
**Priority:** Must · **Status:** Done
`pontus-cli` as a full client of `pontus-core`. **Acceptance:** scan, list assets, and diff are all driveable from the CLI with no GUI present.

### F-006 IPv6-native scanning
**Priority:** Must · **Status:** Done (IPv6 discovery/scan/model; IPv6 traceroute a follow-up)
IPv6 discovery and scanning from the first release, not retrofitted (D-004). **Acceptance:** dual-stack host is discovered and scanned over both families in one run.

### F-007 Scope enforcement & audit log
**Priority:** Must · **Status:** Done
Mandatory authorised-range declaration; packets outside scope are refused. Every scan is logged (targets, time, operator). **Acceptance:** a scan targeting an out-of-scope address is blocked before any packet is sent and the attempt is recorded.

### F-008 GUI asset inventory home
**Priority:** Must · **Status:** Done (GUI)
Qt6 shell whose home screen is the asset table + detail pane; "run a scan" is an action that updates it. **Acceptance:** inventory persists across app restarts; selecting a host shows its observation history.

### F-009 Live topology graph
**Priority:** Should · **Status:** Done (GUI)
Force-directed graph built from traceroute hop data, nodes appearing as the scan runs. **Acceptance:** graph renders a multi-subnet scan with edges from real hop data, updating live.

### F-010 Scan profiles & command builder
**Priority:** Should · **Status:** Done (GUI)
GUI-driven scan configuration with saveable profiles; no CLI knowledge required. **Acceptance:** a user composes, saves, reuses and runs a profile entirely from the GUI.

### F-011 Service/port heatmap
**Priority:** Could · **Status:** Done (GUI)
Subnet-wide heatmap of services/ports to spot shared exposure. **Acceptance:** hosts running the same service are visually grouped across a /24.

### F-012 Pluggable service/version detection
**Priority:** Must · **Status:** Done (core + CLI)
`Detector` trait with a native default detector and an optional Nmap-backed shell-out detector (D-006). **Acceptance:** native detector identifies common services; switching to the Nmap backend (if installed) improves coverage without code change.

### F-013 OS fingerprinting
**Priority:** Should · **Status:** Done (core + CLI; D-011)
Native, community-updatable fingerprint corpus. Family-level guess from passive signals (p0f-style, no active probes) — the SYN-ACK's TCP-option layout (the strongest discriminator: Linux `MSTNW` vs Windows `MNWNNS` vs macOS), initial TTL, window and DF bit, plus volunteered service-banner OS tokens — scored against a clean-room corpus that layers a user JSON file over built-in defaults (C-001; never `nmap-os-db`). `pontus-cli scan` records the guess; `--os-corpus <path>` adds signatures without a rebuild. An optional `--os-detector nmap` backend shells out to the user's own `nmap -O` for a version-range guess (D-006-style, no bundled data). **Acceptance:** correctly buckets a handful of reference OSes by family; corpus is updatable without a rebuild.

### F-014 Scan diff & baselines
**Priority:** Must · **Status:** Done
Diff any two scans; designate baselines; show deviation. **Acceptance:** opening a port between scans surfaces as an explicit "opened" change against baseline.

### F-015 CVE intelligence with EPSS + KEV
**Priority:** Must · **Status:** Done
Match detected versions to NVD/OSV; enrich with EPSS and CISA KEV; composite a per-host risk score (C-002). **Acceptance:** a host with a KEV-listed vulnerable service sorts above a host with only a high-CVSS, low-EPSS issue.

### F-016 TLS/SSL inspection
**Priority:** Should · **Status:** Done (core + CLI; D-012)
Cert chain, expiry, weak ciphers, SNI, certificate-transparency cross-reference. A clean-room, pure-Rust prober (`tls` module, no OpenSSL): enumerates protocols SSLv3–TLS 1.3, probes weak-cipher acceptance, and captures + inspects the certificate (expiry, self-signed, weak signature/key, SAN/hostname). `pontus-cli tls <host>` reports it. CT cross-reference and full TLS 1.3-only cert capture are follow-ups. **Acceptance:** flags an expired cert and a weak cipher suite on a test endpoint — met, live-verified against badssl.com.

### F-017 HTTP tech fingerprinting
**Priority:** Could · **Status:** Done (core + CLI)
Wappalyzer-style stack identification from headers/markup. The `webtech` module identifies servers, languages, frameworks, CMSes, JS libraries, CDNs and analytics from response headers (`Server`, `X-Powered-By`, `Set-Cookie`, CDN markers), the `<meta generator>` tag and tell-tale paths/scripts — with versions where exposed. Clean-room signature set (C-001; not derived from Wappalyzer's dataset), reusing the existing `ureq` client, and extensible at runtime via a `--web-corpus <path>` JSON file layered over the built-in defaults (IMP-011, mirroring the OS corpus). `pontus-cli http <host>` reports it, scope-enforced. **Acceptance:** identifies server, framework and common front-end libraries on a reference site — met, live-verified (wordpress.org → nginx + WordPress 7.1; python.org → nginx + jQuery + Fastly).

### F-018 Monitoring daemon
**Priority:** Should · **Status:** Done (core)
`pontus-daemon` running scheduled rescans and persisting results. A TOML config of jobs (targets/scope/ports/interval + scan options) drives one timer per job; each run shells out to the capability-granted `pontus-cli scan` (D-008), so results land as ordinary append-only observations (D-007) and scans serialise through a single-writer lock. `--once` runs every job a single time (config check / cron use). **Acceptance:** a scheduled rescan runs unattended and writes observations to the store. ✅ (live: a daemon-driven loopback scan wrote a durable asset + observation).

### F-019 Alert rules & delivery
**Priority:** Should · **Status:** Done
Rules ("notify if port 22 opens on any server") evaluated by the daemon against drift after each scheduled scan, with delivery to desktop/webhook/Slack/Discord. Matching is headless (`alert::evaluate` over the scan diff — conditions `port_opened`/`port_closed`/`host_new`/`host_vanished`/`host_changed`/`address_moved`, with port/proto filters); "exactly once" falls out of diffing consecutive scans (a change appears in the diff once). Delivery lives in the daemon: `log`, `desktop` (notify-send), generic `webhook`, `slack`/`discord` (webhook shapes), and `email` (SMTP via lettre with rustls — starttls/implicit-tls/plaintext, optional auth). All five channels ship. **Acceptance:** a matching change fires exactly one alert via a configured channel. ✅ (live: a newly-opened port fired one alert delivered over both a webhook and email, the prior/identical scans firing none).

### F-020 Multi-language plugin system
**Priority:** Should · **Status:** Done
Stable `Finding` API; runners for Python (pyo3, trusted), Lua (mlua, built-ins), WASM (wasmtime, untrusted) (D-003). The `pontus-plugins` crate holds the serde-driven contract (`Finding`/`Severity`/`Target`/`TargetPort`), the `PluginRunner` trait + `PluginHost` (routes a plugin to its language's runner, stamps the producing plugin's name), and all three runners. **Lua** (mlua): plugins define `check(target)` and return finding tables, decoded via serde; curated, filesystem-free stdlib (base + table/string/math/coroutine, no io/os/package/debug) + memory limit (D-003: lightweight built-ins). **WASM** (wasmtime): the untrusted tier, run with **no host imports at all** — a module physically cannot touch the filesystem/network and one that even *imports* a WASI call fails to instantiate; fuel bounds CPU (runaway loops trap) and a memory cap bounds growth. ABI: guest exports `memory` + `run(target_ptr, target_len) -> i64` (packed result ptr/len) and optionally `alloc`; `.wasm` or `.wat` accepted. **Python** (pyo3): the trusted, full-power tier (deliberately *not* sandboxed) — a `check(target)` taking a dict and returning finding dicts, with JSON as the interchange (`json.loads`/`json.dumps`). Opt-in behind the `python` Cargo feature as it links libpython, so default builds stay Python-free. **Acceptance:** the same trivial plugin runs under each runner and returns structured findings; the WASM plugin cannot touch the filesystem. ✅ — the same telnet-detection plugin runs under Lua and Python (target-aware) and the WASM runner is sandbox-proven (WASI-import rejection + fuel trap); a target-aware compiled WASM guest awaits the F-021 SDK. Wired into scanning: `pontus-cli scan --plugins <dir>` loads plugins by extension (`.lua`/`.wasm`/`.wat`/`.py`), runs them against each up host (a `Target` built from the host's observed ports/services), and persists findings to a `findings` store table; `pontus-cli findings` lists them. In the GUI the New-scan dialog has a Plugins directory field and **View ▸ Plugin findings…** shows a scan's findings (over `pontus_findings_json`).

### F-021 First-party plugins
**Priority:** Could · **Status:** Done
SMB share enumeration, SNMP OID walk, SSH host-key fingerprint, HTTP header audit. **Acceptance:** each ships, is documented, and returns findings against a test target. First-party Lua plugins now ship in `crates/pontus-plugins/plugins/` and are documented in its README: `cleartext-services.lua` (flags HTTP/FTP/Telnet/POP3/IMAP/SNMP/LDAP/VNC/r-services in the clear) and `exposed-discovery.lua` (UPnP/SSDP, mDNS, NetBIOS, WS-Discovery, IPP). Clean-room (well-known-port knowledge, C-001), unit-tested against synthetic targets. **Host-capability model (done):** plugins can now *actively probe* through host-mediated, scope-enforced capabilities — never ambient network access (preserves D-003). The host hands a plugin a `HostCapabilities` object; the Lua runner exposes it as `pontus.http_get(url)` (scope-checked by resolved IP before any connection, F-007). Probing plugins so far: `http-header-audit.lua` (missing HSTS/CSP/X-Content-Type-Options/clickjacking defences + software disclosure, via `pontus.http_get`) `snmp-info.lua` (SNMP readable with a default community + the system info it discloses, via a clean-room SNMP v2c GET capability `pontus.snmp_get` over UDP 161 — dependency-free BER codec, C-001); and `ssh-hostkey.lua` (each SSH host key's algo/bits/SHA-256 fingerprint + weak/deprecated-key warnings, via `pontus.ssh_hostkey` which shells out to the user's `ssh-keyscan`/`ssh-keygen`, D-006); and `smb-enum.lua` (shares listable over a null/anonymous session, via `pontus.smb_shares` which shells out to `smbclient`, D-006). All four deeper plugins (HTTP-header-audit, SNMP, SSH-host-key, SMB) ship; the starter plugins (cleartext-services, exposed-discovery) too. **Follow-up (not blocking F-021):** exposing capabilities to the WASM tier (a mediated host import) so untrusted plugins can probe too.

### F-022 Credentialed scanning
**Priority:** Could · **Status:** Done (SSH; SNMP to come)
Optional SSH/SNMP using *user-supplied* credentials for inventory depth (never guessed — see non-goals). **Acceptance:** with valid SSH credentials, gathers installed-package inventory from a Linux host. ✅ SSH is done: the `cred` module shells out to the user's own `ssh` (and `sshpass` for password auth), the "use the user's tool" posture of D-006 — no SSH/crypto dependency is pulled in, and the user's config/agent/`known_hosts` apply. A single read-only remote command reports the OS (`/etc/os-release`) and the installed-package list (dpkg/rpm/pacman/apk), parsed into structured packages. `pontus-cli ssh-inventory <host> --user <u> [--key …|--password] [--scope …]` is scope-enforced (F-007), records an observation (SSH up + OS) and the packages against the resolved asset (a `packages` store table), and `pontus-cli packages` lists them. Passwords come from `PONTUS_SSH_PASSWORD`, never the command line. **Credentialed CVE matching** (F-022 + F-015): `ssh-inventory --assess-vulns` (or `--assess-packages a,b,c`) matches installed package versions to CVEs via the existing intel layer — version-accurate from the *installed* version, not a network banner. Distro versions are normalised (epoch/revision stripped, `1:8.9p1-3ubuntu0.10` → `8.9p1`) so they match NVD's upstream versions; results are recorded as host-level vulns and flow into `pontus-cli risk` / the GUI risk view. Bounded to a built-in set of common network-service products (or the explicit `--assess-packages` list) so a multi-thousand-package host doesn't flood the NVD API. Live-verified: OpenSSH 8.9p1 → 13 CVEs, nginx 1.18.0 → 6, ranked fix-first. **Remaining:** SNMP (OID walk), and whole-inventory matching via distro security advisories (OVAL/DSA/USN) for coverage beyond the network-service set.

### F-023 Reporting & export
**Priority:** Should · **Status:** Done
HTML/PDF reports, SARIF 2.1, and JSON-native output. **Acceptance:** a scan exports to all three; SARIF validates against the 2.1 schema. The `export` core module builds a `ScanReport` (a per-host projection of observations + risk-ranked vulns + plugin findings + packages, joined by `asset_id`) and serialises it four ways: **HTML** (a self-contained, styled report — summary cards, inventory table, per-host ports/vulns/findings, band/severity-coloured, all interpolated text escaped), **JSON-native** (lossless — the differentiator Nmap lacks), **SARIF 2.1** (each vuln/finding a result with the host as location, severity→level, deduped rules, per-spec shape), and **CSV** (one row per host). `pontus-cli export --format html|json|sarif|csv|pdf [--scan N] [-o file]`. **PDF** renders the HTML report by shelling out to the user's headless browser (`wkhtmltopdf`, or Chrome/Chromium `--headless=new --print-to-pdf`; D-006 — no PDF library in-tree; needs `-o`). Live-verified end-to-end (a scan with findings exported to all five, incl. a valid `%PDF` via Chrome).

### F-024 REST API
**Priority:** Could · **Status:** Done
Automatable HTTP API over the core. **Acceptance:** a scan can be launched and its results retrieved entirely over HTTP. ✅ The `pontus-api` crate (tiny_http — a small, blocking server, minimal deps) serves: `GET /health`, `/assets`, `/scans`, `/scans/{id}/observations|risk|findings`, `/scans/{id}/export?format=html|json|sarif|csv`, and `POST /scans` (launches a scan by shelling out to the capability-granted CLI, D-008, and returns the new scan). Read endpoints reopen the store per request (SQLite concurrent readers); the API holds no raw privilege. Binds loopback by default; if `PONTUS_API_TOKEN` is set, every request needs `Authorization: Bearer <token>`. `make api [BIND=…]`. Live-verified end-to-end: a scan launched over `POST /scans` then retrieved via the read endpoints, and token auth (401/200).

### F-025 Nmap XML import
**Priority:** Should · **Status:** Done
Parse `.nmap` XML into the asset store as a migration bridge. **Acceptance:** an existing Nmap XML imports as assets + observations with no data loss in mapped fields. ✅ The `nmap` core module parses `nmap -oX` (via `roxmltree`, allowing the DOCTYPE real Nmap emits) and records each up host: addresses map onto the identity hierarchy (MAC → hostname → IP, C-003), open ports + service/version become the observation's ports, and the best `osmatch` becomes the OS guess. `pontus-cli import-nmap <file.xml> [--db] [--operator]`. Import is a parse-and-record, not a scan (no packets sent, so scope enforcement doesn't apply). Live-verified against real `nmap -oX` output. 4 core tests.

### F-026 Plugin registry
**Priority:** Could · **Status:** Done
Git-hosted registry, browsable in-app, one-click install, signature verification. **Acceptance:** a signed plugin installs from the registry; an unsigned one is refused. ✅ The `registry` core module: a registry is an `index.json` + plugin files served over HTTP(S) (raw git URLs) or a local directory; every plugin carries an **ed25519 signature** (ed25519-dalek — pure Rust, no OpenSSL) over its bytes, and `install` verifies it against a trusted registry public key, **refusing (and writing nothing) if it doesn't verify**. The **index itself is bound by a detached signature** (`index.json.sig` over the raw `index.json`), verified before the listing is trusted — so tampering with names/file-mappings/descriptions is caught too, not just plugin content. `pontus-cli registry list|install|keygen|sign` (list/install take `--pubkey`; keygen/sign are the maintainer tools; keys/sigs hex-encoded, dependency-free). Live-verified end-to-end: a signed plugin installs; a tampered plugin *or* a tampered index is refused. **In-app:** a GUI **Plugin registry** dialog (View ▸ Plugin registry…) — enter a registry URL/dir + trusted public key, fetch the verified listing, and install a selected plugin into a chosen directory — over new FFI `pontus_registry_index_json`/`pontus_registry_install` (a wrong key refuses; nothing is written on failure). Registry/key/dir remembered in QSettings.

### F-027 Enrichment (ASN/geo/WHOIS/cloud)
**Priority:** Could · **Status:** Done (ASN/owner/country/cloud, IPv4+IPv6, WHOIS, city-geo; core + CLI + FFI + GUI)
Tag assets with ASN, geo, WHOIS and cloud-provider data. **Acceptance:** a public-IP asset is tagged with its ASN and cloud provider where applicable. ✅ The `enrich` core module looks up ASN, network owner and country from **Team Cymru's IP-to-ASN over DNS** (via the user's `dig`, D-006 — no vendored dataset, C-001) and infers the cloud provider clean-room from the ASN name (AWS/GCP/Azure/DigitalOcean/Oracle/Cloudflare/…). Both **IPv4 and IPv6** public addresses are enriched — v4 via `origin.asn.cymru.com`, v6 via `origin6.asn.cymru.com` (nibble-reversed like ip6.arpa; IPv4-mapped v6 is enriched as its v4); private/loopback/link-local/ULA/documentation are skipped. Stored per-asset in an `enrichment` table. `pontus-cli enrich [--db]` tags the store's public-IP assets; `enrich --ip <IP>` is a one-off lookup. Live-verified: 1.1.1.1 → AS13335 Cloudflare [AU], 52.94.236.248 → AS16509 AWS [US], 8.8.8.8 → AS15169 Google Cloud [US]. **GUI surfacing (done):** FFI `pontus_enrichment_json` → `PontusClient::enrichment` → a **Network** line in the asset detail pane (`AS<n> <owner> · <country> · <cloud>`), shown only for enriched (public-IP) assets. **WHOIS (done):** `pontus-cli enrich --whois` also looks up the network name, registrant organisation and abuse contact via the user's own `whois` (D-006 — no vendored data), tolerant of RIR format differences (ARIN/RIPE/APNIC/LACNIC/AFRINIC), bounded with `timeout(1)`, and gracefully a no-op if `whois` isn't installed. Off by default (WHOIS servers rate-limit). Stored in three `whois_*` columns on the `enrichment` table (idempotent ALTER migration) and shown as a second **WHOIS** line in the detail pane. Live-verified end-to-end via a fake `whois` (parse → store → read-back). **City-level geo (done):** `pontus-cli enrich --geo` reads city/region/lat-long from the user's **own local GeoIP database** — `geoiplookup` (its configured DB) first, then `mmdblookup` against a GeoIP2 city DB named by `$PONTUS_GEOIP_DB` (targeted per-field queries) — so no dataset is bundled (C-001 intact) and it's a graceful no-op when neither tool/DB is present. Off by default. Stored in three `geo_*` columns (idempotent ALTER migration) and shown as a **Location** line in the detail pane. Live-verified end-to-end via a fake `geoiplookup` (parse → store → read-back). **F-027 is complete.**

### F-028 Windows support
**Priority:** Should · **Status:** Not started
Tested Windows build of core + GUI. **Acceptance:** core and GUI build and pass the smoke suite on Windows.

### F-029 Inventory search & filtering
**Priority:** Must · **Status:** Done (first cut — live filter over identity/hostname/IP)
Free-text search and column filters over the asset inventory (identity, IP, hostname, service/port, up/down). The workhorse interaction of an asset-centric GUI. **Acceptance:** typing a term narrows the table live; filtering by an open port shows only the hosts exposing it.

### F-030 Saved views / smart filters
**Priority:** Should · **Status:** Done (GUI, + core services surfacing)
Named, reusable filter sets layered on F-029 — e.g. "port 22 open", "new since baseline", "SNMP-exposed". **Acceptance:** a user composes a filter, saves it, and reapplies it across sessions. ✅ A **View** control beside the inventory filter box: a combo of built-in smart filters (SSH/HTTP/HTTPS/RDP/SNMP/Linux/Windows) plus the user's own named views, with **Save view…** and **Delete**. Selecting a view fills the filter box; typing manually resets the combo to "All assets". User views persist across sessions in `QSettings` (an array of `{name, pattern}`, so a name may hold any character). To make service/port filters like the examples real, the inventory now carries a **Services** column — the latest observation's open ports rendered `proto/port[ service]` (`store::render_services`, added to `AssetSummary`, shared by CLI/FFI/GUI) — which the filter (and hence saved views) matches on. 2 core tests (services rendering + summary integration) + FFI ABI assertion; GUI builds/links.

### F-031 Overview dashboard
**Priority:** Should · **Status:** Done (core + CLI + FFI + GUI)
A breadth-first summary home: total assets, up/down, new-since-baseline, most-exposed services, recent drift. **Acceptance:** the dashboard reflects the current store and each figure drills through to the corresponding filtered inventory view. ✅ A `store::overview` aggregate (the single path shared by CLI/FFI/GUI) built from the same `list_assets` projection the inventory reads, so the figures agree with the table: total/up/down (latest observation per asset), **new-since-baseline** (assets first seen after the baseline scan *finished*, so baseline hosts don't count; `None` if no baseline), **most-exposed services** (assets per `proto/port[ service]` token, most-shared first), and **recent drift** (the diff of the two most recent scans — new/vanished/changed hosts, ports opened/closed). `pontus-cli overview`; FFI `pontus_overview_json`. GUI **View ▸ Overview dashboard… (Ctrl+B)**: clickable headline cards + a most-exposed-services table + a drift line, each **drilling through** to the filtered inventory (Total → all; Up/Down → the new **Status** column; a service row → that service via the F-030 Services filter). 2 core tests (incl. the baseline cutoff) + FFI ABI assertion; live-verified via the CLI.

### F-032 Asset tags, notes & ownership
**Priority:** Should · **Status:** Done (core + CLI + FFI + GUI)
Single-user annotations — tags, free-text notes and an owner — attached to durable assets (distinct from the multi-user/RBAC candidate below). **Acceptance:** a tag/note/owner set on an asset persists across scans and restarts and is filterable. ✅ An `annotations` store table (one row per asset, keyed by `asset_id`) holds the operator's own metadata **off the append-only observation path** (D-007) — so a rescan never touches it and it survives restarts. Tags are normalised on write (trimmed, de-duplicated case-insensitively, order-kept) and stored comma-separated; `store::set_annotation`/`annotation_for_asset`, and they ride the `AssetSummary` the inventory reads (LEFT JOIN) so the table can display and free-text-filter on them. `pontus-cli annotate <asset> [--tags a,b] [--owner X] [--note …] [--clear]` (field-merge; bare form prints), plus **Tags**/**Owner** columns in `pontus-cli assets`. FFI `pontus_set_annotation`/`pontus_annotation_json` (operator metadata on the GUI's own store, like the baseline write — not a scan, D-008). GUI: **Tags**/**Owner** inventory columns (filterable via the existing F-029 box) and an **Annotations** editor (tags/owner/note + Save) in the asset detail pane. Live-verified via the CLI (normalise, field-merge, clear); 1 core test + FFI round-trip test.

### F-033 Time-travel view
**Priority:** Should · **Status:** Done (GUI)
A timeline control to view the estate's state at any past scan and step or animate change over time; the visual face of the observation history (extends F-014). **Acceptance:** scrubbing to an earlier scan shows the inventory and each host's state as observed at that point. ✅ GUI **View ▸ Time-travel… (Ctrl+M)**: a timeline slider across the store's scans (oldest → present) with **Prev/Next** and a **Play** button that animates forward on a timer. Scrubbing to a scan shows that scan's observations — each host's identity, IP, up/down, OS and open ports as recorded then — and colours hosts **new (green)** or **changed (amber)** since the previous scan, so change is visible as you step. Read-only, purely a new lens over existing append-only data (`pontus_scans_json` + `pontus_observations_json` + `pontus_diff_json`) — no core/store change (D-007). GUI builds/links; the underlying read endpoints are covered by the FFI/store tests.

### F-034 Per-asset risk timeline
**Priority:** Could · **Status:** Done (core + FFI + GUI)
Per-asset history of exposure and risk (open services, CVE/risk score from F-015) charted across scans. **Acceptance:** an asset's detail view shows how its composite risk score changed between scans. ✅ A `store::asset_risk_timeline` producing one `RiskPoint` per scan the asset was observed in (oldest first) — its composite risk scored the *same* way as the risk view (worst vulnerability that scan, CVE-deduped, C-002), plus band, vuln count, open-port count and up/down — so the timeline agrees with the risk ranking. FFI `pontus_asset_risk_timeline_json`. GUI: a compact painted **Risk timeline** chart in the asset detail pane (a `RiskTimelineWidget`, no Qt Charts dependency) — one bar per scan, height/colour by triage band, hovering a bar shows that point's date/risk/band/vulns/ports. 2 tests (core: a KEV finding appearing later shows as a jump to band critical; + FFI ABI assertion).

### F-035 Command palette / keyboard workflow
**Priority:** Could · **Status:** Done (GUI)
A keyboard-driven command palette for navigation and actions (run a scan, apply a filter, jump to an asset) for power users. **Acceptance:** the common actions are reachable from the palette without the mouse. ✅ GUI **View ▸ Command palette… (Ctrl+Shift+P)**: a VS Code-style launcher (`CommandPalette`) — type to filter (case-insensitive substring over title + hint), Up/Down to move, Enter to run, Esc to cancel. It aggregates every common action (New scan, Open/Refresh, Export), every view (overview, time-travel, drift, heatmap, topology, risk, findings, local config, registry), every filter (all-assets, the F-030 built-in smart filters and the user's saved views — applied via the View combo) and a **Go to asset: …** entry per asset (clears the filter and selects/scrolls to that row). The palette only *picks* a command; the caller runs it after the dialog closes, so an action opening its own dialog never stacks on the palette. GUI builds/links; a pure keyboard-driven layer over existing actions (no core/FFI change). **This completes the F-029–F-035 GUI interface tier.**

### F-036 Local network configuration
**Priority:** Could · **Status:** Done (core + CLI + GUI)
Show the host Pontus runs on — its interfaces (IP, MAC, netmask) and listening ports — as "self" info distinct from the asset model. `netinfo` module (interfaces via `pnet`, listening ports from `/proc/net`), FFI `pontus_local_config_json`, `pontus-cli netinfo`, and a GUI view (View ▸ Local network config, Ctrl+L). **Acceptance:** reports this machine's addresses and exposed ports.

### F-037 External CVE references
**Priority:** Could · **Status:** Done (GUI)
Each CVE in the risk view links to its authoritative detail page: double-clicking a CVE opens `https://nvd.nist.gov/vuln/detail/<id>` in the default browser (`QDesktopServices`). **Acceptance:** double-clicking a CVE opens its NVD page.

---

*The features below (F-038–F-047) are a themed **network-hygiene toolkit**: deeper single-host analysis, DNS/TLS/config posture, and continuous availability — turning Pontus from "scan + inventory + risk" into a broader hygiene platform. All stay inside the non-goals (no exploitation, no credential cracking, no packet-capture/IDS) and clean-room (C-001); optional integrations shell out to the user's own tools (D-006). All are **Proposed** — captured with acceptance and a reversal condition, not yet scheduled (see Phase 6 in [ROADMAP.md](ROADMAP.md)).*

### F-038 Targeted deep scan
**Priority:** Should · **Status:** Done (CLI + GUI)
A one-target "everything on" preset that orchestrates the existing passes against a single host: full TCP + common UDP ports, service/version, OS, TLS + web-tech inspection, vulnerability assessment, traceroute, enrichment and plugins — in one command/action, results recorded as ordinary observations. Not a new engine; a curated composition of F-002/F-012/F-013/F-015/F-016/F-017/F-027. **Acceptance:** `pontus-cli deepscan <host>` (and a GUI "Deep scan" action) runs the full battery against one scoped target and records a single rich observation. ✅ `pontus-cli deepscan <target>` presets all-TCP (`-`) + a curated common-UDP set, native service+OS detectors, `--inspect`, `--assess-vulns`, traceroute and plugins via a `ScanArgs::deep` composition over `run_scan`, then enriches a public-IP target (F-027); scope defaults to the target and stays enforced (F-007). GUI: **Scan ▸ Deep scan…** opens the New-scan dialog in deep mode (a "Deep scan" checkbox that greys the granular fields and shells out to `deepscan` with live output, D-008). Live-verified: a localhost deep scan recorded one observation with all open ports + web-tech, an out-of-scope target was refused. (OS fingerprint + traceroute populate only with `CAP_NET_RAW`.) **Reversal:** withdraw if the preset adds nothing over documenting a flag combination, or if "deep" scans prove too slow/noisy to be useful.

### F-039 Standalone traceroute & AS-path
**Priority:** Should · **Status:** Done (CLI)
A user-facing traceroute distinct from the scan-time topology recording (F-009): `pontus-cli traceroute <url|ip>` resolves a hostname, traces every hop with per-hop **RTTs**, supports **IPv6**, and annotates each hop with its **ASN/owner** via the enrichment lookup (F-027) to show the AS-path the traffic crosses. **Acceptance:** tracing a public host prints an ordered hop list with latency and the AS/owner of each responding hop, for both IPv4 and IPv6. ✅ The `asroute` core module shells out to the user's own `traceroute` (`-6` for IPv6, D-006 — so it handles v4/v6/RTTs without raw-socket privilege in-process, unlike the raw-ICMP F-009 path), parses the hops (`parse_line`, tolerant of named/numeric/`* * *`/load-balanced output), and enriches each hop that answered from a public IP via `enrich_ip` (private router hops skipped). `pontus-cli traceroute <target> [--ipv6] [--max-hops] [--wait-s] [--no-enrich]` prints `ttl  host (ip)  rtts   [AS<n> <owner>, <cc>]`; scope-enforced on the resolved target (defaults to the target, F-007), and `target_host` unwraps a URL/hostname/`[v6]:port`. Live-verified via a fake `traceroute`: a public hop resolved to its AS (1.1.1.1 → AS13335 Cloudflare), a private hop was skipped, and an out-of-scope target was refused. 5 unit tests (parser + target_host). *(CLI only — the scan-time path already has the F-009 topology graph in the GUI.)* **Reversal:** withdraw if it merely duplicates F-009 without the RTT/AS-path value, or if per-hop enrichment is too unreliable to trust.

### F-040 OS-guess reconciliation
**Priority:** Should · **Status:** Done
Merge every OS signal Pontus already collects — the passive stack + banner fingerprint (F-013), the credentialed SSH `/etc/os-release` (F-022, exact), and (as future sources) SMB/SNMP disclosures — into one best-guess OS with a confidence and an **evidence trail**, preferring authoritative (credentialed) evidence when present. Clean-room by construction (only host-volunteered data; never `nmap-os-db`, C-001). **Acceptance:** an asset with both a passive guess and a credentialed OS shows one reconciled OS citing its strongest evidence, and confidence rises when signals agree. ✅ The `osrecon` core module defines an `OsSource` (with an authority ordering — credentialed > SNMP/SMB > passive), an `OsSignal` (normalised family + optional distro detail + the source's own confidence + one evidence line), and a pure `reconcile()` that picks the family backed by the highest-authority source, borrows a specific detail from an agreeing source, **raises** confidence toward certainty for each independent signal that agrees, and **lowers** it (flagging the dissenter) when a weaker source disagrees — the authoritative source always wins the family, but conflict is surfaced, not hidden. `os_family()` maps a free-form OS string (a distro name, an `os-release` `PRETTY_NAME`) onto a coarse family clean-room. Signals persist per-asset in an `os_signals` table (one row per (asset, source), INSERT-OR-REPLACE — derived current-best metadata like enrichment, off the append-only observation path; per-scan `os_guess` still rides observations for history/time-travel). A scan records its passive `OsGuess` as a `Passive` signal; `ssh-inventory` records the host's `/etc/os-release` as an authoritative `Credentialed` signal (confidence 0.98). Surfaced by `pontus-cli os [--evidence]`, FFI `pontus_reconciled_os_json`, and the GUI asset-detail pane (reconciled OS + a muted evidence trail). Live-verified end-to-end: a host seen by a banner fingerprint (Linux/Unix (Ubuntu), 67%) and then a credentialed `os-release` (Ubuntu 22.04.4 LTS, 98%) reconciled to **Linux/Unix (Ubuntu 22.04.4 LTS) at 99%** — the credentialed detail won and agreement lifted confidence above the strongest single signal; a conflicting passive Windows guess is overruled by a credentialed Linux and flagged `(conflicts)`. 6 osrecon + 1 store + 1 FFI test. *(SMB/SNMP OS disclosures are modelled sources but wired via plugins in a follow-up, F-046.)* **Reversal:** withdraw if reconciliation doesn't beat the single strongest signal, or if it adds confusing ambiguity.

### F-041 DNS enumeration & hygiene
**Priority:** Should · **Status:** Done (CLI)
A DNS toolkit over the user's `dig` (D-006): forward/reverse resolution, record enumeration (A/AAAA/MX/NS/TXT/CAA/SOA), **DNSSEC validation**, and two posture checks — **zone-transfer (AXFR) misconfiguration** (a server that hands over its whole zone) and **open recursive resolver** detection. Findings recorded against the asset. **Acceptance:** run against a DNS server, it reports the records and flags an allowed AXFR or an open resolver. ✅ The `dns` core module shells out to `dig` for record enumeration + DNSSEC (RRSIG-present), an AXFR attempt against each nameserver (`parse_axfr` — records returned vs "Transfer failed"/refused), and an open-resolver probe (`parse_open_resolver` — a NOERROR answer to a recursive query for an unrelated name). `pontus-cli dns <domain> [--server <ns>] [--no-hygiene]` prints the records + `[DNSSEC signed]` and, under `hygiene:`, flags each probed nameserver (`⚠ … zone transfer ALLOWED` / `⚠ … OPEN recursive resolver`); the probed servers are **scope-enforced** — default scope is the domain's own nameservers (their NS records), and out-of-scope servers are skipped (F-007). Live-verified via a fake `dig`: records + DNSSEC listed, an allowed AXFR and an open resolver both flagged, an out-of-scope server skipped. 3 parser unit tests. *(A diagnostic like `tls`/`http` — prints; recording findings against a stored asset is a follow-up.)* **Reversal:** withdraw if the checks can't be done reliably without vendoring a resolver library (which the dependency/clean-room posture disfavours).

### F-042 Certificate inventory & expiry monitoring
**Priority:** Should · **Status:** Done
Aggregate every TLS certificate Pontus inspects (F-016) into an estate-wide **certificate inventory** — subject/expiry per host-port — with an **expiry dashboard** (soonest-first) and daemon **alerts** for "expires within N" (F-019). Includes an SSL-Labs-style **posture grade (A–F)** derived from the existing protocol/cipher/cert findings. **Acceptance:** the GUI lists all known certificates sorted by expiry, and a certificate nearing expiry raises a daemon alert. ✅ `TlsObservation::grade()` maps the observed protocols/weak-ciphers/self-signed/expired findings to A–F (clean-room, from Pontus's own findings — not SSL Labs' rubric, C-001); `store::certificates()` projects the latest observation per asset into a `CertRecord` list sorted soonest-expiry-first (certs with no captured expiry last — a TLS 1.3-only server encrypts its cert, IMP-009). Surfaced by `pontus-cli certs [--expiring N]` (HOST/PORT/GRADE/EXPIRES/DAYS/SUBJECT), FFI `pontus_certificates_json`, and the GUI **View ▸ Certificates…** dialog (expiry-sorted, grade-coloured, rows amber <30 / red <14 days or expired). The daemon adds a `[cert_expiry]` config (`within`, `channels`): after each scan it fires an alert for every captured cert newly inside the window — "newly" (compared against the job's previous scan) so a still-expiring cert doesn't re-announce every run, mirroring the F-019 exactly-once drift semantics; the first scan of a range alerts as first notice. Live-verified end-to-end: a self-signed cert 9 days from expiry → grade C in the inventory (CLI + FFI), and a daemon `--once` run fired exactly one `[cert-expiry]` alert, silent on the next run. 6 daemon + 1 core + 1 FFI test. **Reversal:** withdraw the dashboard if certificate capture stays too sparse (few TLS ports scanned) to justify a dedicated view.

### F-043 Certificate-transparency asset discovery
**Priority:** Could · **Status:** Done (CLI)
Discover hostnames/subdomains for a domain from **public certificate-transparency logs** (e.g. crt.sh) — passive external-attack-surface discovery that seeds the inventory with names to (optionally, in-scope) scan. Read-only queries to a public log; never scans out-of-scope hosts. **Acceptance:** given a domain, it lists the hostnames appearing in CT logs and offers to add in-scope ones as assets. ✅ The `ct` core module queries crt.sh's JSON API over the shared `ureq` client (with backoff over crt.sh's frequent transient 5xx) and `parse_crtsh` harvests each record's `common_name` + newline-separated SAN `name_value`, unwrapping `*.` wildcards to their parent, dropping emails, de-duplicating, and scoping to the domain (suffix-exact, so `notexample.com` can't match `example.com`). `pontus-cli ct <domain>` lists the discovered names, each resolved to its address(es); `--add [--scope …]` resolves each and seeds the ones that land **in scope** into the inventory as observation-free assets to scan later (hostname-anchored via `store::seed_asset` → the identity hierarchy, C-003; idempotent — re-adding matches, never forks), scope defaulting to the domain's own resolved address(es) so only apex-co-located names are claimed unless a wider `--scope` is given (F-007). No packet is sent to the target; nothing is vendored. Live-verified against crt.sh: `ct claude.ai` listed 12 CT hostnames with resolved IPs (v4+v6, unresolvable ones flagged), and `--add` seeded the 5 apex-co-located names as assets while skipping 5 out-of-scope and 2 unresolved. 4 parser + 1 store test. **Reversal:** withdraw if CT sources become unreliable/paywalled or the results are too noisy to be actionable. *(Promoted from the earlier "passive recon ingestion" candidate. crt.sh's JSON export is frequently overloaded — the retry/backoff rides out the transient 502/503s; a persistent outage surfaces a clean error. A GUI surface and multi-log federation are follow-ups.)*

### F-044 Availability & latency monitoring
**Priority:** Should · **Status:** Done
Continuous per-host **RTT and uptime** as a time-series, driven by the daemon (F-018), feeding the trend views — "is it up, is latency trending worse." Alerts on host-down and latency-threshold breaches (F-019). **Acceptance:** a monitored host accrues an RTT/uptime history, and a host going down or breaching a latency threshold fires exactly one alert. ✅ The `avail` core module probes a host (`probe`) — a native single-shot ICMP echo timed for RTT (reusing the F-001 raw-socket plumbing; `discovery::icmp::echo_rtt` for v4 **and v6**), falling back to an unprivileged **TCP-connect timing** when raw sockets are denied (a connect or a refusal both prove reachability). `stats()` summarises a window (uptime fraction + RTT min/mean/max) and `transition()` detects an alert-worthy edge (host went down, or RTT crossed above a threshold) — firing **only on the crossing**, so a host that stays down/slow doesn't re-alert, exactly the F-019 exactly-once shape; the first sample never fires. Samples persist in an append-only `availability` time-series table (deliberately off the observation path so a 30-second cadence doesn't flood the scan history — the D-007 caution). `pontus-cli monitor <targets> [--count N] [--wait-ms]` probes + records (scope-enforced, F-007); `pontus-cli availability` shows each host's status + uptime/RTT stats. The daemon gains a `[[monitor]]` job type (targets/interval/scope/`latency_ms`/channels) that probes on a fast cadence via `pontus-cli monitor`, then evaluates transitions **scoped to its own targets** (so a second monitor doesn't re-fire an unrelated host's stale edge) and delivers alerts over the existing channels. Surfaced in the GUI by **View ▸ Availability & latency…** (also in the command palette) over FFI `pontus_availability_json` — a worst-uptime-first table, down rows red / flapping (<90%) amber. Live-verified end-to-end: a monitor probed a range recording up/down + RTT (gateway 1.5 ms, unroutable host down); an up→down transition fired exactly one `[availability] host … is down` daemon alert and was silent on the next probe; and latency-breach + scope-filtering are unit-proven. 5 avail + 3 daemon + 1 FFI test. **Reversal:** withdraw if it duplicates the existing up/down observation without useful trend signal, or if it pushes Pontus toward being a general-purpose monitoring system (scope creep).

### F-045 Exposure & misconfiguration checks
**Priority:** Should · **Status:** Done (first cut)
Defensive **config-level findings** that complement CVE intel — reachability/misconfiguration, never exploitation: open DNS resolver, SMTP open relay, rogue/multiple DHCP servers, and **unauthenticated** management/data services (Docker/Kubernetes API, Redis/Elasticsearch/Mongo, IPMI/BMC). Implemented as first-party plugins over the host-capability model where possible (F-021), keeping core lean. **Acceptance:** scanning a host exposing an unauthenticated management service or an open relay produces a corresponding finding. ✅ Two new **scope-enforced host capabilities** (F-021, D-003 — plugins never get ambient network): `tcp_probe(host, port, payload)` (a generic single-shot TCP send/recv, `Ok(None)` when the port's shut) and `smtp_relay_test(host, port)` (the standard **non-disruptive** open-relay test — greet, offer an external `RCPT TO:`, observe acceptance, **never** send message DATA), both exposed to Lua as `pontus.tcp_probe`/`pontus.smtp_relay_test`. Two first-party plugins ride them: **`unauth-services.lua`** flags Redis (`PING`→`+PONG`), memcached (`stats`), Elasticsearch (`GET /`) and the Docker Engine API (`/version`) answering without authentication; **`smtp-open-relay.lua`** flags a mail server that relays for an external domain. Clean-room (published default ports + protocol verbs, C-001). Live-verified end-to-end: a scan of a host running unauthenticated Redis + memcached + Elasticsearch produced three corresponding findings (persisted, read back via `pontus-cli findings`), and the open-relay capability was proven over a real socket against a fake accepting MTA. 5 capability + 2 plugin tests. *(First cut: open DNS resolver already lands via F-041; DHCP-rogue detection and IPMI/BMC/Kubernetes-kubelet — the latter needing TLS-client probing — are follow-ups.)* **Reversal:** withdraw any check that can't be done without authenticating or sending disruptive traffic (would cross the non-goals).

### F-046 Deeper service enumeration
**Priority:** Could · **Status:** Proposed
Pull inventory depth from what services already announce: an **SNMP walk** (a remaining F-022 follow-up) plus **NetBIOS / mDNS / LLDP** name-and-service enumeration, attaching the discovered system/name/neighbour data to the asset. **Acceptance:** an SNMP-enabled host yields walked OIDs, and an mDNS/NetBIOS/LLDP-announcing host yields its advertised names/services. **Reversal:** withdraw a protocol if a clean-room codec proves impractical and no user tool exists to shell out to.

### F-047 Passive host discovery
**Priority:** Could · **Status:** Proposed *(needs a D-NNN decision)*
A listen-only discovery mode that inventories hosts from **broadcast announcements** (ARP, mDNS, DHCP, LLDP) with near-zero packets sent — ultra-low-noise, suited to sensitive networks. **Boundary note:** this brushes against the "no packet-capture/IDS" non-goal; passive *discovery* (reading link-local announcements to enumerate hosts) is arguably distinct from traffic capture/inspection, but adopting it requires an explicit **D-NNN decision** ratifying that boundary before any build. **Acceptance:** with no active scan, hosts announcing themselves are recorded as assets. **Reversal:** do not build (or withdraw) if the boundary can't be drawn cleanly against the packet-capture/IDS non-goal.

## Candidate features (uncommitted)

- External recon ingestion via the user's own API keys (Shodan / Censys) — certificate-transparency discovery is now promoted to F-043
- Multi-user shared asset DB with RBAC — the single-user annotation half shipped as F-032; the multi-user/RBAC half remains uncommitted
- ML-assisted OS fingerprinting to extend the native corpus — a heavier alternative to the evidence-reconciliation approach of F-040
