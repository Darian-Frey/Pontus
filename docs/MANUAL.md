> **Status:** Draft (proposed — awaiting architect confirmation)
> **Provenance:** Claude (drafted from the shipped CLI/GUI/daemon/API surface); Shane Hartley (architect, to review)
> **Last reviewed:** 2026-07-01
> **Why this status:** First complete user manual, drafted after Phase 5; the status header is proposed for confirmation, not committed as final.

# Pontus — User Manual

Pontus is a GUI-native network scanner and asset-inventory platform — a modern,
stateful successor to Nmap/Zenmap. Where Nmap tells you a network's state the
moment you ran it and forgets, Pontus treats **the asset as the durable thing and
a scan as an event against it**: it keeps history, surfaces drift, ranks
vulnerabilities by exploitability, and runs unattended.

This manual covers day-to-day use of the CLI, the desktop GUI, the monitoring
daemon, the REST API, and the plugin system. For building from source see
[BUILD.md](../BUILD.md); for the design rationale see [ARCHITECTURE.md](ARCHITECTURE.md)
and [VISION.md](VISION.md).

---

## Contents

1. [Concepts you need](#1-concepts-you-need)
2. [Installing and first run](#2-installing-and-first-run)
3. [Command-line reference](#3-command-line-reference)
4. [The desktop GUI](#4-the-desktop-gui)
5. [Continuous monitoring — the daemon](#5-continuous-monitoring--the-daemon)
6. [The REST API](#6-the-rest-api)
7. [Plugins](#7-plugins)
8. [Responsible use](#8-responsible-use)
9. [Troubleshooting](#9-troubleshooting)
10. [Appendix: files and environment](#10-appendix-files-and-environment)

---

## 1. Concepts you need

- **Asset.** A durable host, identified by the strongest signal available in the
  order **MAC → host key/cert → hostname → IP**. An IP is only ever a *locator*,
  never the identity — so a host that changes address (DHCP, cloud churn) resolves
  back to the *same* asset instead of spawning a duplicate.
- **Observation.** What one scan saw about an asset (up/down, open ports, services,
  OS guess, deep-inspection findings). Observations are **append-only** — a scan
  never rewrites history — which is what makes drift and time-travel possible.
- **Scan.** An event, audit-logged with its targets, scope and operator. Everything
  a scan discovers is written as observations against resolved assets.
- **Scope.** The authorised address range. **Scope enforcement is mandatory and
  cannot be disabled** — nothing is contacted outside it, refused before a single
  packet is sent. This is a safety feature, not a setting.
- **Drift & baseline.** Comparing two scans (or a designated *baseline* vs now)
  yields opened/closed ports, new/vanished hosts and address moves.
- **The store.** A single SQLite file (default `pontus.db`) holding assets,
  observations, scans and everything derived. All tools read/write this file.

---

## 2. Installing and first run

### Build

Pontus is a Rust workspace plus a Qt6/C++ GUI. See [BUILD.md](../BUILD.md) for
prerequisites; the short version:

```bash
make build        # cargo build --release + the Qt GUI
make test         # run the test suite
```

Binaries land in `target/release/`: `pontus-cli`, `pontus-daemon`, `pontus-api`,
`libpontus_ffi.so`, and the GUI at `gui/build/pontus-gui`.

### Raw-socket capability

Host discovery, the SYN sweep and traceroute need `CAP_NET_RAW`. Grant it to the
binary rather than running as root:

```bash
make cap          # setcap cap_net_raw+ep on the release CLI (one sudo prompt)
```

The capability lives on the binary file, so a rebuild drops it — the `make`
targets (`cap`/`gui`/`scan`/`daemon`/`api`) re-apply it only when missing.

### Your first scan

```bash
# Scope defaults to the target range with `make scan`:
make scan T=192.168.1.0/24 P=22,80,443

# …or directly (scope is mandatory):
./target/release/pontus-cli scan 192.168.1.0/24 --scope 192.168.1.0/24 --ports 22,80,443
./target/release/pontus-cli assets          # see what was found
```

---

## 3. Command-line reference

`pontus-cli <command>`. Every command that touches the store takes `--db <path>`
(default `pontus.db`). Run `pontus-cli <command> --help` for the full flag list.

### 3.1 Scanning — `scan`

```bash
pontus-cli scan <TARGETS> --scope <CIDR|IP> [OPTIONS]
```

`<TARGETS>` is a CIDR or a single host (IPv4 or IPv6). `--scope` is **mandatory**
and repeatable. Key options:

| Flag | Meaning |
|------|---------|
| `--ports <spec>` | TCP ports: singles, ranges, `-` for all — `80,443,8000-8100`, `1-1024`, `-`. Default `22,80,443,445,3389,8080`. |
| `--top-ports <N>` | Also scan the N most common TCP ports (unioned with `--ports`). |
| `--udp-ports <spec>` | UDP ports (off by default); reports open / open\|filtered. |
| `--detector native\|nmap` | Service/version detection: built-in clean-room, or shell out to your own `nmap -sV`. |
| `--os-detector native\|nmap` | OS fingerprint: passive built-in, or your own `nmap -O` (needs sudo). |
| `--assess-vulns` | Match detected services to CVEs, enrich with EPSS + KEV (hits the network; run `intel update` first). |
| `--inspect` | Deep-inspect open TLS/HTTP ports (TLS protocols/cipher/cert + web-tech), recorded on the observation. |
| `--plugins <dir>` | Run plugins from a directory against each up host (see [§7](#7-plugins)). |
| `--no-rdns` / `--no-traceroute` | Skip reverse-DNS / the traceroute-topology pass. |
| `--operator <name>` | Recorded in the audit log. |

Timeouts (`--discovery-timeout-ms`, `--sweep-timeout-ms`, `--timeout-ms`,
`--banner-timeout-ms`, `--udp-timeout-ms`, `--inspect-timeout-ms`,
`--trace-timeout-ms`) and `--os-corpus`/`--web-corpus` (JSON files layered over the
built-in signature sets) tune the pass.

**Deep scan a single host** — `pontus-cli deepscan <target>` turns *everything* on
in one pass: all TCP + common UDP ports, service/version + OS, TLS/web deep
inspection, vulnerability assessment, traceroute, plugins and (public-IP)
enrichment. Scope defaults to the target (still enforced). It's thorough, so slower
than a targeted `scan`. In the desktop app: **Scan ▸ Deep scan…**.

```bash
pontus-cli deepscan 192.168.1.10          # full battery against one host
pontus-cli deepscan example.com --plugins ./plugins
```

### 3.2 Inventory & drift — `assets`, `diff`

```bash
pontus-cli assets                       # list all assets (identity, IP, MAC, OS, tags, owner)
pontus-cli overview                     # estate summary: counts, up/down, drift, top services
pontus-cli diff [--from N] [--to N] [--all]
pontus-cli annotate <asset> [--tags a,b] [--owner X] [--note "…"] [--clear]
```

`diff` compares two scans by `asset_id` — opened/closed ports, new/vanished hosts,
address moves. Defaults compare the two most recent scans; `--all` also lists
unchanged hosts.

`annotate` sets your own **tags, owner and note** on a durable asset (fields merge
independently; the bare form prints the current annotation, `--clear` removes it).
These are your metadata — kept off the append-only observation path, so they
survive rescans and restarts — and are shown and filterable in the inventory.

### 3.3 Vulnerability intelligence — `intel`, `risk`, `findings`

```bash
pontus-cli intel update                 # fetch + cache the CISA KEV catalogue (offline scoring)
pontus-cli intel status                 # show what's cached
pontus-cli risk [--scan N]              # hosts ranked fix-first (KEV → EPSS → CVSS)
pontus-cli findings [--scan N]          # plugin findings recorded by a scan
```

Vulnerabilities come from `scan --assess-vulns` (network-service detection) or
`ssh-inventory --assess-vulns` (installed packages, §3.6). `risk` is the
"fix-this-first" queue: KEV dominates, then EPSS (exploitation probability), then
CVSS.

**Availability & latency — `monitor`, `availability`**

```bash
pontus-cli monitor 192.168.1.0/24 --scope 192.168.1.0/24   # probe once, record samples
pontus-cli monitor 192.168.1.1 --count 3 --wait-ms 500      # 3 probes, best RTT
pontus-cli availability                                     # per-host uptime + RTT stats
```

`monitor` probes each in-scope host for reachability and round-trip time and
records a lightweight availability sample (no ports, no observation). It uses a
native ICMP echo when it holds `CAP_NET_RAW`, otherwise an unprivileged
TCP-connect timing. `availability` summarises the accrued series per host —
latest status, uptime %, and RTT min/mean/max. For continuous monitoring with
down/latency alerts, use the daemon's `[[monitor]]` jobs (§5).

**Reconciled OS — `os`**

```bash
pontus-cli os               # each asset's reconciled OS, confidence and sources
pontus-cli os --evidence    # plus the full per-source evidence trail
```

Pontus learns a host's OS from several angles — the passive stack/banner
fingerprint of a scan, and the exact `/etc/os-release` of a credentialed
`ssh-inventory` (§3.6). `os` merges them into one best guess: the credentialed
answer outranks a passive inference, agreement between independent signals lifts
the confidence, and a signal that disagrees is kept but flagged `(conflicts)` in
the evidence trail. The same reconciled OS shows in the desktop app's asset detail
pane.

### 3.4 Deep inspection — `tls`, `http`

```bash
pontus-cli tls  <host> [--port 443] [--scope …]   # protocols, cipher suites, cert findings
pontus-cli http <host> [--port 443] [--scope …]   # web technology stack
```

Both are scope-enforced (scope defaults to the target). `tls` is a clean-room,
pure-Rust prober (no OpenSSL) reporting protocols SSLv3–TLS 1.3, weak-cipher
acceptance, and certificate issues (expiry, self-signed, weak key/signature,
hostname mismatch). `http` fingerprints servers/frameworks/CMSes/JS/CDNs.

**Trace the path — `traceroute`**

```bash
pontus-cli traceroute example.com                 # hops with RTTs + AS-path
pontus-cli traceroute 2001:4860:4860::8888        # IPv6 (auto for a v6 literal)
pontus-cli traceroute 1.1.1.1 --no-enrich          # skip the per-hop AS lookup
```

Traces the network path to a host (IP, hostname or URL), printing each hop's
**round-trip times** and — for hops that answered from a public IP — the
**ASN/owner** they belong to, so you can see the AS-path your traffic crosses. It
shells out to your own `traceroute` (`--ipv6` for IPv6) and is scope-enforced on
the resolved target (defaults to the target).

**DNS records & hygiene — `dns`**

```bash
pontus-cli dns example.com                 # records + DNSSEC, then hygiene probes
pontus-cli dns example.com --server 1.1.1.1 # query/probe a specific server
pontus-cli dns example.com --no-hygiene     # records only
```

Enumerates a domain's records (A/AAAA/NS/MX/TXT/CAA/SOA) and DNSSEC status, then
checks two misconfigurations over your `dig`: whether a nameserver allows a full
**zone transfer (AXFR)** and whether a server is an **open recursive resolver**.
The probed nameservers are scope-enforced (default scope = the domain's own
nameservers); out-of-scope servers are skipped.

**Certificate inventory — `certs`**

```bash
pontus-cli certs                    # every captured TLS cert, soonest expiry first
pontus-cli certs --expiring 30      # only certs expiring within 30 days (or expired)
```

Aggregates every TLS certificate an `--inspect` scan has captured (see `scan
--inspect` and the `tls` command) into one estate-wide table — HOST, PORT, GRADE,
EXPIRES, DAYS, SUBJECT — sorted soonest-expiry first. **GRADE** is an A–F posture
grade derived from the observed protocols/ciphers/certificate state (deprecated
TLS, weak ciphers, self-signed or expired all pull it down). Capture a cert first
with a scan like `pontus-cli scan <host> --ports 443,8443 --inspect`; a TLS 1.3-only
server encrypts its certificate, so its expiry may be blank. For continuous expiry
alerting, see the daemon's `[cert_expiry]` section (§5).

**Certificate-transparency discovery — `ct`**

```bash
pontus-cli ct example.com                       # list the domain's CT-logged hostnames
pontus-cli ct example.com --add                 # seed apex-co-located names as assets
pontus-cli ct example.com --add --scope 203.0.113.0/24   # widen what counts as in-scope
```

Discovers a domain's hostnames and subdomains from **public certificate-transparency
logs** (crt.sh) — passive external-attack-surface mapping that sends no packet to
the target. Each discovered name is resolved to its address(es). With `--add`, the
names that resolve **into scope** are seeded into the inventory as assets (with no
observation) so you can scan them later; scope defaults to the domain's own
resolved address(es), so only names co-located with the apex are added unless you
pass a wider `--scope`. Adding is idempotent — re-running matches existing assets
rather than duplicating them. (crt.sh's JSON export is often overloaded; the
command retries transient failures and otherwise reports a clear error.)

**Passive discovery — `listen`**

```bash
pontus-cli listen --duration 30s          # listen for mDNS/SSDP announcements, print
pontus-cli listen --add                   # also seed in-scope announcers as assets
pontus-cli listen --add --scope 10.0.0.0/24   # constrain what gets seeded
```

A **listen-only** discovery mode (F-047): it joins the mDNS (224.0.0.251:5353) and
SSDP (239.255.255.250:1900) multicast groups for the window and reports the hosts
that announce *themselves* — their name (mDNS) and device/server string (SSDP) —
sending near-zero packets. With `--add`, in-scope announcers are seeded into the
inventory as assets (scope defaults to your own non-loopback subnets). It is
**not** a packet sniffer: the sockets are not promiscuous, only the discovery
groups are joined, and nothing beyond a host's self-announcement is read (the
boundary is set by decision D-013). Runs unprivileged and coexists with a running
avahi/Bonjour daemon.

### 3.5 Enrichment — `enrich`

```bash
pontus-cli enrich --ip 1.1.1.1          # one-off lookup, printed (no store)
pontus-cli enrich [--db …]              # tag every public-IP asset in the store
pontus-cli enrich [--ip … | --db …] --whois --geo   # also add WHOIS + city-geo
```

Tags a public IP (IPv4 **or IPv6**) with its **ASN, network owner, country and
cloud provider** (AWS/GCP/Azure/…). Data comes from Team Cymru's IP-to-ASN over DNS
via your `dig` — no dataset is bundled. Private/reserved/link-local addresses are
skipped. Two opt-in extras (both off by default):

- **`--whois`** — network name, registrant organisation and abuse contact via your
  own `whois` (WHOIS servers rate-limit; a no-op if `whois` isn't installed).
- **`--geo`** — city / region / lat-long from **your own local GeoIP database**,
  read via `geoiplookup` or `mmdblookup` (set `PONTUS_GEOIP_DB` to a GeoIP2 city
  `.mmdb`). Nothing is bundled; a no-op if no tool/DB is present.

Enrichment (ASN, WHOIS, location) is shown in the desktop app's asset detail pane.

### 3.6 Credentialed scanning — `ssh-inventory`, `packages`

```bash
pontus-cli ssh-inventory <host> --user <u> [--key PATH | --password] [--scope …]
pontus-cli packages [--scan N]          # list gathered packages
```

Logs in over SSH with **your** credentials (never guessed) and records the OS and
installed-package inventory. It shells out to your own `ssh` (and `sshpass` for
password auth), so your config/agent/`known_hosts` apply.

- **Password auth** reads `PONTUS_SSH_PASSWORD` from the environment (never argv)
  and needs `sshpass`.
- Host-key policy is trust-on-first-use; `--strict-host-keys` requires a known host.
- `--assess-vulns` (or `--assess-packages nginx,openssh,…`) matches installed
  versions to CVEs — far more accurate than banner detection — and feeds `risk`.

### 3.7 Export & import — `export`, `import-nmap`

```bash
pontus-cli export [--scan N] --format html|json|sarif|csv|pdf [-o file]
pontus-cli import-nmap <file.xml> [--db …] [--operator …]
```

- **`export`** projects a scan into a report. `json` is lossless/pipeline-friendly;
  `sarif` (SARIF 2.1) feeds CI / code-scanning; `csv` is one row per host; `html`
  is a self-contained styled report; `pdf` renders that HTML via your headless
  browser (`wkhtmltopdf` or Chrome/Chromium — needs `-o`). Without `-o`, text
  formats print to stdout.
- **`import-nmap`** parses an existing `nmap -oX` file into the asset store as a
  migration bridge (a parse-and-record, not a scan — no packets sent).

### 3.8 Plugin registry — `registry`

```bash
pontus-cli registry keygen                          # maintainer: make an ed25519 keypair
pontus-cli registry sign <file> --key <secret-hex>  # maintainer: sign a plugin (or index.json)
pontus-cli registry list    --registry <url|dir> --pubkey <hex>
pontus-cli registry install <name> --registry <url|dir> --pubkey <hex> [--dir plugins]
```

A registry is an `index.json` + plugin files (an HTTP(S) base URL or a local
directory). The index and each plugin are **ed25519-signed**; `list`/`install`
verify against your trusted `--pubkey` and refuse (writing nothing) anything that
doesn't verify. See [§7.4](#74-the-plugin-registry).

### 3.9 This machine — `netinfo`

```bash
pontus-cli netinfo        # your own interfaces (IP/MAC/netmask) and listening ports
```

---

## 4. The desktop GUI

Launch with `make gui` (builds, grants the capability, and points the GUI at the
privileged CLI so GUI-launched scans have raw-socket access). The GUI opens a store
(default `pontus.db`); the **asset inventory is the home screen**.

### Layout

- **Inventory table** — one row per asset: ID, anchor tier, identity, hostname,
  last IP, MAC, OS, services (latest open ports), status (up/down), observation
  count, tags, owner, last-seen. Filter box at the top searches every column (so
  you can filter by service, status, tag or owner too).
- **Saved views** (F-030) — a **View** control above the filter: pick a built-in
  smart filter (SSH, HTTP, HTTPS, RDP, SNMP, Linux, Windows) or one of your own.
  **Save view…** stores the current filter under a name; **Delete** removes it.
  Your views persist across sessions.
- **Detail pane** — the selected asset's identity, its MAC, a **Network** line
  (F-027 — ASN / owner / country / cloud, shown for enriched public-IP assets), an
  **Annotations** editor (tags/owner/note + Save — F-032), the full observation
  history (per scan: IP, up/down, OS, open ports), a **Risk timeline** chart (F-034
  — one bar per scan, coloured by triage band; hover for detail), and a **Deep
  inspection** panel showing the latest observation's TLS/web-tech findings.

### Menus

- **File** — *Open database…*, *Refresh*, ***Export latest scan…* (Ctrl+E)** →
  save dialog; the format follows the chosen file extension (HTML/JSON/SARIF/CSV),
  *Quit*.
- **Scan** — *New scan…*: a dialog with a mandatory **scope** field, targets,
  TCP/UDP ports, top-ports, detector, assess-vulns, deep-inspect, a **Plugins**
  directory, and live output. Scan profiles are saveable (persisted via QSettings).
  *Deep scan…* opens the same dialog in deep mode (F-038) — the full battery
  against one host. *Passive listen…* (F-047) and *Certificate-transparency
  discovery…* (F-043) are the passive discovery actions — they seed in-scope hosts
  as assets (from mDNS/SSDP announcements, or a domain's CT logs) and refresh the
  inventory when they finish.
- **Tools** — read-only network diagnostics that shell out to the CLI: *Traceroute…*
  (F-039 — per-hop RTTs + AS-path) and *DNS hygiene…* (F-041 — records, DNSSEC,
  AXFR & open-resolver checks). Each opens a small form with live output.
- **View**
  - *Command palette…* (Ctrl+Shift+P) — a keyboard-driven launcher: type to filter,
    Up/Down to move, Enter to run. Reaches every action, view and saved filter, plus
    a "Go to asset: …" jump — all without the mouse.
  - *Overview dashboard…* (Ctrl+B) — a breadth-first summary (total assets,
    up/down, new-since-baseline, most-exposed services, recent drift). Every figure
    is clickable and drills through to the matching filtered inventory view.
  - *Time-travel…* (Ctrl+M) — a timeline slider across the store's scans; scrub
    (or Play) to see the estate as observed at any past scan, with hosts new/changed
    since the previous scan colour-coded.
  - *Drift / diff…* — two scans (or baseline vs now) colour-coded.
  - *Service heatmap…* (Ctrl+H) — host × open-service grid; shared exposure forms
    vertical bands.
  - *Topology…* (Ctrl+T) — force-directed graph from traceroute hops.
  - *Risk / vulnerabilities…* (Ctrl+R) — hosts worst-first with a per-host CVE
    breakdown (band-coloured, KEV-badged); double-click a CVE to open it on NVD.
  - *Plugin findings…* (Ctrl+F) — a scan's findings, severity-coloured/sortable.
  - *Certificates…* — every captured TLS certificate, soonest expiry first, with a
    posture grade; rows amber under 30 days, red under 14 or expired.
  - *Availability & latency…* — each monitored host's uptime and RTT (min/mean/max),
    worst uptime first; down rows red, flapping (<90%) amber.
  - *Local network config…* (Ctrl+L) — this machine's interfaces and listening ports.
  - *Plugin registry…* — browse a signed registry and install plugins (§7.4).
  - *Theme* — **Dark**, **Light**, **System** (follows the OS light/dark
    preference) or **Cyber Orange** (a dark HUD/terminal look). Your choice is
    remembered between sessions.
  - *Density* — **Comfortable** or **Compact** table row heights. Remembered
    between sessions, as are the split position and inventory column widths.
- **Help** — *Manual* (F1) opens this manual, rendered as HTML, in your browser,
  and *About Pontus…* shows the version and a project link.

---

## 5. Continuous monitoring — the daemon

`pontus-daemon` runs scheduled rescans unattended and fires alerts on drift.

```bash
make daemon DCONFIG=examples/pontus-daemon.toml     # or: pontus-daemon --config <file>
pontus-daemon --config <file> --once                # run each job once and exit (cron / config check)
```

Each job shells out to the capability-granted CLI (the daemon holds no raw
privilege), so results land as ordinary observations feeding drift/baseline/risk.

### Config (TOML)

```toml
db = "pontus.db"
cli = "./target/release/pontus-cli"
run_at_start = true                 # produce a baseline immediately

[[job]]
name = "lan-hourly"
targets = "192.168.1.0/24"
interval = "1h"                     # 30s / 15m / 6h / 1d
scope = ["192.168.1.0/24"]
ports = "22,80,443"
top_ports = 100
assess_vulns = true
operator = "daemon"

# --- Alerting ---
[[alert]]
name = "ssh-opened"
on = "port_opened"                  # port_opened|port_closed|host_new|host_vanished|host_changed|address_moved
port = 22
channels = ["log", "slack"]

[channels.slack]
url = "https://hooks.slack.com/services/…"

[channels.email]
smtp_server = "smtp.example.com"
smtp_port = 587
from = "pontus@example.com"
to = ["admin@example.com"]
username = "pontus@example.com"
password = "…"
tls = "starttls"                    # starttls | tls | none

# --- Certificate-expiry monitoring (F-042) ---
# Requires a job with inspect = true to capture certificates.
[cert_expiry]
within = "30d"                      # alert when a cert expires within this window
channels = ["log", "slack"]

# --- Availability & latency monitoring (F-044) ---
# A lightweight probe on its own fast cadence, separate from the scan jobs.
[[monitor]]
name = "gateway"
targets = "192.168.1.1"
interval = "30s"                    # probe cadence
scope = ["192.168.1.1"]             # defaults to targets
count = 3                           # probes per run; sample is up if any answered
latency_ms = 100.0                  # alert when RTT crosses this (omit = down-only)
channels = ["log", "slack"]         # omit to record without alerting
```

Availability alerts fire **once** on the transition — when a host goes down (was
up) or its RTT first crosses `latency_ms` — never re-announcing while it stays
down or slow, scoped to the monitor's own targets. A monitor with no `channels`
records the time-series silently (view it with `pontus-cli availability` or the
desktop app).

Certificate-expiry alerts fire only when a certificate **newly** crosses the
`within` window (compared against the job's previous scan) — a still-expiring
certificate isn't re-announced every run — so, like drift alerts, each expiry is
reported once. Add `inspect = true` to a job so its scans capture certificates.

After each scan the daemon diffs it against the job's previous scan and delivers
matching alerts. Because a diff reports a change once, **an alert fires exactly
once per change**; the first scan of a range has no baseline, so it never alerts.
Channels: `log`, `desktop` (notify-send), `webhook`, `slack`, `discord`, `email`.
See [examples/pontus-daemon.toml](../examples/pontus-daemon.toml).

---

## 6. The REST API

`pontus-api` serves the core over HTTP (small, blocking; loopback by default).

```bash
make api BIND=127.0.0.1:8787        # or: pontus-api --db pontus.db --bind … --cli <path>
```

| Method & path | Does |
|---------------|------|
| `GET /health` | liveness + version |
| `GET /assets` | the inventory (JSON) |
| `GET /scans` | recent scans |
| `GET /scans/{id}/observations` | one scan's observations |
| `GET /scans/{id}/risk` | risk-ranked hosts |
| `GET /scans/{id}/findings` | plugin findings |
| `GET /scans/{id}/export?format=html\|json\|sarif\|csv` | a report |
| `POST /scans` | launch a scan (JSON body), returns the new scan |

`POST /scans` body: `{"targets":"…","scope":"…"|["…"],"ports":"…","assess_vulns":true, …}`
— it shells out to the capability-granted CLI, so the API holds no raw privilege.

**Authentication.** Binds loopback with no auth by default. Set
`PONTUS_API_TOKEN=<token>` and every request must carry
`Authorization: Bearer <token>` — **required before exposing the API beyond
loopback**, since it can launch scans.

```bash
curl -s http://127.0.0.1:8787/assets
curl -s -X POST http://127.0.0.1:8787/scans \
  -d '{"targets":"192.168.1.0/24","scope":"192.168.1.0/24","ports":"22,80,443"}'
```

---

## 7. Plugins

Plugins run against each scanned host and emit structured **findings**. Three
runtimes sit behind one API, tiered by trust:

- **Lua** (mlua) — lightweight, sandboxed built-ins (no filesystem/OS).
- **WASM** (wasmtime) — untrusted community plugins, fully sandboxed (no host
  imports at all; fuel-metered).
- **Python** (pyo3) — trusted, full-power; opt-in behind a `--features python` build.

### 7.1 Running plugins

```bash
pontus-cli scan … --plugins <dir>       # loads .lua / .wasm / .wat / .py by extension
pontus-cli findings                     # see what they recorded
```

In the GUI, set the **Plugins** field in the New-scan dialog. Bundled first-party
plugins live in [crates/pontus-plugins/plugins/](../crates/pontus-plugins/plugins/):
`cleartext-services`, `exposed-discovery`, `http-header-audit`, `snmp-info`,
`ssh-hostkey`, `smb-enum`, `unauth-services`, `smtp-open-relay`, `snmp-walk`,
`netbios-enum` (see that directory's README).

`unauth-services` and `smtp-open-relay` are the **exposure & misconfiguration
checks** (F-045): the first flags Redis, memcached, Elasticsearch and the Docker
Engine API answering **without authentication**, the second flags a mail server
that relays for an external domain (a non-disruptive test — it never sends a
message). `snmp-walk` and `netbios-enum` are the **deeper enumeration** plugins
(F-046): `snmp-walk` walks the SNMP system group a default community discloses
(needs `--udp-ports 161`), and `netbios-enum` lists a host's NetBIOS name table
(needs `--udp-ports 137`). Scan with `--plugins <dir>` and view results with
`pontus-cli findings` (or GUI Ctrl+F).

### 7.2 The contract

A plugin receives a **target** `{ ip, hostname, ports:[{port, proto, service,
version}] }` and returns a list of **findings** `{ title, severity, description,
metadata }`, where `severity ∈ info|low|medium|high|critical`. In Lua a plugin
defines `check(target)`; in Python a top-level `check(target)`; a WASM guest
exports `run` (see the crate docs).

```lua
-- flag Telnet
function check(target)
  local out = {}
  for _, p in ipairs(target.ports) do
    if p.proto == "tcp" and p.port == 23 then
      out[#out+1] = { title = "Telnet exposed", severity = "high",
                      description = "Cleartext; use SSH." }
    end
  end
  return out
end
```

### 7.3 Host capabilities (probing)

Deeper plugins probe services through **host-mediated, scope-enforced**
capabilities — never raw network access. In Lua these are on the `pontus` table:

- `pontus.http_get(url)` → `{status, headers, body}`
- `pontus.snmp_get(host, community, oid)` → value or nil
- `pontus.ssh_hostkey(host, port)` → list of `{algo, bits, fingerprint}`
- `pontus.smb_shares(host)` → list of `{kind, name, comment}`
- `pontus.tcp_probe(host, port, payload)` → the reply as a string, or nil if the
  port is shut (a generic scope-checked TCP send/recv for line-protocol checks)
- `pontus.smtp_relay_test(host, port)` → `{banner, relay_open, detail}` or nil
  (non-disruptive open-relay test — never sends message DATA)
- `pontus.snmp_walk(host, community, root_oid)` → list of `{oid, value}` (an SNMP
  v2c GetNext walk of the subtree under `root_oid`)
- `pontus.netbios_names(host)` → list of `{name, suffix, group, service}` (a
  host's NetBIOS name table via a node-status query)

Every call is refused if the destination falls outside the scan's scope.

### 7.4 The plugin registry

Install community plugins with signature verification (see [§3.8](#38-plugin-registry--registry)).
A maintainer runs `registry keygen`, signs each plugin and the `index.json` with
`registry sign`, and publishes them; users install with the trusted public key. In
the GUI: **View ▸ Plugin registry…** — enter the registry URL/dir and public key,
fetch the verified listing, and install. Anything that fails verification is
refused and nothing is written.

---

## 8. Responsible use

- **Scope is enforced, always.** Every scanning command refuses targets outside the
  authorised scope before sending a packet; there is no flag to disable it. This is
  a tool that can disrupt what it scans — scope it.
- **Credentialed scanning uses *your* credentials.** Pontus never guesses or cracks
  them.
- **Not an exploitation framework.** Pontus detects and triages; it does not
  weaponise.
- **No bundled Nmap.** The optional Nmap-backed detectors shell out to your own
  install; Nmap is never bundled.
- Only scan networks you are authorised to scan.

---

## 9. Troubleshooting

| Symptom | Fix |
|---------|-----|
| Scan finds nothing / "falls back to unprivileged probe" | The CLI lost `CAP_NET_RAW` (a rebuild drops it). Run `make cap`, or use `make gui`/`make scan` which re-apply it. |
| `--assess-vulns` finds no CVEs / KEV empty | Run `pontus-cli intel update` first; check network access to NVD. Under `sudo`, the cache is read from the invoking user's `~/.cache/pontus`. |
| Distro package versions don't match CVEs | Handled — versions are normalised (epoch/revision stripped). Assessment is bounded to common network-service products unless you pass `--assess-packages`. |
| `--format pdf` fails | Install `wkhtmltopdf` or a Chromium/Chrome browser, and pass `-o <file.pdf>`. |
| Python plugins skipped | They need a `--features python` build; and at runtime `libpython` must be on the loader path (`LD_LIBRARY_PATH` → the interpreter's lib dir). See BUILD.md. |
| `ssh-inventory --password` fails | Set `PONTUS_SSH_PASSWORD` in the environment and install `sshpass`. |
| API returns 401 | `PONTUS_API_TOKEN` is set — send `Authorization: Bearer <token>`. |
| Nmap XML import errors on the DOCTYPE | Supported — real `nmap -oX` output (with its `<!DOCTYPE>`) imports fine. |

---

## 10. Appendix: files and environment

### Environment variables

| Variable | Used by | Meaning |
|----------|---------|---------|
| `PONTUS_SSH_PASSWORD` | `ssh-inventory --password` | SSH password (kept off argv). |
| `PONTUS_API_TOKEN` | `pontus-api` | If set, a bearer token is required on every request. |
| `PONTUS_CLI` | GUI | Path to the privileged CLI the GUI shells out to for scans. |
| `PYO3_PYTHON` / `LD_LIBRARY_PATH` | Python plugins | Select / locate the Python interpreter at build/run time. |
| `PONTUS_GEOIP_DB` | `enrich --geo` | Path to a GeoIP2 city `.mmdb` for `mmdblookup` (city-level geo). |
| `XDG_CACHE_HOME` | `intel` | Overrides where the KEV/EPSS cache lives. |

### Key paths

- **Store:** `pontus.db` (override with `--db`). Alongside it SQLite may create
  `pontus.db-wal` / `pontus.db-shm`.
- **Intel cache:** `$XDG_CACHE_HOME/pontus` or `~/.cache/pontus`.
- **Bundled plugins:** `crates/pontus-plugins/plugins/`.
- **Example daemon config:** `examples/pontus-daemon.toml`.
- **GUI settings/profiles:** stored via `QSettings` (platform-native).

### The tools

| Binary | Role |
|--------|------|
| `pontus-cli` | The main driver — scanning, inventory, intel, export, import, registry. |
| `pontus-gui` | Qt6 desktop frontend over the FFI; scans shell out to `pontus-cli`. |
| `pontus-daemon` | Scheduled rescans + alert delivery. |
| `pontus-api` | REST API over the core. |

---

*See also: [README.md](../README.md) · [BUILD.md](../BUILD.md) ·
[ARCHITECTURE.md](ARCHITECTURE.md) · [VISION.md](VISION.md) · [ROADMAP.md](ROADMAP.md)*
