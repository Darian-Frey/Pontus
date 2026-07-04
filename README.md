> **Status:** Active
> **Provenance:** Shane Hartley (architect); Claude (document generation, primary auditor) — concept and document set, 2026-06-22
> **Last reviewed:** 2026-07-04
> **Why this status:** Phases 1–4 complete and Phase 5 (reporting & ecosystem) nearly done; the Rust workspace + Qt GUI build and run.

# Pontus

Pontus is a modern, GUI-native network scanner and asset-inventory platform — what Nmap would be if it were built today around a persistent asset model rather than point-in-time output. It owns its packet engine (Rust, async, raw sockets), treats every host as a durable entity tracked across scans, and layers actionable vulnerability intelligence (EPSS + CISA KEV, not just raw CVE dumps) on top. It is for network operators, security engineers and home-lab owners who need to know not just *what is on the network now* but *what changed* — with Zenmap effectively unmaintained, the GUI-native niche is open.

## Quick Start

```bash
git clone https://github.com/Darian-Frey/pontus
cd pontus

# Build the Rust workspace + the Qt GUI, then grant the raw-socket capability
# (one sudo prompt, only when missing).
make build
make cap

# Raw-socket scanning needs CAP_NET_RAW (granted above). Scope is mandatory —
# Pontus refuses to send packets outside the authorised range (F-007).
./target/release/pontus-cli scan 192.168.1.0/24 --scope 192.168.1.0/24
./target/release/pontus-cli assets      # the durable asset inventory

# …or drive it from the desktop app (GUI scans get raw privilege):
make gui
```

See the [Manual](docs/MANUAL.md) for the full CLI/GUI/daemon/API/plugin reference.

## Build requirements

- Rust (stable, 1.85+) and Cargo for `pontus-core`, `pontus-cli`, the FFI shim, the daemon and the REST API
- Qt 6.4+ and a C++20 toolchain (CMake) for the desktop GUI
- Linux first (raw sockets via `CAP_NET_RAW`); Windows is the remaining Phase 5 item (F-028)
- SQLite (bundled via `rusqlite`) — no external database server
- No bundled Nmap/GeoIP data; optional integrations shell out to the user's own tools (`nmap`, `dig`, `whois`, `ssh`, …) when present (D-006, C-001)

See [BUILD.md](BUILD.md) for detailed setup (toolchain, capabilities, GUI, troubleshooting).

## Project structure

```
pontus/
├── crates/
│   ├── pontus-core/      Rust scan engine, Detector trait, asset/observation model
│   ├── pontus-ffi/       C-ABI shim exposing pontus-core to the Qt GUI (D-001)
│   ├── pontus-cli/       Command-line front-end over pontus-core
│   ├── pontus-daemon/    Scheduled-rescan + alerting service (F-018/F-019)
│   ├── pontus-api/       REST API over pontus-core (tiny_http, F-024)
│   └── pontus-plugins/   Plugin host: pyo3 / mlua / wasmtime (D-003)
├── gui/                  Qt6 / C++20 desktop frontend
├── docs/                VISION, ARCHITECTURE, ROADMAP, MANUAL, BUGS, IMPROVEMENTS
├── examples/            Sample daemon config, corpora
├── Makefile             build / cap / gui / scan / daemon / api targets
└── Cargo.toml           Workspace manifest
```

## Documentation

- [Manual](docs/MANUAL.md) — the user manual: CLI, GUI, daemon, REST API and plugins, with a task-oriented command reference
- [Vision](docs/VISION.md) — the problem, the Nmap gap, differentiation, design principles, feature register (F-NNN) and load-bearing claims (C-NNN)
- [Architecture](docs/ARCHITECTURE.md) — three-tier structure, the asset/observation data model, invariants, and the decision register (D-NNN)
- [Roadmap](docs/ROADMAP.md) — five-phase plan, features mapped to phases
- [Bugs](docs/BUGS.md) — in-repo defect log with status and reproduction (BUG-NNN)
- [Improvements](docs/IMPROVEMENTS.md) — candidate refactors and code-quality changes (IMP-NNN)
- [Build](BUILD.md) — toolchain, build, capabilities, running, troubleshooting
- [Changelog](CHANGELOG.md) — version history (Keep a Changelog), referencing the registers
- [CLAUDE.md](CLAUDE.md) — handoff for AI-assisted sessions

## License

Undecided — candidate is dual **MIT / Apache-2.0** (the Rust-ecosystem standard). The choice is constrained by C-001 (Nmap's fingerprint data ships under the restrictive NPSL); Pontus stays clear of that entanglement by design (D-006), which keeps a permissive licence open. To be fixed before first public tag.
