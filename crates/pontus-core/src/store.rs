//! The SQLite asset/observation store (F-003, D-002, D-007).
//!
//! Two first-class tables — durable `assets` and append-only `observations` —
//! plus a `scans` table that doubles as the audit log (F-007). Append-only is not
//! merely a convention here: triggers reject any `UPDATE` or `DELETE` on
//! `observations`, so the invariant holds even against direct SQL.

use crate::error::Result;
use crate::identity;
use crate::model::{IdentitySignals, ObservationState};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::path::Path;

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS assets (
    id             INTEGER PRIMARY KEY,
    identity_kind  TEXT NOT NULL,          -- 'mac' | 'host_key' | 'hostname' | 'ip'
    identity_value TEXT NOT NULL,
    mac            TEXT,
    host_key       TEXT,
    hostname       TEXT,
    last_ip        TEXT,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL,
    UNIQUE (identity_kind, identity_value)
);

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    targets     TEXT NOT NULL,             -- requested target spec (audit)
    scope       TEXT NOT NULL,             -- declared scope (audit, F-007)
    operator    TEXT
);

-- Store-level settings (e.g. the designated baseline scan, F-014).
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    id          INTEGER PRIMARY KEY,
    asset_id    INTEGER NOT NULL REFERENCES assets(id),
    scan_id     INTEGER NOT NULL REFERENCES scans(id),
    observed_at TEXT NOT NULL,
    ip          TEXT NOT NULL,
    state       TEXT NOT NULL,             -- JSON ObservationState
    UNIQUE (asset_id, scan_id, observed_at)
);

CREATE INDEX IF NOT EXISTS idx_obs_asset ON observations(asset_id);
CREATE INDEX IF NOT EXISTS idx_obs_scan  ON observations(scan_id);

-- Observations are append-only (D-007): reject mutation at the storage layer.
CREATE TRIGGER IF NOT EXISTS observations_no_update
    BEFORE UPDATE ON observations
    BEGIN SELECT RAISE(ABORT, 'observations are append-only'); END;

CREATE TRIGGER IF NOT EXISTS observations_no_delete
    BEFORE DELETE ON observations
    BEGIN SELECT RAISE(ABORT, 'observations are append-only'); END;

-- Topology edges from traceroute (F-009): src is one hop before dst on a path.
CREATE TABLE IF NOT EXISTS edges (
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    src     TEXT NOT NULL,
    dst     TEXT NOT NULL,
    UNIQUE (scan_id, src, dst)
);

-- Vulnerabilities matched to a host's service in a scan (F-015): CVE plus the
-- three triage signals (CVSS, EPSS, KEV). Scored in the intel layer, not here.
CREATE TABLE IF NOT EXISTS vulns (
    scan_id  INTEGER NOT NULL REFERENCES scans(id),
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    port     INTEGER NOT NULL,
    cve_id   TEXT NOT NULL,
    cvss     REAL,
    epss     REAL,
    kev      INTEGER NOT NULL,
    version_matched INTEGER NOT NULL DEFAULT 1,
    UNIQUE (scan_id, asset_id, port, cve_id)
);

CREATE INDEX IF NOT EXISTS idx_vulns_scan ON vulns(scan_id);

-- Plugin findings for a host in a scan (F-020). Produced by the plugin host
-- (pontus-plugins) and persisted here; the store does not depend on the plugin
-- runtime — the CLI maps a plugin Finding onto these columns. metadata is a JSON
-- object of string keys/values.
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scans(id),
    asset_id    INTEGER NOT NULL REFERENCES assets(id),
    plugin      TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    metadata    TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);

-- Installed packages gathered by a credentialed (SSH) scan (F-022): inventory
-- depth for a host, keyed to the asset. One row per package per scan.
CREATE TABLE IF NOT EXISTS packages (
    scan_id  INTEGER NOT NULL REFERENCES scans(id),
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    name     TEXT NOT NULL,
    version  TEXT NOT NULL DEFAULT '',
    UNIQUE (scan_id, asset_id, name)
);

CREATE INDEX IF NOT EXISTS idx_packages_scan ON packages(scan_id);

-- Enrichment facts for an asset's public IP (F-027): ASN, network owner, country
-- and inferred cloud provider. One row per asset (the latest lookup).
CREATE TABLE IF NOT EXISTS enrichment (
    asset_id      INTEGER PRIMARY KEY REFERENCES assets(id),
    ip            TEXT NOT NULL,
    asn           INTEGER,
    asn_name      TEXT,
    country       TEXT,
    cloud         TEXT,
    whois_netname TEXT,
    whois_org     TEXT,
    whois_abuse   TEXT,
    geo_city      TEXT,
    geo_region    TEXT,
    geo_latlon    TEXT,
    updated_at    TEXT NOT NULL
);

-- Single-user annotations on a durable asset (F-032): free-text tags, a note and
-- an owner. Distinct from observations — these are the operator's own metadata,
-- not something a scan observed, so they live off the append-only path and survive
-- rescans/restarts. One row per asset (the latest edit).
CREATE TABLE IF NOT EXISTS annotations (
    asset_id   INTEGER PRIMARY KEY REFERENCES assets(id),
    tags       TEXT NOT NULL DEFAULT '',   -- comma-separated, normalised on write
    note       TEXT NOT NULL DEFAULT '',
    owner      TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

-- Availability & latency time-series (F-044): one row per probe of an asset. A
-- genuine append-only series (unlike enrichment/os_signals), feeding uptime and
-- RTT-trend views — deliberately off the observation path so a 30-second monitor
-- cadence doesn't flood the scan/observation history (the D-007 caution).
CREATE TABLE IF NOT EXISTS availability (
    id         INTEGER PRIMARY KEY,
    asset_id   INTEGER NOT NULL REFERENCES assets(id),
    checked_at TEXT NOT NULL,
    up         INTEGER NOT NULL,   -- 0/1
    rtt_ms     REAL                -- NULL when down (or up without a timing)
);
CREATE INDEX IF NOT EXISTS ix_availability_asset ON availability(asset_id, id);

-- OS signals per asset, one row per (asset, source), for reconciliation (F-040).
-- Derived current-best metadata like enrichment — the latest signal from each
-- source, off the append-only observation path (the per-scan os_guess still lives
-- on observations for history/time-travel). reconcile() merges these into one guess.
CREATE TABLE IF NOT EXISTS os_signals (
    asset_id   INTEGER NOT NULL REFERENCES assets(id),
    source     TEXT NOT NULL,             -- credentialed | snmp | smb | passive
    family     TEXT NOT NULL,
    detail     TEXT,
    confidence REAL NOT NULL,
    evidence   TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (asset_id, source)
);
"#;

/// A scan's audit record, for listing and diff headers.
#[derive(Debug, Clone, Serialize)]
pub struct ScanRef {
    pub id: i64,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub targets: String,
}

/// A directed topology edge: `from` is one hop before `to` on a traced path (F-009).
#[derive(Debug, Clone, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
}

/// A scored vulnerability within a host's risk view (F-015).
#[derive(Debug, Clone, Serialize)]
pub struct RankedVuln {
    pub cve_id: String,
    pub cvss: Option<f32>,
    pub epss: Option<f32>,
    pub kev: bool,
    pub band: String,
    pub score: f32,
    /// `false` for a product-wide (version-less) match — lower confidence (IMP-003).
    pub version_matched: bool,
}

/// One point in an asset's exposure/risk history — its state at a single scan
/// (F-034). `risk` is the same composite score the risk view uses (its worst
/// vulnerability at that scan, C-002); `band` is that vuln's triage band ("none"
/// when the asset had no vulns then).
#[derive(Debug, Clone, Serialize)]
pub struct RiskPoint {
    pub scan_id: i64,
    pub at: String,
    pub risk: f32,
    pub band: String,
    pub vuln_count: i64,
    pub open_ports: i64,
    pub up: bool,
}

/// A host ranked by vulnerability risk, with its vulnerabilities worst-first (F-015).
#[derive(Debug, Clone, Serialize)]
pub struct HostRisk {
    pub asset_id: i64,
    pub identity_kind: String,
    pub identity_value: String,
    pub ip: Option<String>,
    pub risk: f32,
    pub vulns: Vec<RankedVuln>,
}

/// A stored vulnerability joined to its asset identity, for the risk view (F-015).
#[derive(Debug, Clone, Serialize)]
pub struct AssetVuln {
    pub asset_id: i64,
    pub identity_kind: String,
    pub identity_value: String,
    pub ip: Option<String>,
    pub port: u16,
    pub cve_id: String,
    pub cvss: Option<f32>,
    pub epss: Option<f32>,
    pub kev: bool,
    pub version_matched: bool,
}

/// A plugin finding persisted against an asset (F-020). On read it carries the
/// asset's identity for display; on write `identity`/`ip` are ignored (the row is
/// keyed by `asset_id`). The store layer is independent of the plugin runtime —
/// the CLI maps a `pontus_plugins::Finding` onto this.
#[derive(Debug, Clone, Default, Serialize)]
pub struct StoredFinding {
    pub asset_id: i64,
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub ip: Option<String>,
    pub plugin: String,
    pub title: String,
    pub severity: String,
    pub description: String,
    pub metadata: std::collections::BTreeMap<String, String>,
}

/// An installed package gathered by a credentialed scan (F-022). On read it
/// carries the asset's identity for display; on write `identity`/`ip` are ignored.
#[derive(Debug, Clone, Default, Serialize)]
pub struct StoredPackage {
    pub asset_id: i64,
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub ip: Option<String>,
    pub name: String,
    pub version: String,
}

/// Enrichment facts for an asset's public IP (F-027).
#[derive(Debug, Clone, Default, Serialize)]
pub struct StoredEnrichment {
    pub asset_id: i64,
    pub ip: String,
    pub asn: Option<u32>,
    pub asn_name: Option<String>,
    pub country: Option<String>,
    pub cloud: Option<String>,
    /// WHOIS ownership (F-027 WHOIS), each present only if `enrich --whois` ran.
    #[serde(default)]
    pub whois_netname: Option<String>,
    #[serde(default)]
    pub whois_org: Option<String>,
    #[serde(default)]
    pub whois_abuse: Option<String>,
    /// City-level geolocation (F-027 geo), present only if `enrich --geo` ran.
    #[serde(default)]
    pub geo_city: Option<String>,
    #[serde(default)]
    pub geo_region: Option<String>,
    #[serde(default)]
    pub geo_latlon: Option<String>,
    pub updated_at: String,
}

/// A single-user annotation on an asset (F-032): tags, a free-text note and an
/// owner. `tags` is the split, trimmed, non-empty set (the store keeps them
/// comma-separated on disk).
#[derive(Debug, Clone, Default, Serialize)]
pub struct StoredAnnotation {
    pub asset_id: i64,
    pub tags: Vec<String>,
    pub note: String,
    pub owner: String,
    pub updated_at: String,
}

/// One observation in an asset's history, for the GUI detail pane.
#[derive(Debug, Clone, Serialize)]
pub struct AssetObservation {
    pub scan_id: i64,
    pub observed_at: String,
    pub ip: String,
    pub state: ObservationState,
}

/// One host's observation within a scan, joined to its asset identity. The unit a
/// diff compares (F-014).
#[derive(Debug, Clone, Serialize)]
pub struct HostObservation {
    pub asset_id: i64,
    pub identity_kind: String,
    pub identity_value: String,
    pub ip: String,
    pub state: ObservationState,
}

/// A row of the asset table, flattened for display (the CLI `assets` command and
/// the GUI inventory).
#[derive(Debug, Clone, Serialize)]
pub struct AssetSummary {
    pub id: i64,
    pub identity_kind: String,
    pub identity_value: String,
    pub hostname: Option<String>,
    pub last_ip: Option<String>,
    pub last_seen: String,
    pub observations: i64,
    /// Most recent observation's OS guess, if any (F-013, surfaced in the GUI).
    pub os: Option<String>,
    /// The asset's MAC, if one has ever been learned (None for IP-only hosts).
    pub mac: Option<String>,
    /// Operator-set tags (F-032), empty if none — carried on the summary so the
    /// inventory can display and filter on them without a second query.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Operator-set owner (F-032), if any.
    pub owner: Option<String>,
    /// Operator-set free-text note (F-032), if any.
    pub note: Option<String>,
    /// The latest observation's open ports rendered as `proto/port[ service]`
    /// tokens (F-029/F-030) — shown as a Services column and matched by the
    /// inventory filter / saved views. Empty if the host has no recorded ports.
    #[serde(default)]
    pub services: Vec<String>,
    /// Whether the asset was up in its latest observation (F-031); false if it has
    /// no observations.
    #[serde(default)]
    pub up: bool,
}

/// One TLS certificate in the estate-wide inventory (F-042): the latest
/// observation's cert on an asset's port, with a posture grade, for the
/// expiry-sorted certificate dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct CertRecord {
    pub asset_id: i64,
    pub identity: String,
    pub ip: Option<String>,
    pub port: u16,
    pub subject: Option<String>,
    /// Certificate expiry as a Unix timestamp, if captured (a TLS 1.3-only server
    /// encrypts its cert, so this can be absent).
    pub not_after: Option<i64>,
    pub self_signed: bool,
    pub protocols: Vec<String>,
    pub weak_ciphers: Vec<String>,
    pub findings: Vec<String>,
    /// SSL-Labs-style posture grade (A–F).
    pub grade: String,
}

/// One point in an asset's availability time-series (F-044).
#[derive(Debug, Clone, Serialize)]
pub struct AvailPoint {
    pub checked_at: String,
    pub up: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
}

/// An asset's availability at a glance (F-044): its latest status plus uptime/RTT
/// statistics over the recent window — the estate availability view.
#[derive(Debug, Clone, Serialize)]
pub struct AvailAssetSummary {
    pub asset_id: i64,
    pub identity: String,
    pub ip: Option<String>,
    /// Whether the most recent probe found the host up.
    pub up: bool,
    pub last_checked: String,
    pub samples: usize,
    pub uptime: f64,
    pub rtt_min: Option<f64>,
    pub rtt_mean: Option<f64>,
    pub rtt_max: Option<f64>,
}

/// A service and how many assets currently expose it (F-031 dashboard).
#[derive(Debug, Clone, Serialize)]
pub struct ServiceExposure {
    /// The `proto/port[ service]` token, matching the inventory Services column so
    /// clicking it drills straight through to the filtered inventory.
    pub service: String,
    pub hosts: i64,
}

/// A compact summary of the drift between the two most recent scans (F-031).
#[derive(Debug, Clone, Serialize)]
pub struct DriftSummary {
    pub from_scan: i64,
    pub to_scan: i64,
    pub hosts_new: i64,
    pub hosts_vanished: i64,
    pub hosts_changed: i64,
    pub ports_opened: i64,
    pub ports_closed: i64,
}

/// A breadth-first summary of the whole estate for the overview dashboard (F-031),
/// computed from each asset's latest observation. Every headline figure maps to an
/// inventory filter so the GUI can drill through to it.
#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub total_assets: i64,
    pub up: i64,
    pub down: i64,
    /// Assets first seen after the designated baseline scan, or `None` if no
    /// baseline is set (F-014/F-031).
    pub new_since_baseline: Option<i64>,
    /// Most-exposed services, most-shared first (up to 10).
    pub top_services: Vec<ServiceExposure>,
    /// Drift between the two most recent scans, or `None` if there are fewer than two.
    pub drift: Option<DriftSummary>,
}

/// Split a comma-separated tag string into trimmed, non-empty tags (F-032).
fn split_tags(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|t| !t.is_empty()).map(str::to_string).collect()
}

/// Normalise a tag list: trim each, drop empties, de-duplicate case-insensitively
/// (keeping first occurrence), preserving order (F-032).
fn normalise_tags(tags: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    tags.iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .filter(|t| seen.insert(t.to_lowercase()))
        .map(str::to_string)
        .collect()
}

/// Render an observation state's open ports as `proto/port[ service]` tokens for
/// the inventory Services column and its filter (F-029/F-030).
fn render_service_tokens(state: &crate::ObservationState) -> Vec<String> {
    state
        .open_ports
        .iter()
        .map(|p| match &p.service {
            Some(svc) if !svc.is_empty() => format!("{}/{} {}", p.proto, p.port, svc),
            _ => format!("{}/{}", p.proto, p.port),
        })
        .collect()
}

/// Handle to the Pontus store.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Open (creating if absent) a store at `path` and apply the schema.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode = WAL;")?;
        Self::from_conn(conn)
    }

    /// An ephemeral in-memory store — used by the test suite.
    pub fn open_in_memory() -> Result<Self> {
        Self::from_conn(Connection::open_in_memory()?)
    }

    fn from_conn(conn: Connection) -> Result<Self> {
        conn.execute_batch(SCHEMA)?;
        // Idempotent migration: add columns introduced after a store may have been
        // created. SQLite has no ADD COLUMN IF NOT EXISTS, so a duplicate-column
        // error just means it is already present (IMP-003).
        let _ = conn.execute("ALTER TABLE vulns ADD COLUMN version_matched INTEGER NOT NULL DEFAULT 1", []);
        // WHOIS ownership columns on enrichment (F-027 WHOIS).
        let _ = conn.execute("ALTER TABLE enrichment ADD COLUMN whois_netname TEXT", []);
        let _ = conn.execute("ALTER TABLE enrichment ADD COLUMN whois_org TEXT", []);
        let _ = conn.execute("ALTER TABLE enrichment ADD COLUMN whois_abuse TEXT", []);
        // City-level geolocation columns on enrichment (F-027 geo).
        let _ = conn.execute("ALTER TABLE enrichment ADD COLUMN geo_city TEXT", []);
        let _ = conn.execute("ALTER TABLE enrichment ADD COLUMN geo_region TEXT", []);
        let _ = conn.execute("ALTER TABLE enrichment ADD COLUMN geo_latlon TEXT", []);
        Ok(Self { conn })
    }

    /// Open a scan and write its audit record (targets, scope, operator, time).
    /// Returns the scan id that subsequent observations are tagged with.
    pub fn begin_scan(&self, targets: &str, scope: &str, operator: Option<&str>) -> Result<i64> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO scans (started_at, targets, scope, operator) VALUES (?1, ?2, ?3, ?4)",
            params![now, targets, scope, operator],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Stamp a scan as finished.
    pub fn finish_scan(&self, scan_id: i64) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE scans SET finished_at = ?1 WHERE id = ?2",
            params![now, scan_id],
        )?;
        Ok(())
    }

    /// Resolve `sig` to an asset and append one observation against it for `scan_id`.
    /// Returns the resolved asset id. This is the single write path a scan uses; it
    /// never mutates a prior observation (D-007).
    pub fn record(&self, sig: &IdentitySignals, scan_id: i64, state: &ObservationState) -> Result<i64> {
        let now = Utc::now().to_rfc3339();
        let asset_id = identity::resolve(&self.conn, sig, &now)?;
        let ip = sig.ip.map(|i| i.to_string()).unwrap_or_default();
        let json = serde_json::to_string(state)?;
        self.conn.execute(
            "INSERT INTO observations (asset_id, scan_id, observed_at, ip, state)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![asset_id, scan_id, now, ip, json],
        )?;
        Ok(asset_id)
    }

    /// Seed a durable asset from identity signals without recording an observation
    /// (F-043). Used by certificate-transparency discovery to add a known hostname
    /// to the inventory as a name to scan later — it resolves (or creates) the
    /// asset via the identity hierarchy (C-003) and returns its id, but writes no
    /// scan/observation, so a seeded asset stays observation-free until first
    /// scanned. Returns whether a new asset was created.
    pub fn seed_asset(&self, sig: &IdentitySignals) -> Result<(i64, bool)> {
        let now = Utc::now().to_rfc3339();
        let before = self.asset_count()?;
        let asset_id = identity::resolve(&self.conn, sig, &now)?;
        let created = self.asset_count()? > before;
        Ok((asset_id, created))
    }

    pub fn asset_count(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM assets", [], |r| r.get(0))?)
    }

    pub fn observation_count(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT COUNT(*) FROM observations", [], |r| r.get(0))?)
    }

    /// All assets with their observation counts, newest sighting first.
    pub fn list_assets(&self) -> Result<Vec<AssetSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.identity_kind, a.identity_value, a.hostname, a.last_ip, a.last_seen,
                    (SELECT COUNT(*) FROM observations o WHERE o.asset_id = a.id),
                    (SELECT json_extract(o.state, '$.os_guess') FROM observations o
                     WHERE o.asset_id = a.id ORDER BY o.observed_at DESC, o.id DESC LIMIT 1),
                    a.mac, n.tags, n.owner, n.note,
                    (SELECT o.state FROM observations o
                     WHERE o.asset_id = a.id ORDER BY o.observed_at DESC, o.id DESC LIMIT 1)
             FROM assets a
             LEFT JOIN annotations n ON n.asset_id = a.id
             ORDER BY a.last_seen DESC, a.id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let tags: Option<String> = r.get(9)?;
            let owner: Option<String> = r.get(10)?;
            let note: Option<String> = r.get(11)?;
            let latest_state: Option<String> = r.get(12)?;
            let latest = latest_state
                .as_deref()
                .and_then(|s| serde_json::from_str::<crate::ObservationState>(s).ok());
            Ok(AssetSummary {
                id: r.get(0)?,
                identity_kind: r.get(1)?,
                identity_value: r.get(2)?,
                hostname: r.get(3)?,
                last_ip: r.get(4)?,
                last_seen: r.get(5)?,
                observations: r.get(6)?,
                os: r.get(7)?,
                mac: r.get(8)?,
                tags: split_tags(tags.as_deref().unwrap_or("")),
                owner: owner.filter(|s| !s.is_empty()),
                note: note.filter(|s| !s.is_empty()),
                services: latest.as_ref().map(render_service_tokens).unwrap_or_default(),
                up: latest.as_ref().is_some_and(|s| s.up),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// The most recent scans, newest first (for picking the two to diff).
    pub fn recent_scans(&self, limit: i64) -> Result<Vec<ScanRef>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, started_at, finished_at, targets FROM scans ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |r| {
            Ok(ScanRef {
                id: r.get(0)?,
                started_at: r.get(1)?,
                finished_at: r.get(2)?,
                targets: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// A single scan's audit record, if it exists.
    pub fn scan(&self, id: i64) -> Result<Option<ScanRef>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, started_at, finished_at, targets FROM scans WHERE id = ?1",
                [id],
                |r| {
                    Ok(ScanRef {
                        id: r.get(0)?,
                        started_at: r.get(1)?,
                        finished_at: r.get(2)?,
                        targets: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// Record a topology edge for a scan (idempotent per scan, F-009).
    pub fn record_edge(&self, scan_id: i64, from: &str, to: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO edges (scan_id, src, dst) VALUES (?1, ?2, ?3)",
            params![scan_id, from, to],
        )?;
        Ok(())
    }

    /// Record a vulnerability matched to a host's service in a scan (F-015).
    pub fn record_vuln(
        &self,
        scan_id: i64,
        asset_id: i64,
        port: u16,
        vuln: &crate::intel::Vuln,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO vulns
                (scan_id, asset_id, port, cve_id, cvss, epss, kev, version_matched)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                scan_id,
                asset_id,
                port,
                vuln.cve_id,
                vuln.cvss,
                vuln.epss,
                vuln.kev as i64,
                vuln.version_matched as i64
            ],
        )?;
        Ok(())
    }

    /// All vulnerabilities recorded by a scan, joined to their asset identity.
    pub fn vulns_for_scan(&self, scan_id: i64) -> Result<Vec<AssetVuln>> {
        let mut stmt = self.conn.prepare(
            "SELECT v.asset_id, a.identity_kind, a.identity_value, a.last_ip,
                    v.port, v.cve_id, v.cvss, v.epss, v.kev, v.version_matched
             FROM vulns v JOIN assets a ON a.id = v.asset_id
             WHERE v.scan_id = ?1",
        )?;
        let rows = stmt.query_map([scan_id], |r| {
            Ok(AssetVuln {
                asset_id: r.get(0)?,
                identity_kind: r.get(1)?,
                identity_value: r.get(2)?,
                ip: r.get(3)?,
                port: r.get(4)?,
                cve_id: r.get(5)?,
                cvss: r.get(6)?,
                epss: r.get(7)?,
                kev: r.get::<_, i64>(8)? != 0,
                version_matched: r.get::<_, i64>(9)? != 0,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Record a plugin finding for a host in a scan (F-020). `metadata` is stored
    /// as a JSON object. The store deliberately knows nothing about the plugin
    /// runtime — the caller maps a plugin `Finding` onto these fields.
    pub fn record_finding(&self, scan_id: i64, finding: &StoredFinding) -> Result<()> {
        let metadata = serde_json::to_string(&finding.metadata).unwrap_or_else(|_| "{}".to_string());
        self.conn.execute(
            "INSERT INTO findings
                (scan_id, asset_id, plugin, title, severity, description, metadata)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                scan_id,
                finding.asset_id,
                finding.plugin,
                finding.title,
                finding.severity,
                finding.description,
                metadata,
            ],
        )?;
        Ok(())
    }

    /// All plugin findings recorded by a scan, joined to their asset identity.
    pub fn findings_for_scan(&self, scan_id: i64) -> Result<Vec<StoredFinding>> {
        let mut stmt = self.conn.prepare(
            "SELECT f.asset_id, a.identity_value, a.last_ip,
                    f.plugin, f.title, f.severity, f.description, f.metadata
             FROM findings f JOIN assets a ON a.id = f.asset_id
             WHERE f.scan_id = ?1
             ORDER BY f.plugin, f.id",
        )?;
        let rows = stmt.query_map([scan_id], |r| {
            let metadata: String = r.get(7)?;
            Ok(StoredFinding {
                asset_id: r.get(0)?,
                identity: r.get(1)?,
                ip: r.get(2)?,
                plugin: r.get(3)?,
                title: r.get(4)?,
                severity: r.get(5)?,
                description: r.get(6)?,
                metadata: serde_json::from_str(&metadata).unwrap_or_default(),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Record an installed package gathered by a credentialed scan (F-022).
    /// Idempotent on `(scan, asset, name)`.
    pub fn record_package(&self, scan_id: i64, asset_id: i64, name: &str, version: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO packages (scan_id, asset_id, name, version)
             VALUES (?1, ?2, ?3, ?4)",
            params![scan_id, asset_id, name, version],
        )?;
        Ok(())
    }

    /// All packages recorded by a scan, joined to their asset identity.
    pub fn packages_for_scan(&self, scan_id: i64) -> Result<Vec<StoredPackage>> {
        let mut stmt = self.conn.prepare(
            "SELECT p.asset_id, a.identity_value, a.last_ip, p.name, p.version
             FROM packages p JOIN assets a ON a.id = p.asset_id
             WHERE p.scan_id = ?1
             ORDER BY a.id, p.name",
        )?;
        let rows = stmt.query_map([scan_id], |r| {
            Ok(StoredPackage {
                asset_id: r.get(0)?,
                identity: r.get(1)?,
                ip: r.get(2)?,
                name: r.get(3)?,
                version: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Record (or replace) enrichment facts for an asset's IP (F-027).
    pub fn record_enrichment(&self, asset_id: i64, ip: &str, e: &crate::enrich::Enrichment) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT OR REPLACE INTO enrichment
                (asset_id, ip, asn, asn_name, country, cloud, whois_netname, whois_org, whois_abuse,
                 geo_city, geo_region, geo_latlon, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![asset_id, ip, e.asn, e.asn_name, e.country, e.cloud,
                    e.whois_netname, e.whois_org, e.whois_abuse,
                    e.geo_city, e.geo_region, e.geo_latlon, now],
        )?;
        Ok(())
    }

    /// Enrichment for an asset, if any has been recorded.
    pub fn enrichment_for_asset(&self, asset_id: i64) -> Result<Option<StoredEnrichment>> {
        Ok(self
            .conn
            .query_row(
                "SELECT asset_id, ip, asn, asn_name, country, cloud,
                        whois_netname, whois_org, whois_abuse,
                        geo_city, geo_region, geo_latlon, updated_at
                 FROM enrichment WHERE asset_id = ?1",
                params![asset_id],
                |r| {
                    Ok(StoredEnrichment {
                        asset_id: r.get(0)?,
                        ip: r.get(1)?,
                        asn: r.get(2)?,
                        asn_name: r.get(3)?,
                        country: r.get(4)?,
                        cloud: r.get(5)?,
                        whois_netname: r.get(6)?,
                        whois_org: r.get(7)?,
                        whois_abuse: r.get(8)?,
                        geo_city: r.get(9)?,
                        geo_region: r.get(10)?,
                        geo_latlon: r.get(11)?,
                        updated_at: r.get(12)?,
                    })
                },
            )
            .optional()?)
    }

    /// Record (or replace) one source's OS signal for an asset (F-040). One row per
    /// (asset, source) — the latest signal from that source refines the earlier one.
    pub fn record_os_signal(&self, asset_id: i64, s: &crate::osrecon::OsSignal) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT OR REPLACE INTO os_signals
                (asset_id, source, family, detail, confidence, evidence, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![asset_id, s.source.as_str(), s.family, s.detail, s.confidence, s.evidence, now],
        )?;
        Ok(())
    }

    /// Every OS signal recorded for an asset (F-040), for reconciliation.
    pub fn os_signals_for_asset(&self, asset_id: i64) -> Result<Vec<crate::osrecon::OsSignal>> {
        let mut stmt = self.conn.prepare(
            "SELECT source, family, detail, confidence, evidence
             FROM os_signals WHERE asset_id = ?1",
        )?;
        let rows = stmt.query_map(params![asset_id], |r| {
            Ok(crate::osrecon::OsSignal {
                source: crate::osrecon::OsSource::from_key(&r.get::<_, String>(0)?),
                family: r.get(1)?,
                detail: r.get(2)?,
                confidence: r.get(3)?,
                evidence: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// The reconciled OS for an asset (F-040): merge its stored signals into one
    /// best guess with a confidence and an evidence trail. `None` when no signals.
    pub fn reconciled_os(&self, asset_id: i64) -> Result<Option<crate::osrecon::ReconciledOs>> {
        Ok(crate::osrecon::reconcile(&self.os_signals_for_asset(asset_id)?))
    }

    /// Set (or replace) an asset's annotation (F-032): tags, note and owner. Tags
    /// are normalised — trimmed, de-duplicated, empties dropped — and stored
    /// comma-separated. Writing all-empty values clears the annotation row.
    pub fn set_annotation(&self, asset_id: i64, tags: &[String], note: &str, owner: &str) -> Result<()> {
        let normalised = normalise_tags(tags);
        let note = note.trim();
        let owner = owner.trim();
        if normalised.is_empty() && note.is_empty() && owner.is_empty() {
            self.conn
                .execute("DELETE FROM annotations WHERE asset_id = ?1", params![asset_id])?;
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT OR REPLACE INTO annotations (asset_id, tags, note, owner, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![asset_id, normalised.join(","), note, owner, now],
        )?;
        Ok(())
    }

    /// An asset's annotation, if one has been set (F-032).
    pub fn annotation_for_asset(&self, asset_id: i64) -> Result<Option<StoredAnnotation>> {
        Ok(self
            .conn
            .query_row(
                "SELECT asset_id, tags, note, owner, updated_at FROM annotations WHERE asset_id = ?1",
                params![asset_id],
                |r| {
                    let tags: String = r.get(1)?;
                    Ok(StoredAnnotation {
                        asset_id: r.get(0)?,
                        tags: split_tags(&tags),
                        note: r.get(2)?,
                        owner: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    /// A breadth-first summary of the estate for the overview dashboard (F-031):
    /// asset counts, up/down, new-since-baseline, the most-exposed services, and
    /// the drift between the two most recent scans. Built from the same
    /// `list_assets` projection the inventory reads, so the figures agree with it.
    pub fn overview(&self) -> Result<Overview> {
        let assets = self.list_assets()?;
        let total_assets = assets.len() as i64;
        let up = assets.iter().filter(|a| a.up).count() as i64;

        // Most-exposed services: count distinct assets per service token.
        let mut counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        for a in &assets {
            for svc in &a.services {
                *counts.entry(svc.clone()).or_insert(0) += 1;
            }
        }
        let mut top_services: Vec<ServiceExposure> =
            counts.into_iter().map(|(service, hosts)| ServiceExposure { service, hosts }).collect();
        // Most-shared first; ties broken alphabetically for a stable ordering.
        top_services.sort_by(|a, b| b.hosts.cmp(&a.hosts).then_with(|| a.service.cmp(&b.service)));
        top_services.truncate(10);

        // New since baseline: assets first seen after the baseline scan started.
        let new_since_baseline = match self.baseline()? {
            Some(bid) => {
                // Count assets first seen *after* the baseline scan finished, so
                // hosts already present in the baseline don't count as new.
                let cutoff: Option<String> = self
                    .conn
                    .query_row(
                        "SELECT COALESCE(finished_at, started_at) FROM scans WHERE id = ?1",
                        params![bid],
                        |r| r.get(0),
                    )
                    .optional()?;
                match cutoff {
                    Some(ts) => Some(self.conn.query_row(
                        "SELECT COUNT(*) FROM assets WHERE first_seen > ?1",
                        params![ts],
                        |r| r.get(0),
                    )?),
                    None => None,
                }
            }
            None => None,
        };

        // Recent drift: diff the two most recent scans, if there are two.
        let recent = self.recent_scans(2)?;
        let drift = if recent.len() == 2 {
            let to = recent[0].id;
            let from = recent[1].id;
            let diffs = crate::diff_observations(
                &self.observations_for_scan(from)?,
                &self.observations_for_scan(to)?,
            );
            let mut d = DriftSummary {
                from_scan: from,
                to_scan: to,
                hosts_new: 0,
                hosts_vanished: 0,
                hosts_changed: 0,
                ports_opened: 0,
                ports_closed: 0,
            };
            for hd in &diffs {
                match hd.status {
                    crate::HostStatus::New => d.hosts_new += 1,
                    crate::HostStatus::Vanished => d.hosts_vanished += 1,
                    crate::HostStatus::Changed => d.hosts_changed += 1,
                    crate::HostStatus::Unchanged => {}
                }
                d.ports_opened += hd.opened.len() as i64;
                d.ports_closed += hd.closed.len() as i64;
            }
            Some(d)
        } else {
            None
        };

        Ok(Overview { total_assets, up, down: total_assets - up, new_since_baseline, top_services, drift })
    }

    /// The estate-wide TLS certificate inventory (F-042): every certificate seen on
    /// an asset's latest observation (from `scan --inspect`, F-016), sorted by
    /// expiry (soonest first; unknown expiry last), each with a posture grade.
    pub fn certificates(&self) -> Result<Vec<CertRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.identity_value, a.last_ip,
                    (SELECT o.state FROM observations o WHERE o.asset_id = a.id
                     ORDER BY o.observed_at DESC, o.id DESC LIMIT 1)
             FROM assets a",
        )?;
        let rows: Vec<(i64, String, Option<String>, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut certs = Vec::new();
        for (id, identity, ip, state_json) in rows {
            let Some(state) = state_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<crate::ObservationState>(s).ok())
            else {
                continue;
            };
            for p in &state.open_ports {
                if let Some(tls) = &p.tls {
                    certs.push(CertRecord {
                        asset_id: id,
                        identity: identity.clone(),
                        ip: ip.clone(),
                        port: p.port,
                        subject: tls.cert_subject.clone(),
                        not_after: tls.cert_not_after,
                        self_signed: tls.self_signed,
                        protocols: tls.protocols.clone(),
                        weak_ciphers: tls.weak_ciphers.clone(),
                        findings: tls.findings.clone(),
                        grade: tls.grade(),
                    });
                }
            }
        }
        // Soonest expiry first; certs with no captured expiry sort last.
        certs.sort_by(|a, b| match (a.not_after, b.not_after) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });
        Ok(certs)
    }

    /// Record one availability probe against the resolved asset (F-044). Resolves
    /// (or creates) the asset from `sig` without writing an observation, then
    /// appends a sample. Returns the asset id.
    pub fn record_availability(&self, sig: &IdentitySignals, sample: &crate::avail::Sample) -> Result<i64> {
        let now = Utc::now().to_rfc3339();
        let asset_id = identity::resolve(&self.conn, sig, &now)?;
        self.conn.execute(
            "INSERT INTO availability (asset_id, checked_at, up, rtt_ms) VALUES (?1, ?2, ?3, ?4)",
            params![asset_id, now, sample.up as i64, sample.rtt_ms],
        )?;
        Ok(asset_id)
    }

    /// An asset's most recent availability samples, newest first, up to `limit`.
    pub fn recent_availability(&self, asset_id: i64, limit: i64) -> Result<Vec<crate::avail::Sample>> {
        let mut stmt = self.conn.prepare(
            "SELECT up, rtt_ms FROM availability WHERE asset_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![asset_id, limit], |r| {
            Ok(crate::avail::Sample { up: r.get::<_, i64>(0)? != 0, rtt_ms: r.get(1)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// An asset's availability history (oldest → newest) with timestamps, up to
    /// `limit` most-recent points, for the latency-trend view (F-044).
    pub fn availability_history(&self, asset_id: i64, limit: i64) -> Result<Vec<AvailPoint>> {
        let mut stmt = self.conn.prepare(
            "SELECT checked_at, up, rtt_ms FROM
                (SELECT id, checked_at, up, rtt_ms FROM availability
                 WHERE asset_id = ?1 ORDER BY id DESC LIMIT ?2)
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![asset_id, limit], |r| {
            Ok(AvailPoint { checked_at: r.get(0)?, up: r.get::<_, i64>(1)? != 0, rtt_ms: r.get(2)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Estate availability summary (F-044): every asset that has been probed, with
    /// its latest status and uptime/RTT statistics over its recent `window`
    /// samples. Down-then-slowest first is left to the caller; rows come
    /// worst-uptime first so a flapping host surfaces at the top.
    pub fn availability_summary(&self, window: i64) -> Result<Vec<AvailAssetSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT a.id, a.identity_value, a.last_ip
             FROM assets a JOIN availability v ON v.asset_id = a.id",
        )?;
        let assets: Vec<(i64, String, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut out = Vec::new();
        for (id, identity, ip) in assets {
            // Newest-first window for the stats; the first row is the latest probe.
            let mut stmt = self.conn.prepare(
                "SELECT checked_at, up, rtt_ms FROM availability
                 WHERE asset_id = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows: Vec<(String, bool, Option<f64>)> = stmt
                .query_map(params![id, window], |r| {
                    Ok((r.get(0)?, r.get::<_, i64>(1)? != 0, r.get(2)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let Some((last_checked, latest_up, _)) = rows.first().cloned() else { continue };
            let samples: Vec<crate::avail::Sample> = rows
                .iter()
                .map(|(_, up, rtt)| crate::avail::Sample { up: *up, rtt_ms: *rtt })
                .collect();
            let s = crate::avail::stats(&samples);
            out.push(AvailAssetSummary {
                asset_id: id,
                identity,
                ip,
                up: latest_up,
                last_checked,
                samples: s.samples,
                uptime: s.uptime,
                rtt_min: s.rtt_min,
                rtt_mean: s.rtt_mean,
                rtt_max: s.rtt_max,
            });
        }
        // Worst uptime first; ties by slowest mean RTT so a laggy host bubbles up.
        out.sort_by(|a, b| {
            a.uptime
                .partial_cmp(&b.uptime)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(b.rtt_mean.unwrap_or(0.0).total_cmp(&a.rtt_mean.unwrap_or(0.0)))
        });
        Ok(out)
    }

    /// Hosts ranked by the C-002 exploitation-weighted risk model (F-015).
    ///
    /// Each host's vulnerabilities are scored ([`crate::intel::risk_score`]) and
    /// sorted worst-first; the host's own risk is its worst vulnerability, and the
    /// hosts are returned worst-first. This is the single scoring path shared by
    /// the CLI `risk` command and the FFI/GUI risk view.
    pub fn risk_ranked(&self, scan_id: i64) -> Result<Vec<HostRisk>> {
        use crate::intel::{Vuln, band, risk_score};
        let mut by_asset: std::collections::HashMap<i64, HostRisk> = std::collections::HashMap::new();
        for av in self.vulns_for_scan(scan_id)? {
            let v = Vuln {
                cve_id: av.cve_id.clone(),
                cvss: av.cvss,
                epss: av.epss,
                kev: av.kev,
                version_matched: av.version_matched,
            };
            let ranked = RankedVuln {
                band: band(&v).as_str().to_string(),
                score: risk_score(&v),
                cve_id: av.cve_id,
                cvss: av.cvss,
                epss: av.epss,
                kev: av.kev,
                version_matched: av.version_matched,
            };
            by_asset
                .entry(av.asset_id)
                .or_insert_with(|| HostRisk {
                    asset_id: av.asset_id,
                    identity_kind: av.identity_kind,
                    identity_value: av.identity_value,
                    ip: av.ip,
                    risk: 0.0,
                    vulns: Vec::new(),
                })
                .vulns
                .push(ranked);
        }
        let mut hosts: Vec<HostRisk> = by_asset
            .into_values()
            .map(|mut h| {
                // The same CVE can be recorded on several ports (e.g. a web server
                // on 80 and 443); the triage view is CVE-centric, so collapse to
                // one entry per CVE — you fix the CVE once, not per port.
                let mut seen = std::collections::HashSet::new();
                h.vulns.retain(|v| seen.insert(v.cve_id.clone()));
                h.vulns.sort_by(|a, b| b.score.total_cmp(&a.score));
                h.risk = h.vulns.first().map_or(0.0, |v| v.score);
                h
            })
            .collect();
        hosts.sort_by(|a, b| b.risk.total_cmp(&a.risk));
        Ok(hosts)
    }

    /// An asset's exposure/risk history (F-034): one [`RiskPoint`] per scan the
    /// asset was observed in, oldest first. Risk at a scan is scored the same way
    /// as the risk view — the asset's worst vulnerability that scan, CVE-deduped
    /// (C-002) — so the timeline agrees with the risk ranking.
    pub fn asset_risk_timeline(&self, asset_id: i64) -> Result<Vec<RiskPoint>> {
        use crate::intel::{Vuln, band, risk_score};

        let mut stmt = self.conn.prepare(
            "SELECT o.scan_id, s.started_at, o.state
             FROM observations o JOIN scans s ON s.id = o.scan_id
             WHERE o.asset_id = ?1
             ORDER BY s.started_at ASC, o.scan_id ASC",
        )?;
        let rows: Vec<(i64, String, String)> = stmt
            .query_map(params![asset_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let mut points = Vec::with_capacity(rows.len());
        for (scan_id, at, state_json) in rows {
            let (up, open_ports) = serde_json::from_str::<crate::ObservationState>(&state_json)
                .map(|s| (s.up, s.open_ports.len() as i64))
                .unwrap_or((false, 0));

            // The asset's vulnerabilities at this scan, deduped by CVE (the same
            // collapse the risk view does — you fix a CVE once, not per port).
            let mut vstmt = self.conn.prepare(
                "SELECT cve_id, cvss, epss, kev, version_matched
                 FROM vulns WHERE scan_id = ?1 AND asset_id = ?2",
            )?;
            let vulns = vstmt
                .query_map(params![scan_id, asset_id], |r| {
                    Ok(Vuln {
                        cve_id: r.get(0)?,
                        cvss: r.get(1)?,
                        epss: r.get(2)?,
                        kev: r.get::<_, i64>(3)? != 0,
                        version_matched: r.get::<_, i64>(4)? != 0,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut seen = std::collections::HashSet::new();
            let unique: Vec<Vuln> = vulns.into_iter().filter(|v| seen.insert(v.cve_id.clone())).collect();
            let worst = unique.iter().max_by(|a, b| risk_score(a).total_cmp(&risk_score(b)));

            points.push(RiskPoint {
                scan_id,
                at,
                risk: worst.map_or(0.0, risk_score),
                band: worst.map_or_else(|| "none".to_string(), |v| band(v).as_str().to_string()),
                vuln_count: unique.len() as i64,
                open_ports,
                up,
            });
        }
        Ok(points)
    }

    /// The topology edges recorded by a scan.
    pub fn edges_for_scan(&self, scan_id: i64) -> Result<Vec<Edge>> {
        let mut stmt = self.conn.prepare("SELECT src, dst FROM edges WHERE scan_id = ?1")?;
        let rows = stmt.query_map([scan_id], |r| Ok(Edge { from: r.get(0)?, to: r.get(1)? }))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Designate `scan_id` as the baseline this store diffs against (F-014).
    pub fn set_baseline(&self, scan_id: i64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES ('baseline', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![scan_id.to_string()],
        )?;
        Ok(())
    }

    /// The designated baseline scan id, if one has been set.
    pub fn baseline(&self) -> Result<Option<i64>> {
        let value: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'baseline'", [], |r| r.get(0))
            .optional()?;
        Ok(value.and_then(|v| v.parse().ok()))
    }

    /// Every host observation recorded by one scan, joined to its asset identity.
    pub fn observations_for_scan(&self, scan_id: i64) -> Result<Vec<HostObservation>> {
        let mut stmt = self.conn.prepare(
            "SELECT o.asset_id, a.identity_kind, a.identity_value, o.ip, o.state
             FROM observations o JOIN assets a ON a.id = o.asset_id
             WHERE o.scan_id = ?1
             ORDER BY o.asset_id",
        )?;
        let rows = stmt.query_map([scan_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (asset_id, identity_kind, identity_value, ip, state_json) = row?;
            let state: ObservationState = serde_json::from_str(&state_json)?;
            out.push(HostObservation { asset_id, identity_kind, identity_value, ip, state });
        }
        Ok(out)
    }

    /// One asset's observation history, newest first (the GUI detail pane).
    pub fn observations_for_asset(&self, asset_id: i64) -> Result<Vec<AssetObservation>> {
        let mut stmt = self.conn.prepare(
            "SELECT scan_id, observed_at, ip, state
             FROM observations
             WHERE asset_id = ?1
             ORDER BY observed_at DESC",
        )?;
        let rows = stmt.query_map([asset_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (scan_id, observed_at, ip, state_json) = row?;
            let state: ObservationState = serde_json::from_str(&state_json)?;
            out.push(AssetObservation { scan_id, observed_at, ip, state });
        }
        Ok(out)
    }

    /// Borrow the underlying connection (tests and future query helpers).
    pub fn conn(&self) -> &Connection {
        &self.conn
    }
}
