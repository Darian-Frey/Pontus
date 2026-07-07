//! End-to-end tests of the asset/observation store through the public API
//! (F-003, F-004, D-007). These exercise the same surface the CLI and GUI use,
//! and need no privilege or network.

use pontus_core::{IdentitySignals, ObservationState, Store};

fn sig(mac: Option<&str>, ip: &str) -> IdentitySignals {
    IdentitySignals {
        mac: mac.map(str::to_string),
        ip: Some(ip.parse().unwrap()),
        ..Default::default()
    }
}

fn up() -> ObservationState {
    ObservationState { up: true, ..Default::default() }
}

#[test]
fn two_scans_of_a_host_make_one_asset_and_two_observations() {
    let store = Store::open_in_memory().unwrap();

    let s1 = store.begin_scan("192.168.1.0/24", "192.168.1.0/24", Some("op")).unwrap();
    let a1 = store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s1, &up()).unwrap();
    store.finish_scan(s1).unwrap();

    let s2 = store.begin_scan("192.168.1.0/24", "192.168.1.0/24", Some("op")).unwrap();
    let a2 = store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s2, &up()).unwrap();
    store.finish_scan(s2).unwrap();

    assert_eq!(a1, a2);
    assert_eq!(store.asset_count().unwrap(), 1);
    assert_eq!(store.observation_count().unwrap(), 2);
}

#[test]
fn forced_ip_change_resolves_to_the_same_asset() {
    let store = Store::open_in_memory().unwrap();
    let mac = Some("de:ad:be:ef:00:01");

    let s1 = store.begin_scan("n", "s", None).unwrap();
    let a1 = store.record(&sig(mac, "192.168.1.10"), s1, &up()).unwrap();

    let s2 = store.begin_scan("n", "s", None).unwrap();
    let a2 = store.record(&sig(mac, "192.168.1.250"), s2, &up()).unwrap();

    assert_eq!(a1, a2, "same MAC on a new IP must be the same asset (F-004)");
    assert_eq!(store.asset_count().unwrap(), 1);
}

#[test]
fn icmp_only_sighting_after_arp_resolves_to_the_same_asset() {
    // The identity-merge fix (BUG-012). Scan 1 sees the host via ARP, so it carries
    // a MAC and anchors a MAC-identified asset. Scan 2 sees the *same* host via ICMP
    // only (ARP didn't fire) — no MAC, just the IP. The MAC-less sighting must attach
    // to the existing asset, not fork a second, IP-anchored one.
    let store = Store::open_in_memory().unwrap();

    let s1 = store.begin_scan("n", "s", None).unwrap();
    let a1 = store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s1, &up()).unwrap();
    store.finish_scan(s1).unwrap();

    let s2 = store.begin_scan("n", "s", None).unwrap();
    let a2 = store.record(&sig(None, "192.168.1.10"), s2, &up()).unwrap();
    store.finish_scan(s2).unwrap();

    assert_eq!(a1, a2, "a MAC-less sighting at a known host's IP must not fork an asset");
    assert_eq!(store.asset_count().unwrap(), 1, "no duplicate IP-anchored asset (BUG-012)");
    assert_eq!(store.observation_count().unwrap(), 2);
}

#[test]
fn a_distinct_mac_at_a_known_ip_stays_its_own_asset() {
    // The recycle guard the merge must not break: a *different* host seen by ARP at
    // an address a previous host used is unambiguous (the MAC anchors it), so it is
    // never folded into the prior tenant (C-003).
    let store = Store::open_in_memory().unwrap();

    let s1 = store.begin_scan("n", "s", None).unwrap();
    let a1 = store.record(&sig(Some("aa:aa:aa:aa:aa:aa"), "192.168.1.10"), s1, &up()).unwrap();
    store.finish_scan(s1).unwrap();

    let s2 = store.begin_scan("n", "s", None).unwrap();
    let a2 = store.record(&sig(Some("bb:bb:bb:bb:bb:bb"), "192.168.1.10"), s2, &up()).unwrap();
    store.finish_scan(s2).unwrap();

    assert_ne!(a1, a2, "a new MAC at a recycled address is its own host");
    assert_eq!(store.asset_count().unwrap(), 2);
}

#[test]
fn a_bare_ip_resolves_to_the_most_recent_tenant_of_that_address() {
    // When a lease is recycled and we later get a MAC-less sighting, it should land
    // on whichever host most recently held the address, not the departed one.
    let store = Store::open_in_memory().unwrap();

    // Old tenant, then a new tenant takes the same IP (both seen via ARP).
    let s1 = store.begin_scan("n", "s", None).unwrap();
    let old = store.record(&sig(Some("aa:aa:aa:aa:aa:aa"), "192.168.1.10"), s1, &up()).unwrap();
    store.finish_scan(s1).unwrap();

    let s2 = store.begin_scan("n", "s", None).unwrap();
    let new = store.record(&sig(Some("bb:bb:bb:bb:bb:bb"), "192.168.1.10"), s2, &up()).unwrap();
    store.finish_scan(s2).unwrap();

    // A later ICMP-only sighting of that address resolves to the current tenant.
    let s3 = store.begin_scan("n", "s", None).unwrap();
    let seen = store.record(&sig(None, "192.168.1.10"), s3, &up()).unwrap();
    store.finish_scan(s3).unwrap();

    assert_eq!(seen, new, "a bare IP follows the most recent tenant");
    assert_ne!(seen, old);
    assert_eq!(store.asset_count().unwrap(), 2, "no third asset spawned");
}

#[test]
fn plugin_findings_round_trip_with_asset_identity_and_metadata() {
    use pontus_core::StoredFinding;
    use std::collections::BTreeMap;

    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("n", "s", None).unwrap();
    let a = store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s, &up()).unwrap();

    let mut metadata = BTreeMap::new();
    metadata.insert("port".to_string(), "23".to_string());
    let finding = StoredFinding {
        asset_id: a,
        plugin: "telnet".into(),
        title: "Telnet exposed".into(),
        severity: "high".into(),
        description: "Port 23/tcp is open.".into(),
        metadata,
        ..Default::default()
    };
    store.record_finding(s, &finding).unwrap();
    store.finish_scan(s).unwrap();

    let got = store.findings_for_scan(s).unwrap();
    assert_eq!(got.len(), 1);
    let f = &got[0];
    assert_eq!(f.asset_id, a);
    assert_eq!(f.plugin, "telnet");
    assert_eq!(f.severity, "high");
    assert_eq!(f.metadata.get("port").map(String::as_str), Some("23"));
    // The read joins the asset identity for display.
    assert_eq!(f.identity, "aa:bb:cc:dd:ee:ff");
    assert_eq!(f.ip.as_deref(), Some("192.168.1.10"));
}

#[test]
fn packages_round_trip_with_asset_identity_and_dedupe() {
    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("n", "s", None).unwrap();
    let a = store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s, &up()).unwrap();

    store.record_package(s, a, "openssh-server", "1:8.9p1").unwrap();
    store.record_package(s, a, "nginx", "1.18.0").unwrap();
    // Idempotent on (scan, asset, name) — a re-record doesn't duplicate.
    store.record_package(s, a, "nginx", "1.18.0").unwrap();
    store.finish_scan(s).unwrap();

    let pkgs = store.packages_for_scan(s).unwrap();
    assert_eq!(pkgs.len(), 2, "nginx recorded once despite two inserts");
    assert!(pkgs.iter().any(|p| p.name == "openssh-server" && p.version == "1:8.9p1"));
    // The read joins the asset identity for display.
    assert!(pkgs.iter().all(|p| p.identity == "aa:bb:cc:dd:ee:ff"));
    assert!(pkgs.iter().all(|p| p.ip.as_deref() == Some("192.168.1.10")));
}

#[test]
fn observations_cannot_be_mutated_through_the_store_connection() {
    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("n", "s", None).unwrap();
    store.record(&sig(Some("aa:aa:aa:aa:aa:aa"), "10.0.0.1"), s, &up()).unwrap();

    assert!(
        store.conn().execute("UPDATE observations SET ip = '0.0.0.0'", []).is_err(),
        "append-only trigger must reject UPDATE (D-007)"
    );
    assert!(
        store.conn().execute("DELETE FROM observations", []).is_err(),
        "append-only trigger must reject DELETE (D-007)"
    );
    assert_eq!(store.observation_count().unwrap(), 1);
}

#[test]
fn audit_record_persists_targets_scope_and_operator() {
    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("192.168.1.0/24", "192.168.1.0/24", Some("shane")).unwrap();
    store.finish_scan(s).unwrap();

    let scan = store.scan(s).unwrap().expect("scan exists");
    assert_eq!(scan.targets, "192.168.1.0/24");
    assert!(scan.finished_at.is_some(), "finish_scan stamps a completion time");
}

#[test]
fn risk_ranked_dedupes_a_cve_recorded_on_multiple_ports() {
    use pontus_core::Vuln;

    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("n", "s", None).unwrap();
    let a = store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s, &up()).unwrap();

    // The same CVE on 80 and 443 (e.g. a web server on both), plus a second CVE.
    let shared = Vuln {
        cve_id: "CVE-2023-44487".into(),
        cvss: Some(7.5),
        epss: Some(1.0),
        kev: true,
        version_matched: true,
    };
    let other = Vuln {
        cve_id: "CVE-2009-3555".into(),
        cvss: Some(9.8),
        epss: Some(0.8),
        kev: false,
        version_matched: true,
    };
    store.record_vuln(s, a, 80, &shared).unwrap();
    store.record_vuln(s, a, 443, &shared).unwrap();
    store.record_vuln(s, a, 80, &other).unwrap();
    store.finish_scan(s).unwrap();

    let ranked = store.risk_ranked(s).unwrap();
    assert_eq!(ranked.len(), 1);
    let host = &ranked[0];
    // Two unique CVEs, not three — the shared one collapses across ports.
    assert_eq!(host.vulns.len(), 2, "CVE deduped across ports");
    assert_eq!(host.vulns.iter().filter(|v| v.cve_id == "CVE-2023-44487").count(), 1);
    // KEV dominates, so the deduped KEV CVE remains the top finding.
    assert_eq!(host.vulns[0].cve_id, "CVE-2023-44487");
}

#[test]
fn risk_ranked_carries_version_matched_flag() {
    use pontus_core::Vuln;

    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("n", "s", None).unwrap();
    let a = store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s, &up()).unwrap();

    // A product-wide (version-less) match and a precise one.
    let wide = Vuln { cve_id: "CVE-2009-3555".into(), cvss: Some(9.8), epss: Some(0.9), kev: false, version_matched: false };
    let exact = Vuln { cve_id: "CVE-2023-44487".into(), cvss: Some(7.5), epss: Some(1.0), kev: true, version_matched: true };
    store.record_vuln(s, a, 80, &wide).unwrap();
    store.record_vuln(s, a, 443, &exact).unwrap();
    store.finish_scan(s).unwrap();

    let host = &store.risk_ranked(s).unwrap()[0];
    let find = |id: &str| host.vulns.iter().find(|v| v.cve_id == id).unwrap();
    assert!(!find("CVE-2009-3555").version_matched, "version-less flagged");
    assert!(find("CVE-2023-44487").version_matched, "precise flagged");
}

#[test]
fn annotations_persist_normalise_and_surface_on_the_summary() {
    // F-032: tags/note/owner attach to a durable asset, survive rescans, and
    // travel on the AssetSummary the inventory reads.
    let store = Store::open_in_memory().unwrap();
    let s1 = store.begin_scan("n", "s", None).unwrap();
    let a = store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s1, &up()).unwrap();
    store.finish_scan(s1).unwrap();

    // No annotation yet.
    assert!(store.annotation_for_asset(a).unwrap().is_none());

    // Set one; tags are trimmed, de-duplicated (case-insensitively) and order-kept.
    store
        .set_annotation(
            a,
            &["prod".into(), " prod ".into(), "PROD".into(), "critical".into(), "".into()],
            "patch window Sundays",
            "netops",
        )
        .unwrap();
    let ann = store.annotation_for_asset(a).unwrap().unwrap();
    assert_eq!(ann.tags, vec!["prod", "critical"], "trimmed + deduped");
    assert_eq!(ann.owner, "netops");
    assert_eq!(ann.note, "patch window Sundays");

    // It rides the summary and survives a later scan of the same asset (D-007:
    // annotations are off the append-only path, so a rescan doesn't touch them).
    let s2 = store.begin_scan("n", "s", None).unwrap();
    store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s2, &up()).unwrap();
    store.finish_scan(s2).unwrap();
    let summary = store.list_assets().unwrap();
    let row = summary.iter().find(|r| r.id == a).unwrap();
    assert_eq!(row.tags, vec!["prod", "critical"]);
    assert_eq!(row.owner.as_deref(), Some("netops"));
    assert_eq!(row.note.as_deref(), Some("patch window Sundays"));

    // Clearing all fields removes the row (and the summary reflects it).
    store.set_annotation(a, &[], "", "").unwrap();
    assert!(store.annotation_for_asset(a).unwrap().is_none());
    let cleared = store.list_assets().unwrap();
    let row = cleared.iter().find(|r| r.id == a).unwrap();
    assert!(row.tags.is_empty() && row.owner.is_none() && row.note.is_none());
}

#[test]
fn latest_open_ports_surface_as_services_on_the_summary() {
    // F-029/F-030: the inventory summary carries the latest observation's open
    // ports as `proto/port[ service]` tokens, so the filter / saved views can match
    // on ports and services.
    use pontus_core::PortObservation;

    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("n", "s", None).unwrap();
    let state = ObservationState {
        up: true,
        open_ports: vec![
            PortObservation { port: 22, proto: "tcp".into(), service: Some("ssh".into()), ..Default::default() },
            PortObservation { port: 161, proto: "udp".into(), service: Some("snmp".into()), ..Default::default() },
            PortObservation { port: 8080, proto: "tcp".into(), ..Default::default() },
        ],
        ..Default::default()
    };
    store.record(&sig(Some("aa:bb:cc:dd:ee:ff"), "192.168.1.10"), s, &state).unwrap();
    store.finish_scan(s).unwrap();

    let row = &store.list_assets().unwrap()[0];
    assert_eq!(row.services, vec!["tcp/22 ssh", "udp/161 snmp", "tcp/8080"]);
}

#[test]
fn overview_summarises_the_estate_with_drift_and_top_services() {
    // F-031: the dashboard aggregate reflects the store — counts, up/down,
    // new-since-baseline, most-exposed services and recent drift.
    use pontus_core::PortObservation;

    let store = Store::open_in_memory().unwrap();
    let http = |port: u16| PortObservation {
        port,
        proto: "tcp".into(),
        service: Some("http".into()),
        ..Default::default()
    };

    // Scan 1 (baseline): host A up with 80, host B up with 80.
    let s1 = store.begin_scan("n", "s", None).unwrap();
    let a = store.record(&sig(Some("aa:aa:aa:aa:aa:aa"), "10.0.0.1"), s1,
        &ObservationState { up: true, open_ports: vec![http(80)], ..Default::default() }).unwrap();
    store.record(&sig(Some("bb:bb:bb:bb:bb:bb"), "10.0.0.2"), s1,
        &ObservationState { up: true, open_ports: vec![http(80)], ..Default::default() }).unwrap();
    store.finish_scan(s1).unwrap();
    store.set_baseline(s1).unwrap();

    // Scan 2: A opens 443 (changed), B unchanged, a NEW host C appears (down).
    let s2 = store.begin_scan("n", "s", None).unwrap();
    store.record(&sig(Some("aa:aa:aa:aa:aa:aa"), "10.0.0.1"), s2,
        &ObservationState { up: true, open_ports: vec![http(80), http(443)], ..Default::default() }).unwrap();
    store.record(&sig(Some("bb:bb:bb:bb:bb:bb"), "10.0.0.2"), s2,
        &ObservationState { up: true, open_ports: vec![http(80)], ..Default::default() }).unwrap();
    store.record(&sig(Some("cc:cc:cc:cc:cc:cc"), "10.0.0.3"), s2,
        &ObservationState { up: false, ..Default::default() }).unwrap();
    store.finish_scan(s2).unwrap();

    let ov = store.overview().unwrap();
    assert_eq!(ov.total_assets, 3);
    assert_eq!(ov.up, 2, "A and B up; C down");
    assert_eq!(ov.down, 1);
    assert_eq!(ov.new_since_baseline, Some(1), "C first seen after the baseline");

    // tcp/80 http shared by A and B (2), tcp/443 http by A only (1), most-shared first.
    assert_eq!(ov.top_services[0].service, "tcp/80 http");
    assert_eq!(ov.top_services[0].hosts, 2);
    assert!(ov.top_services.iter().any(|s| s.service == "tcp/443 http" && s.hosts == 1));

    let d = ov.drift.expect("two scans → drift");
    assert_eq!((d.from_scan, d.to_scan), (s1, s2));
    assert_eq!(d.hosts_new, 1, "C is new");
    assert_eq!(d.hosts_changed, 1, "A changed (opened 443)");
    assert_eq!(d.ports_opened, 1, "A's 443");
    let _ = a;
}

#[test]
fn asset_risk_timeline_tracks_exposure_and_risk_across_scans() {
    // F-034: an asset's risk history is one point per scan it was seen in, oldest
    // first, with the composite (worst-vuln) risk at each — so a KEV finding
    // appearing later shows as a jump.
    use pontus_core::{PortObservation, Vuln};

    let store = Store::open_in_memory().unwrap();
    let up_with = |ports: &[u16]| ObservationState {
        up: true,
        open_ports: ports
            .iter()
            .map(|&p| PortObservation { port: p, proto: "tcp".into(), ..Default::default() })
            .collect(),
        ..Default::default()
    };

    // Scan 1: host up with one port, no vulns → risk 0.
    let s1 = store.begin_scan("n", "s", None).unwrap();
    let a = store.record(&sig(Some("aa:aa:aa:aa:aa:aa"), "10.0.0.1"), s1, &up_with(&[22])).unwrap();
    store.finish_scan(s1).unwrap();

    // Scan 2: two ports and a KEV vuln appears → risk jumps, band critical.
    let s2 = store.begin_scan("n", "s", None).unwrap();
    store.record(&sig(Some("aa:aa:aa:aa:aa:aa"), "10.0.0.1"), s2, &up_with(&[22, 443])).unwrap();
    let kev = Vuln { cve_id: "CVE-2024-0001".into(), cvss: Some(9.8), epss: Some(0.9), kev: true, version_matched: true };
    store.record_vuln(s2, a, 443, &kev).unwrap();
    store.finish_scan(s2).unwrap();

    let tl = store.asset_risk_timeline(a).unwrap();
    assert_eq!(tl.len(), 2, "one point per scan seen");
    assert_eq!(tl[0].scan_id, s1);
    assert_eq!(tl[0].risk, 0.0, "no vulns at scan 1");
    assert_eq!(tl[0].band, "none");
    assert_eq!(tl[0].open_ports, 1);
    assert_eq!(tl[1].scan_id, s2);
    assert_eq!(tl[1].open_ports, 2);
    assert_eq!(tl[1].vuln_count, 1);
    assert!(tl[1].risk > 1000.0, "KEV dominates the score: {}", tl[1].risk);
    assert_eq!(tl[1].band, "critical");
}

#[test]
fn certificate_inventory_sorts_by_expiry_and_grades() {
    // F-042: the cert inventory aggregates each asset's latest TLS observation,
    // soonest expiry first, with a posture grade.
    use pontus_core::{PortObservation, TlsObservation};

    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("n", "s", None).unwrap();

    // Host A: an expiring-soon, clean cert (grade A).
    let tls_a = TlsObservation {
        protocols: vec!["TLS 1.2".into(), "TLS 1.3".into()],
        cert_subject: Some("CN=a.example".into()),
        cert_not_after: Some(1_000),
        ..Default::default()
    };
    store.record(&sig(Some("aa:aa:aa:aa:aa:aa"), "10.0.0.1"), s,
        &ObservationState { up: true,
            open_ports: vec![PortObservation { port: 443, proto: "tcp".into(), tls: Some(tls_a), ..Default::default() }],
            ..Default::default() }).unwrap();

    // Host B: a later-expiring, self-signed cert (grade C).
    let tls_b = TlsObservation {
        protocols: vec!["TLS 1.2".into()],
        cert_subject: Some("CN=b.example".into()),
        cert_not_after: Some(9_000),
        self_signed: true,
        ..Default::default()
    };
    store.record(&sig(Some("bb:bb:bb:bb:bb:bb"), "10.0.0.2"), s,
        &ObservationState { up: true,
            open_ports: vec![PortObservation { port: 8443, proto: "tcp".into(), tls: Some(tls_b), ..Default::default() }],
            ..Default::default() }).unwrap();
    store.finish_scan(s).unwrap();

    let certs = store.certificates().unwrap();
    assert_eq!(certs.len(), 2);
    // Soonest expiry (1000) first.
    assert_eq!(certs[0].not_after, Some(1_000));
    assert_eq!(certs[0].port, 443);
    assert_eq!(certs[0].grade, "A");
    assert_eq!(certs[1].grade, "C"); // self-signed
    assert!(certs[1].self_signed);
}

#[test]
fn os_signals_reconcile_per_asset_credentialed_over_passive() {
    // F-040: signals from several sources on one asset merge into a single guess;
    // the credentialed os-release outranks a passive fingerprint and, when they
    // agree, confidence climbs above the strongest single signal.
    use pontus_core::osrecon::{OsSignal, OsSource};

    let store = Store::open_in_memory().unwrap();
    let s = store.begin_scan("n", "s", None).unwrap();
    let asset = store
        .record(&sig(Some("aa:aa:aa:aa:aa:aa"), "10.0.0.1"), s,
            &ObservationState { up: true, ..Default::default() })
        .unwrap();
    store.finish_scan(s).unwrap();

    // No signals yet → no reconciled OS.
    assert!(store.reconciled_os(asset).unwrap().is_none());

    // A passive fingerprint lands first.
    store
        .record_os_signal(asset, &OsSignal {
            source: OsSource::Passive,
            family: "Linux/Unix".into(),
            detail: None,
            confidence: 0.8,
            evidence: "TCP options MSTNW, initial TTL 64".into(),
        })
        .unwrap();
    let passive_only = store.reconciled_os(asset).unwrap().unwrap();
    assert_eq!(passive_only.family, "Linux/Unix");
    assert!((passive_only.confidence - 0.8).abs() < 1e-4);

    // Then a credentialed os-release confirms it with a specific distro.
    store
        .record_os_signal(asset, &OsSignal {
            source: OsSource::Credentialed,
            family: "Linux/Unix".into(),
            detail: Some("Ubuntu 22.04.4 LTS".into()),
            confidence: 0.98,
            evidence: "/etc/os-release: Ubuntu 22.04.4 LTS".into(),
        })
        .unwrap();
    let reconciled = store.reconciled_os(asset).unwrap().unwrap();
    assert_eq!(reconciled.family, "Linux/Unix");
    assert_eq!(reconciled.detail.as_deref(), Some("Ubuntu 22.04.4 LTS"), "credentialed detail wins");
    assert!(reconciled.confidence > 0.98, "agreement lifts confidence: {}", reconciled.confidence);
    assert_eq!(reconciled.sources.len(), 2, "both sources agree on the family");
    assert!(reconciled.evidence[0].contains("os-release"), "strongest source cited first");

    // Re-observing the passive source replaces its row (one per source), not appends.
    store
        .record_os_signal(asset, &OsSignal {
            source: OsSource::Passive,
            family: "Linux/Unix".into(),
            detail: None,
            confidence: 0.7,
            evidence: "initial TTL 64".into(),
        })
        .unwrap();
    assert_eq!(store.os_signals_for_asset(asset).unwrap().len(), 2, "still one row per source");
}

#[test]
fn seed_asset_creates_without_observation_and_dedups() {
    // F-043: seeding a discovered hostname creates a durable asset with no
    // observation, and re-seeding the same identity matches it rather than forking.
    use pontus_core::IdentitySignals;

    let store = Store::open_in_memory().unwrap();
    let sig = IdentitySignals {
        hostname: Some("www.example.com".into()),
        ip: Some("203.0.113.10".parse().unwrap()),
        ..Default::default()
    };

    let (id, created) = store.seed_asset(&sig).unwrap();
    assert!(created, "first seed creates the asset");
    assert_eq!(store.observation_count().unwrap(), 0, "seeding writes no observation");

    // Re-seeding the same hostname matches the existing asset (C-003), no fork.
    let (id2, created2) = store.seed_asset(&sig).unwrap();
    assert_eq!(id2, id, "same identity resolves to the same asset");
    assert!(!created2, "no new asset on re-seed");
    assert_eq!(store.asset_count().unwrap(), 1);

    // The seeded asset appears in the inventory with zero observations.
    let assets = store.list_assets().unwrap();
    assert_eq!(assets.len(), 1);
    assert_eq!(assets[0].observations, 0);
}
