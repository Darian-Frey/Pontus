//! Scan scheduling (F-018).
//!
//! Each job runs on its own cadence. A run shells out to `pontus-cli scan` with
//! arguments derived from the job, inheriting the child's stdout/stderr so scan
//! progress flows through the daemon's output. Scans are serialised by a shared
//! lock so only one writes to the SQLite store at a time.

use crate::alerts;
use crate::config::{Config, Job, Monitor};
use crate::logging;
use pontus_core::alert::{self, Alert};
use pontus_core::{Scope, Store, diff_observations};
use std::sync::Arc;
use std::time::Instant;
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::time::sleep;

/// Build the `pontus-cli` argument vector for one job (the `scan` subcommand
/// onwards). Pure and deterministic so it can be unit-tested without spawning.
pub fn build_scan_args(db: &str, job: &Job) -> Vec<String> {
    let mut args = vec!["scan".to_string(), job.targets.clone()];
    args.push("--db".to_string());
    args.push(db.to_string());
    for scope in job.effective_scope() {
        args.push("--scope".to_string());
        args.push(scope);
    }
    if let Some(op) = &job.operator {
        args.push("--operator".to_string());
        args.push(op.clone());
    }
    if let Some(ports) = &job.ports {
        args.push("--ports".to_string());
        args.push(ports.clone());
    }
    if let Some(n) = job.top_ports {
        args.push("--top-ports".to_string());
        args.push(n.to_string());
    }
    if let Some(udp) = &job.udp_ports {
        args.push("--udp-ports".to_string());
        args.push(udp.clone());
    }
    if let Some(det) = &job.detector {
        args.push("--detector".to_string());
        args.push(det.clone());
    }
    if job.assess_vulns {
        args.push("--assess-vulns".to_string());
    }
    if job.inspect {
        args.push("--inspect".to_string());
    }
    if job.no_rdns {
        args.push("--no-rdns".to_string());
    }
    if job.no_traceroute {
        args.push("--no-traceroute".to_string());
    }
    args
}

/// Run one job's scan once, holding the scan lock for the duration so concurrent
/// jobs never write to the store at the same time. On success, evaluate alert
/// rules against the drift since the previous run of this job and deliver matches.
async fn run_once(cfg: &Arc<Config>, rules: &Arc<Vec<alert::Rule>>, job: &Job, lock: &Mutex<()>) {
    let _guard = lock.lock().await;
    let args = build_scan_args(&cfg.db, job);
    logging::info(&format!("job {:?}: scanning {} ...", job.name, job.targets));
    let started = Instant::now();
    let result = Command::new(&cfg.cli).args(&args).status().await;
    let secs = started.elapsed().as_secs_f64();
    match result {
        Ok(status) if status.success() => {
            logging::info(&format!("job {:?}: completed in {secs:.1}s", job.name));
            if !rules.is_empty() {
                process_alerts(cfg, rules, job).await;
            }
            if cfg.cert_expiry.is_some() {
                process_cert_expiry(cfg, job).await;
            }
        }
        Ok(status) => {
            logging::warn(&format!("job {:?}: {status} after {secs:.1}s", job.name));
        }
        Err(e) => {
            logging::error(&format!(
                "job {:?}: could not launch {:?} ({e}) — is the CLI on PATH / `cli` set correctly?",
                job.name, cfg.cli
            ));
        }
    }
}

/// Read the store, diff this job's latest scan against its previous one, evaluate
/// the rules and deliver any alerts. The store read + HTTP delivery are blocking,
/// so they run on a blocking thread rather than stalling the async runtime.
async fn process_alerts(cfg: &Arc<Config>, rules: &Arc<Vec<alert::Rule>>, job: &Job) {
    let cfg = Arc::clone(cfg);
    let rules = Arc::clone(rules);
    let name = job.name.clone();
    let targets = job.targets.clone();
    let joined = tokio::task::spawn_blocking(move || {
        match evaluate_drift(&cfg.db, &targets, &rules) {
            Ok(alerts) => {
                for a in &alerts {
                    alerts::deliver(&cfg.channels, a);
                }
                if !alerts.is_empty() {
                    logging::info(&format!("job {name:?}: {} alert(s) fired", alerts.len()));
                }
            }
            Err(e) => logging::warn(&format!("job {name:?}: alert evaluation skipped — {e}")),
        }
    })
    .await;
    if let Err(e) = joined {
        logging::warn(&format!("job {:?}: alert task panicked: {e}", job.name));
    }
}

/// Diff this job's two most recent finished scans (matched by target range) and
/// evaluate the rules. Returns no alerts on the first run (no prior scan to
/// compare against), which is what makes alerts change-triggered rather than a
/// flood of "new host" on day one.
fn evaluate_drift(db: &str, targets: &str, rules: &[alert::Rule]) -> Result<Vec<Alert>, String> {
    let store = Store::open(db).map_err(|e| e.to_string())?;
    let scans = store.recent_scans(64).map_err(|e| e.to_string())?;
    // recent_scans is newest-first; keep this job's finished scans in that order.
    let mine: Vec<i64> = scans
        .iter()
        .filter(|s| s.targets == targets && s.finished_at.is_some())
        .map(|s| s.id)
        .collect();
    if mine.len() < 2 {
        return Ok(Vec::new());
    }
    let latest = store.observations_for_scan(mine[0]).map_err(|e| e.to_string())?;
    let previous = store.observations_for_scan(mine[1]).map_err(|e| e.to_string())?;
    let diffs = diff_observations(&previous, &latest);
    Ok(alert::evaluate(rules, &diffs))
}

/// Evaluate certificate expiry (F-042) after a scan and deliver alerts. Runs on a
/// blocking thread (store read + delivery are blocking).
async fn process_cert_expiry(cfg: &Arc<Config>, job: &Job) {
    let Some(ce) = &cfg.cert_expiry else { return };
    let within = match crate::config::parse_duration(&ce.within) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => {
            logging::warn(&format!("cert-expiry: bad `within` ({e}) — skipped"));
            return;
        }
    };
    let cfg = Arc::clone(cfg);
    let channels = ce.channels.clone();
    let name = job.name.clone();
    let targets = job.targets.clone();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let joined = tokio::task::spawn_blocking(move || {
        match evaluate_cert_expiry(&cfg.db, &targets, within, now, &channels) {
            Ok(alerts) => {
                for a in &alerts {
                    alerts::deliver(&cfg.channels, a);
                }
                if !alerts.is_empty() {
                    logging::info(&format!(
                        "job {name:?}: {} certificate-expiry alert(s) fired",
                        alerts.len()
                    ));
                }
            }
            Err(e) => logging::warn(&format!("job {name:?}: cert-expiry check skipped — {e}")),
        }
    })
    .await;
    if let Err(e) = joined {
        logging::warn(&format!("job {:?}: cert-expiry task panicked: {e}", job.name));
    }
}

/// Certificates (asset_id, port) → expiry timestamp captured in one scan.
fn cert_expiries(
    store: &Store,
    scan_id: i64,
) -> Result<std::collections::HashMap<(i64, u16), i64>, String> {
    let obs = store.observations_for_scan(scan_id).map_err(|e| e.to_string())?;
    let mut out = std::collections::HashMap::new();
    for h in &obs {
        for p in &h.state.open_ports {
            if let Some(tls) = &p.tls {
                if let Some(exp) = tls.cert_not_after {
                    out.insert((h.asset_id, p.port), exp);
                }
            }
        }
    }
    Ok(out)
}

/// Raise an alert for every captured certificate that expires within `within`
/// seconds of `now` and did *not* already fall inside that window at this job's
/// previous scan — so a still-expiring certificate does not re-fire every run,
/// mirroring the "exactly once" drift semantics (F-019). The first scan of a
/// range has no baseline, so all in-window certificates alert as first notice.
fn evaluate_cert_expiry(
    db: &str,
    targets: &str,
    within: i64,
    now: i64,
    channels: &[String],
) -> Result<Vec<Alert>, String> {
    let store = Store::open(db).map_err(|e| e.to_string())?;
    let scans = store.recent_scans(64).map_err(|e| e.to_string())?;
    let mine: Vec<i64> = scans
        .iter()
        .filter(|s| s.targets == targets && s.finished_at.is_some())
        .map(|s| s.id)
        .collect();
    let Some(&latest) = mine.first() else { return Ok(Vec::new()) };
    let threshold = now + within;
    let prev = match mine.get(1) {
        Some(&id) => cert_expiries(&store, id)?,
        None => std::collections::HashMap::new(),
    };

    // Reuse the estate cert inventory (grade, subject, identity) for the message,
    // keyed by (asset_id, port); the per-scan maps decide *whether* to fire.
    let inventory = store.certificates().map_err(|e| e.to_string())?;
    let latest_certs = cert_expiries(&store, latest)?;

    let mut alerts = Vec::new();
    for cert in &inventory {
        let Some(&exp) = latest_certs.get(&(cert.asset_id, cert.port)) else { continue };
        if exp > threshold {
            continue; // still comfortably valid
        }
        // Newly crossed: not already inside the window at the previous scan.
        let was_in_window = prev.get(&(cert.asset_id, cert.port)).is_some_and(|&p| p <= threshold);
        if was_in_window {
            continue;
        }
        let days = (exp - now) / 86_400;
        let subject = cert.subject.clone().unwrap_or_else(|| "certificate".into());
        let summary = if exp < now {
            format!("certificate on tcp/{} ({subject}) has expired", cert.port)
        } else {
            format!("certificate on tcp/{} ({subject}) expires in {days} day(s)", cert.port)
        };
        alerts.push(Alert {
            rule: "cert-expiry".into(),
            summary,
            asset_id: cert.asset_id,
            identity: cert.identity.clone(),
            ip: cert.ip.clone().unwrap_or_default(),
            channels: channels.to_vec(),
        });
    }
    Ok(alerts)
}

/// Build the `pontus-cli monitor` argument vector for one availability monitor.
pub fn build_monitor_args(db: &str, m: &Monitor) -> Vec<String> {
    let mut args = vec!["monitor".to_string(), m.targets.clone(), "--db".to_string(), db.to_string()];
    for scope in m.effective_scope() {
        args.push("--scope".to_string());
        args.push(scope);
    }
    if let Some(count) = m.count {
        args.push("--count".to_string());
        args.push(count.to_string());
    }
    if let Some(wait) = m.wait_ms {
        args.push("--wait-ms".to_string());
        args.push(wait.to_string());
    }
    args
}

/// Run one availability probe pass, then evaluate + deliver availability alerts.
async fn monitor_once(cfg: &Arc<Config>, m: &Monitor, lock: &Mutex<()>) {
    let _guard = lock.lock().await;
    let args = build_monitor_args(&cfg.db, m);
    logging::info(&format!("monitor {:?}: probing {} ...", m.name, m.targets));
    let result = Command::new(&cfg.cli).args(&args).status().await;
    match result {
        Ok(status) if status.success() => process_availability(cfg, m).await,
        Ok(status) => logging::warn(&format!("monitor {:?}: {status}", m.name)),
        Err(e) => logging::error(&format!(
            "monitor {:?}: could not launch {:?} ({e})",
            m.name, cfg.cli
        )),
    }
}

/// Evaluate availability transitions for a monitor's hosts and deliver alerts.
async fn process_availability(cfg: &Arc<Config>, m: &Monitor) {
    if m.channels.is_empty() {
        return; // recording-only monitor
    }
    let cfg = Arc::clone(cfg);
    let name = m.name.clone();
    let scope = m.effective_scope();
    let latency = m.latency_ms;
    let channels = m.channels.clone();
    let joined = tokio::task::spawn_blocking(move || {
        match evaluate_availability(&cfg.db, &scope, latency, &channels) {
            Ok(alerts) => {
                for a in &alerts {
                    alerts::deliver(&cfg.channels, a);
                }
                if !alerts.is_empty() {
                    logging::info(&format!("monitor {name:?}: {} alert(s) fired", alerts.len()));
                }
            }
            Err(e) => logging::warn(&format!("monitor {name:?}: availability check skipped — {e}")),
        }
    })
    .await;
    if let Err(e) = joined {
        logging::warn(&format!("monitor {:?}: availability task panicked: {e}", m.name));
    }
}

/// For each in-scope monitored asset, compare its two most recent samples and
/// raise an alert on a down or latency-breach transition (F-044). Fires only on
/// the crossing (F-019 exactly-once), scoped to the monitor's own hosts so a
/// second monitor doesn't re-fire an unrelated host's stale transition.
fn evaluate_availability(
    db: &str,
    scope_specs: &[String],
    latency_ms: Option<f64>,
    channels: &[String],
) -> Result<Vec<Alert>, String> {
    let store = Store::open(db).map_err(|e| e.to_string())?;
    let scope = Scope::parse(scope_specs).map_err(|e| e.to_string())?;
    let mut alerts = Vec::new();
    for a in store.availability_summary(2).map_err(|e| e.to_string())? {
        let Some(ip) = a.ip.as_deref().and_then(|s| s.parse().ok()) else { continue };
        if !scope.contains(ip) {
            continue;
        }
        let recent = store.recent_availability(a.asset_id, 2).map_err(|e| e.to_string())?;
        let Some(&latest) = recent.first() else { continue };
        let previous = recent.get(1).copied();
        let Some(t) = pontus_core::avail::transition(latest, previous, latency_ms) else { continue };
        let summary = match t {
            pontus_core::Transition::WentDown => format!("host {ip} is down"),
            pontus_core::Transition::LatencyBreached => format!(
                "host {ip} RTT {:.1} ms exceeds the {:.0} ms threshold",
                latest.rtt_ms.unwrap_or(0.0),
                latency_ms.unwrap_or(0.0)
            ),
        };
        alerts.push(Alert {
            rule: "availability".into(),
            summary,
            asset_id: a.asset_id,
            identity: a.identity,
            ip: a.ip.unwrap_or_default(),
            channels: channels.to_vec(),
        });
    }
    Ok(alerts)
}

/// Drive a single availability monitor: an optional immediate probe, then on the
/// interval. When `once` is set, probe once and return.
pub async fn run_monitor(cfg: Arc<Config>, m: Monitor, lock: Arc<Mutex<()>>, once: bool) {
    if once {
        monitor_once(&cfg, &m, &lock).await;
        return;
    }
    let interval = m.interval();
    if cfg.run_at_start {
        monitor_once(&cfg, &m, &lock).await;
    }
    loop {
        sleep(interval).await;
        monitor_once(&cfg, &m, &lock).await;
    }
}

/// Drive a single job forever: an optional immediate run, then on the interval.
/// When `once` is set, run exactly once and return (used by `--once`).
pub async fn run_job(
    cfg: Arc<Config>,
    rules: Arc<Vec<alert::Rule>>,
    job: Job,
    lock: Arc<Mutex<()>>,
    once: bool,
) {
    if once {
        run_once(&cfg, &rules, &job, &lock).await;
        return;
    }
    let interval = job.interval();
    if cfg.run_at_start {
        run_once(&cfg, &rules, &job, &lock).await;
    }
    loop {
        sleep(interval).await;
        run_once(&cfg, &rules, &job, &lock).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Job;

    fn job() -> Job {
        Job {
            name: "j".into(),
            targets: "192.168.1.0/24".into(),
            interval: "1h".into(),
            scope: vec![],
            operator: None,
            ports: None,
            top_ports: None,
            udp_ports: None,
            assess_vulns: false,
            inspect: false,
            detector: None,
            no_rdns: false,
            no_traceroute: false,
        }
    }

    #[test]
    fn minimal_job_builds_scan_with_defaulted_scope() {
        let args = build_scan_args("lan.db", &job());
        assert_eq!(
            args,
            vec!["scan", "192.168.1.0/24", "--db", "lan.db", "--scope", "192.168.1.0/24"]
        );
    }

    #[test]
    fn full_job_maps_every_field_to_a_flag() {
        let mut j = job();
        j.scope = vec!["10.0.0.0/24".into(), "10.0.1.0/24".into()];
        j.operator = Some("daemon".into());
        j.ports = Some("22,80".into());
        j.top_ports = Some(100);
        j.udp_ports = Some("53,161".into());
        j.detector = Some("nmap".into());
        j.assess_vulns = true;
        j.inspect = true;
        j.no_rdns = true;
        j.no_traceroute = true;

        let args = build_scan_args("p.db", &j);

        // Both scopes are passed through as repeated flags.
        assert_eq!(args.iter().filter(|a| *a == "--scope").count(), 2);
        assert!(args.windows(2).any(|w| w == ["--scope", "10.0.1.0/24"]));
        assert!(args.windows(2).any(|w| w == ["--top-ports", "100"]));
        assert!(args.windows(2).any(|w| w == ["--detector", "nmap"]));
        assert!(args.windows(2).any(|w| w == ["--udp-ports", "53,161"]));
        // Boolean flags appear without a value.
        for flag in ["--assess-vulns", "--inspect", "--no-rdns", "--no-traceroute"] {
            assert!(args.iter().any(|a| a == flag), "missing {flag}");
        }
    }

    #[test]
    fn explicit_scope_overrides_the_target_default() {
        let mut j = job();
        j.scope = vec!["10.0.0.0/8".into()];
        let args = build_scan_args("p.db", &j);
        assert!(args.windows(2).any(|w| w == ["--scope", "10.0.0.0/8"]));
        assert!(!args.windows(2).any(|w| w == ["--scope", "192.168.1.0/24"]));
    }

    // --- evaluate_drift: store → diff → rule evaluation glue (F-019) ---

    use pontus_core::alert::Condition;
    use pontus_core::{IdentitySignals, ObservationState, PortObservation, Store};
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn temp_db() -> String {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir()
            .join(format!("pontus-daemon-drift-{}-{n}.db", std::process::id()))
            .to_string_lossy()
            .into_owned()
    }

    fn state(ports: &[u16]) -> ObservationState {
        ObservationState {
            up: true,
            open_ports: ports
                .iter()
                .map(|&port| PortObservation { port, proto: "tcp".into(), ..Default::default() })
                .collect(),
            ..Default::default()
        }
    }

    fn record_scan(store: &Store, targets: &str, mac: &str, ports: &[u16]) {
        let s = store.begin_scan(targets, targets, Some("test")).unwrap();
        let sig = IdentitySignals {
            mac: Some(mac.to_string()),
            ip: Some("192.168.1.10".parse().unwrap()),
            ..Default::default()
        };
        store.record(&sig, s, &state(ports)).unwrap();
        store.finish_scan(s).unwrap();
    }

    fn rule(condition: Condition, port: Option<u16>) -> alert::Rule {
        alert::Rule { name: "r".into(), condition, port, proto: None, channels: vec!["log".into()] }
    }

    #[test]
    fn first_run_with_no_prior_scan_fires_nothing() {
        let db = temp_db();
        let store = Store::open(&db).unwrap();
        record_scan(&store, "192.168.1.0/24", "aa:bb:cc:dd:ee:ff", &[22]);

        let alerts = evaluate_drift(&db, "192.168.1.0/24", &[rule(Condition::PortOpened, None)]).unwrap();
        assert!(alerts.is_empty(), "no baseline yet → no alerts");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn a_newly_opened_port_fires_exactly_one_alert() {
        let db = temp_db();
        let store = Store::open(&db).unwrap();
        let mac = "aa:bb:cc:dd:ee:ff";
        record_scan(&store, "192.168.1.0/24", mac, &[22]); // baseline: only 22
        record_scan(&store, "192.168.1.0/24", mac, &[22, 80]); // 80 opens

        let alerts =
            evaluate_drift(&db, "192.168.1.0/24", &[rule(Condition::PortOpened, Some(80))]).unwrap();
        assert_eq!(alerts.len(), 1, "exactly one alert for the newly opened port (F-019)");
        assert!(alerts[0].summary.contains("port tcp/80 opened"));

        // The condition persists but a third identical scan reports no new change.
        record_scan(&store, "192.168.1.0/24", mac, &[22, 80]);
        let again =
            evaluate_drift(&db, "192.168.1.0/24", &[rule(Condition::PortOpened, Some(80))]).unwrap();
        assert!(again.is_empty(), "an unchanged port does not re-alert");
        let _ = std::fs::remove_file(&db);
    }

    // --- evaluate_cert_expiry: certificate expiry monitoring (F-042) ---

    use pontus_core::TlsObservation;

    /// Record a scan whose single host exposes a TLS cert on `port` expiring at
    /// `not_after`.
    fn record_cert_scan(store: &Store, targets: &str, mac: &str, port: u16, not_after: i64) {
        let s = store.begin_scan(targets, targets, Some("test")).unwrap();
        let sig = IdentitySignals {
            mac: Some(mac.to_string()),
            ip: Some("192.168.1.10".parse().unwrap()),
            ..Default::default()
        };
        let state = ObservationState {
            up: true,
            open_ports: vec![PortObservation {
                port,
                proto: "tcp".into(),
                tls: Some(TlsObservation {
                    protocols: vec!["TLS 1.2".into()],
                    cert_subject: Some("CN=host".into()),
                    cert_not_after: Some(not_after),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        store.record(&sig, s, &state).unwrap();
        store.finish_scan(s).unwrap();
    }

    // --- availability monitoring (F-044) ---

    use pontus_core::avail::Sample;

    fn monitor(latency: Option<f64>) -> Monitor {
        Monitor {
            name: "m".into(),
            targets: "192.168.1.10".into(),
            interval: "30s".into(),
            scope: vec![],
            count: Some(3),
            wait_ms: Some(500),
            latency_ms: latency,
            channels: vec!["log".into()],
        }
    }

    #[test]
    fn monitor_args_map_fields_to_flags() {
        let args = build_monitor_args("lan.db", &monitor(None));
        assert_eq!(args[0], "monitor");
        assert_eq!(args[1], "192.168.1.10");
        assert!(args.windows(2).any(|w| w == ["--scope", "192.168.1.10"]), "scope defaults to targets");
        assert!(args.windows(2).any(|w| w == ["--count", "3"]));
        assert!(args.windows(2).any(|w| w == ["--wait-ms", "500"]));
    }

    fn record_sample(store: &Store, ip: &str, up: bool, rtt: Option<f64>) {
        let sig = IdentitySignals { ip: Some(ip.parse().unwrap()), ..Default::default() };
        store.record_availability(&sig, &Sample { up, rtt_ms: rtt }).unwrap();
    }

    #[test]
    fn a_host_going_down_fires_exactly_one_alert() {
        let db = temp_db();
        let store = Store::open(&db).unwrap();
        record_sample(&store, "192.168.1.10", true, Some(5.0)); // baseline: up
        record_sample(&store, "192.168.1.10", false, None); // now down

        let ch = vec!["log".to_string()];
        let first = evaluate_availability(&db, &["192.168.1.10".into()], None, &ch).unwrap();
        assert_eq!(first.len(), 1, "the down transition fires once");
        assert!(first[0].summary.contains("is down"));
        assert_eq!(first[0].rule, "availability");

        // Still down on the next probe → no re-fire.
        record_sample(&store, "192.168.1.10", false, None);
        let again = evaluate_availability(&db, &["192.168.1.10".into()], None, &ch).unwrap();
        assert!(again.is_empty(), "a host that stays down does not re-alert");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn a_latency_breach_fires_once_and_scope_filters_hosts() {
        let db = temp_db();
        let store = Store::open(&db).unwrap();
        record_sample(&store, "192.168.1.10", true, Some(20.0)); // under threshold
        record_sample(&store, "192.168.1.10", true, Some(250.0)); // crosses 100ms

        // Out-of-scope: this host isn't probed by this monitor, so it's ignored.
        record_sample(&store, "10.0.0.5", true, Some(10.0));
        record_sample(&store, "10.0.0.5", false, None); // would-be down transition

        let ch = vec!["log".to_string()];
        let alerts =
            evaluate_availability(&db, &["192.168.1.10".into()], Some(100.0), &ch).unwrap();
        assert_eq!(alerts.len(), 1, "only the in-scope latency breach fires");
        assert!(alerts[0].summary.contains("exceeds"), "{}", alerts[0].summary);
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn a_cert_nearing_expiry_fires_once_then_stops() {
        let db = temp_db();
        let store = Store::open(&db).unwrap();
        let now = 1_000_000_000i64;
        let within = 30 * 86_400; // 30 days
        let mac = "aa:bb:cc:dd:ee:ff";
        // Cert expires in 10 days — inside the 30-day window.
        record_cert_scan(&store, "192.168.1.0/24", mac, 443, now + 10 * 86_400);

        let ch = vec!["log".to_string()];
        let first = evaluate_cert_expiry(&db, "192.168.1.0/24", within, now, &ch).unwrap();
        assert_eq!(first.len(), 1, "first scan of a near-expiry cert alerts");
        assert!(first[0].summary.contains("expires in 10 day(s)"), "{}", first[0].summary);
        assert_eq!(first[0].rule, "cert-expiry");

        // A second identical scan: the cert was already in-window last time → silent.
        record_cert_scan(&store, "192.168.1.0/24", mac, 443, now + 10 * 86_400);
        let again = evaluate_cert_expiry(&db, "192.168.1.0/24", within, now, &ch).unwrap();
        assert!(again.is_empty(), "a still-expiring cert does not re-fire every run");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn a_far_future_cert_never_alerts() {
        let db = temp_db();
        let store = Store::open(&db).unwrap();
        let now = 1_000_000_000i64;
        let within = 30 * 86_400;
        record_cert_scan(&store, "192.168.1.0/24", "aa:bb:cc:dd:ee:ff", 443, now + 365 * 86_400);

        let alerts =
            evaluate_cert_expiry(&db, "192.168.1.0/24", within, now, &["log".into()]).unwrap();
        assert!(alerts.is_empty(), "a cert a year out is comfortably valid");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn a_cert_crossing_into_the_window_fires_on_that_scan() {
        let db = temp_db();
        let store = Store::open(&db).unwrap();
        let now = 1_000_000_000i64;
        let within = 30 * 86_400;
        let mac = "aa:bb:cc:dd:ee:ff";
        // First scan: comfortably valid (60 days out) → no alert baseline.
        record_cert_scan(&store, "192.168.1.0/24", mac, 443, now + 60 * 86_400);
        let baseline =
            evaluate_cert_expiry(&db, "192.168.1.0/24", within, now, &["log".into()]).unwrap();
        assert!(baseline.is_empty(), "60 days out is outside the window");

        // Time passes; a re-observation now shows it 20 days out → newly crossed.
        record_cert_scan(&store, "192.168.1.0/24", mac, 443, now + 20 * 86_400);
        let crossed =
            evaluate_cert_expiry(&db, "192.168.1.0/24", within, now, &["log".into()]).unwrap();
        assert_eq!(crossed.len(), 1, "a cert newly inside the window alerts");
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn drift_is_scoped_to_the_jobs_own_targets() {
        // A different job's scans interleaved in the same store must not pollute
        // this job's diff (evaluate_drift matches on the target range).
        let db = temp_db();
        let store = Store::open(&db).unwrap();
        record_scan(&store, "192.168.1.0/24", "aa:bb:cc:dd:ee:ff", &[22]);
        record_scan(&store, "10.0.0.0/24", "11:22:33:44:55:66", &[443]); // other job, between
        record_scan(&store, "192.168.1.0/24", "aa:bb:cc:dd:ee:ff", &[22, 80]);

        let alerts =
            evaluate_drift(&db, "192.168.1.0/24", &[rule(Condition::PortOpened, None)]).unwrap();
        assert_eq!(alerts.len(), 1, "diffed against this job's own previous scan, not the interleaved one");
        assert!(alerts[0].summary.contains("tcp/80"));
        let _ = std::fs::remove_file(&db);
    }
}
