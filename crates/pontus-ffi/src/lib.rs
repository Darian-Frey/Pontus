//! `pontus-ffi` — the C-ABI shim over `pontus-core` (D-001).
//!
//! A deliberately narrow surface: the GUI opens a store handle and pulls read
//! views (inventory, an asset's history, scan list, a diff) as JSON strings, which
//! it parses on its side. JSON keeps the ABI tiny and stable — no C structs to
//! keep in lockstep — at the cost of a serialise/parse hop, which is negligible for
//! a desktop inventory view.
//!
//! ## Ownership contract (the caller must honour this)
//! - Every `*mut c_char` returned here is heap-allocated by Rust; free it with
//!   [`pontus_string_free`], never with libc `free`.
//! - The handle from [`pontus_open`] must be released with [`pontus_close`].
//! - A null return means "failed" (bad path, bad UTF-8, DB error, etc.).
//!
//! All functions are null-safe: passing null returns null / does nothing.

use pontus_core::{Store, diff_observations};
use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::time::Duration;

/// Read a `*const c_char` into an owned `String`, or `None` if null / not UTF-8.
///
/// # Safety
/// `p` must be null or a valid NUL-terminated C string.
unsafe fn cstr(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok().map(str::to_string)
}

/// Opaque handle wrapping an open store. The GUI only ever holds a pointer.
pub struct PontusHandle {
    store: Store,
}

/// Open (creating if absent) a store at `db_path`. Returns null on failure.
///
/// # Safety
/// `db_path` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_open(db_path: *const c_char) -> *mut PontusHandle {
    if db_path.is_null() {
        return ptr::null_mut();
    }
    let path = match unsafe { CStr::from_ptr(db_path) }.to_str() {
        Ok(p) => p,
        Err(_) => return ptr::null_mut(),
    };
    match Store::open(path) {
        Ok(store) => Box::into_raw(Box::new(PontusHandle { store })),
        Err(_) => ptr::null_mut(),
    }
}

/// Close a handle from [`pontus_open`].
///
/// # Safety
/// `handle` must come from [`pontus_open`] and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_close(handle: *mut PontusHandle) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// The shim/core version string. Caller frees with [`pontus_string_free`].
#[unsafe(no_mangle)]
pub extern "C" fn pontus_version() -> *mut c_char {
    into_c_string(Some(env!("CARGO_PKG_VERSION").to_string()))
}

/// JSON array of all assets (id, identity, hostname, last IP, observation count).
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_assets_json(handle: *mut PontusHandle) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.list_assets().ok()?).ok())
}

/// JSON array of the most recent `limit` scans (audit records).
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_scans_json(handle: *mut PontusHandle, limit: i64) -> *mut c_char {
    with_handle(handle, |h| {
        serde_json::to_string(&h.store.recent_scans(limit.max(0)).ok()?).ok()
    })
}

/// JSON array of one asset's observation history (newest first).
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_asset_history_json(
    handle: *mut PontusHandle,
    asset_id: i64,
) -> *mut c_char {
    with_handle(handle, |h| {
        serde_json::to_string(&h.store.observations_for_asset(asset_id).ok()?).ok()
    })
}

/// JSON array of per-host changes between two scans (F-014).
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_diff_json(
    handle: *mut PontusHandle,
    from_scan: i64,
    to_scan: i64,
) -> *mut c_char {
    with_handle(handle, |h| {
        let from = h.store.observations_for_scan(from_scan).ok()?;
        let to = h.store.observations_for_scan(to_scan).ok()?;
        serde_json::to_string(&diff_observations(&from, &to)).ok()
    })
}

/// JSON array of topology edges for a scan (F-009): `[{"from":"…","to":"…"}, …]`.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_topology_json(handle: *mut PontusHandle, scan_id: i64) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.edges_for_scan(scan_id).ok()?).ok())
}

/// JSON array of one scan's host observations (identity, IP, state with open
/// ports + TLS/web/OS), for a scan-scoped inventory view like the heatmap. Using
/// a single scan keeps the view consistent, rather than mixing each host's latest
/// observation across scans with different port coverage.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_observations_json(
    handle: *mut PontusHandle,
    scan_id: i64,
) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.observations_for_scan(scan_id).ok()?).ok())
}

/// JSON array of hosts ranked by exploitation-weighted risk for a scan (F-015):
/// `[{"asset_id":…,"identity_kind":…,"identity_value":…,"ip":…,"risk":…,
/// "vulns":[{"cve_id":…,"cvss":…,"epss":…,"kev":…,"band":…,"score":…}, …]}, …]`,
/// worst host first and, within each host, worst vulnerability first.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_risk_json(handle: *mut PontusHandle, scan_id: i64) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.risk_ranked(scan_id).ok()?).ok())
}

/// JSON array of plugin findings recorded by a scan (F-020):
/// `[{"asset_id":…,"identity":…,"ip":…,"plugin":…,"title":…,"severity":…,
/// "description":…,"metadata":{…}}, …]`.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_findings_json(handle: *mut PontusHandle, scan_id: i64) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.findings_for_scan(scan_id).ok()?).ok())
}

/// Render a scan as a report in `format` ("html", "json", "sarif" or "csv"),
/// returning the document text (F-023). Null on a bad handle, unknown format, or
/// if the scan doesn't exist. Caller frees with [`pontus_string_free`].
///
/// # Safety
/// `handle` must be valid (from [`pontus_open`]) and `format` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_export(
    handle: *mut PontusHandle,
    scan_id: i64,
    format: *const c_char,
) -> *mut c_char {
    if format.is_null() {
        return ptr::null_mut();
    }
    let Ok(fmt) = (unsafe { CStr::from_ptr(format) }).to_str() else {
        return ptr::null_mut();
    };
    let fmt = fmt.to_string();
    with_handle(handle, |h| {
        let report = pontus_core::export::report(&h.store, scan_id).ok()?;
        Some(match fmt.as_str() {
            "html" => pontus_core::export::to_html(&report),
            "json" => pontus_core::export::to_json(&report),
            "sarif" => pontus_core::export::to_sarif(&report),
            "csv" => pontus_core::export::to_csv(&report),
            _ => return None,
        })
    })
}

/// Fetch and verify a plugin registry's index, returning its plugins as a JSON
/// array `[{"name":…,"language":…,"description":…,"file":…,"signature":…}, …]`, or
/// null if the index signature doesn't verify against `pubkey` or the fetch fails
/// (F-026). Needs no store handle. Caller frees.
///
/// # Safety
/// `registry` and `pubkey` must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_registry_index_json(
    registry: *const c_char,
    pubkey: *const c_char,
    timeout_ms: i64,
) -> *mut c_char {
    let (Some(registry), Some(pubkey)) = (unsafe { (cstr(registry), cstr(pubkey)) }) else {
        return ptr::null_mut();
    };
    let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
    into_c_string(
        pontus_core::registry::fetch_index(&registry, &pubkey, timeout)
            .ok()
            .and_then(|idx| serde_json::to_string(&idx.plugins).ok()),
    )
}

/// Install a plugin from a registry into `dir`, verifying its signature against
/// `pubkey`. Returns the installed file path on success, or null if verification
/// fails / the fetch fails — in which case nothing is written (F-026). Needs no
/// store handle. Caller frees.
///
/// # Safety
/// all string arguments must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_registry_install(
    registry: *const c_char,
    name: *const c_char,
    pubkey: *const c_char,
    dir: *const c_char,
    timeout_ms: i64,
) -> *mut c_char {
    let (Some(registry), Some(name), Some(pubkey), Some(dir)) =
        (unsafe { (cstr(registry), cstr(name), cstr(pubkey), cstr(dir)) })
    else {
        return ptr::null_mut();
    };
    let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
    into_c_string(
        pontus_core::registry::install(&registry, &name, &pubkey, std::path::Path::new(&dir), timeout)
            .ok()
            .map(|p| p.to_string_lossy().into_owned()),
    )
}

/// Designate `scan_id` as the baseline this store diffs against (F-014). Returns
/// true on success. This is a metadata write to the GUI's own store — distinct
/// from scanning, which the GUI does by shelling out to the CLI (D-008).
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_set_baseline(handle: *mut PontusHandle, scan_id: i64) -> bool {
    if handle.is_null() {
        return false;
    }
    let handle = unsafe { &*handle };
    handle.store.set_baseline(scan_id).is_ok()
}

/// The designated baseline scan id, or -1 if none is set (or on error).
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_baseline(handle: *mut PontusHandle) -> i64 {
    if handle.is_null() {
        return -1;
    }
    let handle = unsafe { &*handle };
    handle.store.baseline().ok().flatten().unwrap_or(-1)
}

/// JSON of an asset's exposure/risk history (F-034): one point per scan the asset
/// was seen in, oldest first — `[{"scan_id":…,"at":…,"risk":…,"band":…,
/// "vuln_count":…,"open_ports":…,"up":…}, …]`. Caller frees.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_asset_risk_timeline_json(
    handle: *mut PontusHandle,
    asset_id: i64,
) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.asset_risk_timeline(asset_id).ok()?).ok())
}

/// JSON array of the estate-wide TLS certificate inventory (F-042), soonest expiry
/// first: `[{"asset_id":…,"identity":…,"ip":…,"port":…,"subject":…,"not_after":…,
/// "self_signed":…,"protocols":[…],"weak_ciphers":[…],"findings":[…],"grade":…}, …]`.
/// Caller frees.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_certificates_json(handle: *mut PontusHandle) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.certificates().ok()?).ok())
}

/// JSON array of the estate availability summary (F-044): one entry per monitored
/// asset — `[{"asset_id":…,"identity":…,"ip":…,"up":…,"last_checked":…,"samples":…,
/// "uptime":…,"rtt_min":…,"rtt_mean":…,"rtt_max":…}, …]`, worst-uptime first.
/// `window` bounds how many recent samples per asset feed the stats. Caller frees.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_availability_json(
    handle: *mut PontusHandle,
    window: i64,
) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.availability_summary(window).ok()?).ok())
}

/// JSON of an asset's reconciled OS (F-040): every collected OS signal merged into
/// one best guess — `{"family":…,"detail":…|null,"confidence":…,"evidence":[…],
/// "sources":[…]}` — or `null` if the asset has no OS signals. Caller frees.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_reconciled_os_json(
    handle: *mut PontusHandle,
    asset_id: i64,
) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.reconciled_os(asset_id).ok()?).ok())
}

/// JSON of the overview-dashboard summary (F-031): `{"total_assets":…,"up":…,
/// "down":…,"new_since_baseline":…|null,"top_services":[{"service":…,"hosts":…},…],
/// "drift":{"from_scan":…,"to_scan":…,"hosts_new":…,…}|null}`. Caller frees.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_overview_json(handle: *mut PontusHandle) -> *mut c_char {
    with_handle(handle, |h| serde_json::to_string(&h.store.overview().ok()?).ok())
}

/// Set an asset's annotation (F-032): `tags` is a comma-separated list, plus a
/// free-text `note` and `owner`. Empty strings clear those fields (all-empty
/// removes the annotation). Returns true on success. Like the baseline write, this
/// is operator metadata on the GUI's own store — not a scan (D-008).
///
/// # Safety
/// `handle` must be valid (from [`pontus_open`]); `tags`/`note`/`owner` must be
/// valid C strings (null is treated as empty).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_set_annotation(
    handle: *mut PontusHandle,
    asset_id: i64,
    tags: *const c_char,
    note: *const c_char,
    owner: *const c_char,
) -> bool {
    if handle.is_null() {
        return false;
    }
    let handle = unsafe { &*handle };
    let (tags, note, owner) = unsafe { (cstr(tags), cstr(note), cstr(owner)) };
    let tags: Vec<String> = tags
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    handle
        .store
        .set_annotation(asset_id, &tags, &note.unwrap_or_default(), &owner.unwrap_or_default())
        .is_ok()
}

/// JSON of an asset's annotation (F-032): `{"asset_id":…,"tags":[…],"note":…,
/// "owner":…,"updated_at":…}`, or `null` if none is set. Caller frees.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_annotation_json(handle: *mut PontusHandle, asset_id: i64) -> *mut c_char {
    with_handle(handle, |h| {
        serde_json::to_string(&h.store.annotation_for_asset(asset_id).ok()?).ok()
    })
}

/// JSON of an asset's enrichment (F-027): `{"asset_id":…,"ip":…,"asn":…,
/// "asn_name":…,"country":…,"cloud":…,"updated_at":…}`, or `null` if the asset has
/// not been enriched. Caller frees.
///
/// # Safety
/// `handle` must be a valid handle from [`pontus_open`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_enrichment_json(handle: *mut PontusHandle, asset_id: i64) -> *mut c_char {
    with_handle(handle, |h| {
        serde_json::to_string(&h.store.enrichment_for_asset(asset_id).ok()?).ok()
    })
}

/// JSON of the local machine's own network configuration (F-036): interfaces
/// (IP/MAC/netmask) and listening ports. Needs no handle — it queries the host
/// Pontus runs on, not the store.
///
/// # Safety
/// Always safe to call; the returned string must be freed with
/// [`pontus_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_local_config_json() -> *mut c_char {
    into_c_string(serde_json::to_string(&pontus_core::local_config()).ok())
}

/// Free a string returned by this library.
///
/// # Safety
/// `s` must be a pointer returned by a `pontus-ffi` function, freed at most once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pontus_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

// ---- internals ------------------------------------------------------------

/// Run `f` against a borrowed handle, returning its JSON as an owned C string (or
/// null on a null handle / failure).
fn with_handle<F>(handle: *mut PontusHandle, f: F) -> *mut c_char
where
    F: FnOnce(&PontusHandle) -> Option<String>,
{
    if handle.is_null() {
        return ptr::null_mut();
    }
    let handle = unsafe { &*handle };
    into_c_string(f(handle))
}

/// Convert an optional owned string into a heap C string, or null. A string with
/// an interior NUL (which cannot be a C string) also yields null.
fn into_c_string(s: Option<String>) -> *mut c_char {
    match s.and_then(|s| CString::new(s).ok()) {
        Some(c) => c.into_raw(),
        None => ptr::null_mut(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pontus_core::{IdentitySignals, ObservationState};

    fn temp_db() -> std::path::PathBuf {
        // Unique per test binary invocation; process id is enough here.
        std::env::temp_dir().join(format!("pontus-ffi-{}.db", std::process::id()))
    }

    /// Populate a store with one asset across two scans, returning the db path.
    fn seed(path: &std::path::Path) {
        let store = Store::open(path).unwrap();
        let sig = IdentitySignals {
            mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
            ip: Some("192.168.1.5".parse().unwrap()),
            ..Default::default()
        };
        let open_ssh = ObservationState {
            up: true,
            open_ports: vec![
                pontus_core::PortObservation {
                    port: 22,
                    proto: "tcp".to_string(),
                    service: Some("ssh".to_string()),
                    ..Default::default()
                },
                // A TLS port with a captured certificate for the F-042 inventory.
                pontus_core::PortObservation {
                    port: 443,
                    proto: "tcp".to_string(),
                    service: Some("https".to_string()),
                    tls: Some(pontus_core::TlsObservation {
                        protocols: vec!["TLS 1.2".to_string(), "TLS 1.3".to_string()],
                        cert_subject: Some("CN=192.168.1.5".to_string()),
                        cert_not_after: Some(1_800_000_000),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let s1 = store.begin_scan("192.168.1.0/24", "192.168.1.0/24", None).unwrap();
        store.record(&sig, s1, &open_ssh).unwrap();
        store.finish_scan(s1).unwrap();
        let s2 = store.begin_scan("192.168.1.0/24", "192.168.1.0/24", None).unwrap();
        store.record(&sig, s2, &open_ssh).unwrap();
        store.finish_scan(s2).unwrap();
        // A topology edge for scan 1 (F-009).
        store.record_edge(s1, "192.168.1.50", "192.168.1.5").unwrap();
        // A KEV-listed vulnerability on scan 1 for the risk view (F-015).
        let vuln = pontus_core::Vuln {
            cve_id: "CVE-2023-48795".to_string(),
            cvss: Some(5.9),
            epss: Some(0.42),
            kev: true,
            version_matched: true,
        };
        store.record_vuln(s1, 1, 22, &vuln).unwrap();
        // A plugin finding on scan 1 for the findings view (F-020).
        let finding = pontus_core::StoredFinding {
            asset_id: 1,
            plugin: "telnet".to_string(),
            title: "Telnet exposed".to_string(),
            severity: "high".to_string(),
            ..Default::default()
        };
        store.record_finding(s1, &finding).unwrap();
        // Enrichment for the asset (F-027).
        let enr = pontus_core::enrich::Enrichment {
            asn: Some(13335),
            asn_name: Some("CLOUDFLARENET".to_string()),
            country: Some("US".to_string()),
            prefix: Some("1.1.1.0/24".to_string()),
            cloud: Some("Cloudflare".to_string()),
            ..Default::default()
        };
        store.record_enrichment(1, "1.1.1.1", &enr).unwrap();
        // Two agreeing OS signals for the reconciliation view (F-040).
        store
            .record_os_signal(1, &pontus_core::osrecon::OsSignal {
                source: pontus_core::osrecon::OsSource::Passive,
                family: "Linux/Unix".to_string(),
                detail: None,
                confidence: 0.8,
                evidence: "TCP options MSTNW".to_string(),
            })
            .unwrap();
        store
            .record_os_signal(1, &pontus_core::osrecon::OsSignal {
                source: pontus_core::osrecon::OsSource::Credentialed,
                family: "Linux/Unix".to_string(),
                detail: Some("Ubuntu 22.04.4 LTS".to_string()),
                confidence: 0.98,
                evidence: "/etc/os-release: Ubuntu 22.04.4 LTS".to_string(),
            })
            .unwrap();
        // A couple of availability samples for the F-044 monitoring view.
        let sig = IdentitySignals { ip: Some("192.168.1.5".parse().unwrap()), ..Default::default() };
        store.record_availability(&sig, &pontus_core::Sample { up: true, rtt_ms: Some(1.5) }).unwrap();
        store.record_availability(&sig, &pontus_core::Sample { up: true, rtt_ms: Some(2.5) }).unwrap();
    }

    fn read_and_free(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        unsafe { pontus_string_free(ptr) };
        s
    }

    #[test]
    fn registry_index_and_install_over_the_abi() {
        use pontus_core::registry;
        let kp = registry::keygen().unwrap();
        let reg = std::env::temp_dir().join(format!("pontus-ffi-reg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&reg);
        std::fs::create_dir_all(&reg).unwrap();
        std::fs::write(reg.join("demo.lua"), b"function check(t) return {} end").unwrap();
        let file_sig = registry::sign(&kp.secret_hex, b"function check(t) return {} end").unwrap();
        let index = format!(
            "{{\"plugins\":[{{\"name\":\"demo\",\"language\":\"lua\",\"description\":\"d\",\"file\":\"demo.lua\",\"signature\":\"{file_sig}\"}}]}}"
        );
        std::fs::write(reg.join("index.json"), index.as_bytes()).unwrap();
        std::fs::write(reg.join("index.json.sig"), registry::sign(&kp.secret_hex, index.as_bytes()).unwrap()).unwrap();

        let c = |s: &str| CString::new(s).unwrap();
        let reg_c = c(reg.to_str().unwrap());
        let pub_c = c(&kp.public_hex);

        // Index verifies and lists the plugin.
        let json = read_and_free(unsafe { pontus_registry_index_json(reg_c.as_ptr(), pub_c.as_ptr(), 2000) });
        assert!(json.contains("\"demo\"") && json.contains("\"lua\""), "index JSON: {json}");

        // A wrong key → null (refused).
        let wrong = registry::keygen().unwrap();
        let wrong_c = c(&wrong.public_hex);
        assert!(unsafe { pontus_registry_index_json(reg_c.as_ptr(), wrong_c.as_ptr(), 2000) }.is_null());

        // Install writes the verified plugin and returns its path.
        let dest = std::env::temp_dir().join(format!("pontus-ffi-inst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dest);
        let dest_c = c(dest.to_str().unwrap());
        let name_c = c("demo");
        let path = read_and_free(unsafe {
            pontus_registry_install(reg_c.as_ptr(), name_c.as_ptr(), pub_c.as_ptr(), dest_c.as_ptr(), 2000)
        });
        assert!(std::path::Path::new(&path).exists());

        let _ = std::fs::remove_dir_all(&reg);
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn read_surface_round_trips_through_the_abi() {
        let path = temp_db();
        let _ = std::fs::remove_file(&path);
        seed(&path);

        let cpath = CString::new(path.to_str().unwrap()).unwrap();
        let handle = unsafe { pontus_open(cpath.as_ptr()) };
        assert!(!handle.is_null());

        let assets = read_and_free(unsafe { pontus_assets_json(handle) });
        assert!(assets.contains("aa:bb:cc:dd:ee:ff"), "asset identity in JSON: {assets}");
        // The latest observation's open ports surface as Services tokens (F-030).
        assert!(assets.contains("tcp/22 ssh"), "services on summary: {assets}");

        let scans = read_and_free(unsafe { pontus_scans_json(handle, 10) });
        assert!(scans.contains("192.168.1.0/24"));

        // Certificate inventory over the ABI (F-042): the seeded TLS cert on 443.
        let certs = read_and_free(unsafe { pontus_certificates_json(handle) });
        assert!(certs.contains("\"port\":443") && certs.contains("CN=192.168.1.5")
                && certs.contains("\"grade\":\"A\""), "certificate inventory: {certs}");

        // Reconciled OS over the ABI (F-040): the passive + credentialed signals
        // merge to Ubuntu, with an evidence trail. Asset 2 (no signals) → null.
        let os = read_and_free(unsafe { pontus_reconciled_os_json(handle, 1) });
        assert!(os.contains("Ubuntu 22.04.4 LTS") && os.contains("Linux/Unix")
                && os.contains("os-release"), "reconciled OS: {os}");
        assert_eq!(read_and_free(unsafe { pontus_reconciled_os_json(handle, 2) }), "null",
                   "an asset with no OS signals reconciles to null");

        // Availability summary over the ABI (F-044): the asset is up at 100% uptime.
        let avail = read_and_free(unsafe { pontus_availability_json(handle, 100) });
        assert!(avail.contains("\"up\":true") && avail.contains("\"uptime\":1.0")
                && avail.contains("192.168.1.5"), "availability summary: {avail}");

        // Overview summary over the ABI (F-031): one asset, up, exposing tcp/22 ssh.
        let overview = read_and_free(unsafe { pontus_overview_json(handle) });
        assert!(overview.contains("\"total_assets\":1") && overview.contains("\"up\":1"),
                "overview counts: {overview}");
        assert!(overview.contains("tcp/22 ssh"), "top services in overview: {overview}");

        let history = read_and_free(unsafe { pontus_asset_history_json(handle, 1) });
        // Two scans recorded two observations for the one asset.
        assert_eq!(history.matches("observed_at").count(), 2, "history: {history}");

        let diff = read_and_free(unsafe { pontus_diff_json(handle, 1, 2) });
        assert!(diff.contains("Unchanged"), "no drift between identical scans: {diff}");

        let topology = read_and_free(unsafe { pontus_topology_json(handle, 1) });
        assert!(topology.contains("192.168.1.50") && topology.contains("192.168.1.5"),
                "topology edge in JSON: {topology}");

        let obs = read_and_free(unsafe { pontus_observations_json(handle, 1) });
        assert!(obs.contains("aa:bb:cc:dd:ee:ff") && obs.contains("open_ports"),
                "scan 1 observations in JSON: {obs}");

        let risk = read_and_free(unsafe { pontus_risk_json(handle, 1) });
        assert!(risk.contains("CVE-2023-48795") && risk.contains("\"kev\":true"),
                "KEV vulnerability in risk JSON: {risk}");
        assert_eq!(read_and_free(unsafe { pontus_risk_json(handle, 2) }), "[]",
                   "scan with no vulns ranks empty");

        // Asset risk timeline (F-034): two scans → two points; the KEV vuln on
        // scan 1 makes that point's risk dominate (band critical).
        let timeline = read_and_free(unsafe { pontus_asset_risk_timeline_json(handle, 1) });
        assert_eq!(timeline.matches("\"scan_id\"").count(), 2, "one point per scan: {timeline}");
        assert!(timeline.contains("\"band\":\"critical\""), "KEV point is critical: {timeline}");

        let findings = read_and_free(unsafe { pontus_findings_json(handle, 1) });
        assert!(findings.contains("Telnet exposed") && findings.contains("telnet"),
                "plugin finding in JSON: {findings}");
        assert_eq!(read_and_free(unsafe { pontus_findings_json(handle, 2) }), "[]",
                   "scan with no findings is empty");

        // Export the scan in each format (F-023).
        let html_fmt = CString::new("html").unwrap();
        let html = read_and_free(unsafe { pontus_export(handle, 1, html_fmt.as_ptr()) });
        assert!(html.starts_with("<!doctype html>") && html.contains("Pontus scan report"));
        let csv_fmt = CString::new("csv").unwrap();
        let csv = read_and_free(unsafe { pontus_export(handle, 1, csv_fmt.as_ptr()) });
        assert!(csv.contains("asset_id,identity_kind"));
        // An unknown format yields null.
        let bad_fmt = CString::new("pdf").unwrap();
        assert!(unsafe { pontus_export(handle, 1, bad_fmt.as_ptr()) }.is_null());

        // Baseline write/read round-trip (F-014).
        assert_eq!(unsafe { pontus_baseline(handle) }, -1, "no baseline initially");
        assert!(unsafe { pontus_set_baseline(handle, 1) });
        assert_eq!(unsafe { pontus_baseline(handle) }, 1);

        // Annotation write/read round-trip (F-032).
        assert_eq!(read_and_free(unsafe { pontus_annotation_json(handle, 1) }), "null",
                   "no annotation initially");
        let tags = CString::new("prod, prod ,critical").unwrap();
        let note = CString::new("patch Sundays").unwrap();
        let owner = CString::new("netops").unwrap();
        assert!(unsafe { pontus_set_annotation(handle, 1, tags.as_ptr(), note.as_ptr(), owner.as_ptr()) });
        let ann = read_and_free(unsafe { pontus_annotation_json(handle, 1) });
        assert!(ann.contains("\"prod\"") && ann.contains("\"critical\"") && ann.contains("netops"),
                "annotation JSON: {ann}");

        // Enrichment read (F-027): the seeded ASN/owner/country/cloud round-trips.
        let enr = read_and_free(unsafe { pontus_enrichment_json(handle, 1) });
        assert!(enr.contains("13335") && enr.contains("CLOUDFLARENET") && enr.contains("Cloudflare"),
                "enrichment JSON: {enr}");
        // The annotation rides the asset summary too.
        let assets2 = read_and_free(unsafe { pontus_assets_json(handle) });
        assert!(assets2.contains("netops") && assets2.contains("patch Sundays"),
                "annotation on summary: {assets2}");

        unsafe { pontus_close(handle) };
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn null_inputs_are_safe() {
        assert!(unsafe { pontus_open(ptr::null()) }.is_null());
        assert!(unsafe { pontus_assets_json(ptr::null_mut()) }.is_null());
        unsafe { pontus_close(ptr::null_mut()) }; // no-op, must not crash
        unsafe { pontus_string_free(ptr::null_mut()) }; // no-op
    }

    #[test]
    fn version_is_reported() {
        let v = read_and_free(pontus_version());
        assert!(!v.is_empty());
    }

    #[test]
    fn local_config_needs_no_handle() {
        // Queries this machine; every host has a loopback interface.
        let cfg = read_and_free(unsafe { pontus_local_config_json() });
        assert!(cfg.contains("\"interfaces\"") && cfg.contains("\"listening\""), "shape: {cfg}");
        assert!(cfg.contains("\"loopback\":true"), "loopback present: {cfg}");
    }
}
