/*
 * pontus.h — C-ABI surface over pontus-core (D-001).
 *
 * The GUI links the `pontus_ffi` shared library and includes this header.
 * All read views are returned as JSON strings (UTF-8, NUL-terminated).
 *
 * Ownership:
 *   - Every char* returned here is allocated by Rust; free it with
 *     pontus_string_free(), never with free().
 *   - The handle from pontus_open() must be released with pontus_close().
 *   - A NULL return means the call failed.
 *   - All functions are NULL-safe.
 */
#ifndef PONTUS_H
#define PONTUS_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque store handle. */
typedef struct PontusHandle PontusHandle;

/* Open (creating if absent) a store at db_path. NULL on failure. */
PontusHandle *pontus_open(const char *db_path);

/* Close a handle from pontus_open(). */
void pontus_close(PontusHandle *handle);

/* Library version string. Caller frees with pontus_string_free(). */
char *pontus_version(void);

/* JSON array of all assets. Caller frees with pontus_string_free(). */
char *pontus_assets_json(PontusHandle *handle);

/* JSON array of the most recent `limit` scans. Caller frees. */
char *pontus_scans_json(PontusHandle *handle, long long limit);

/* JSON array of one asset's observation history (newest first). Caller frees. */
char *pontus_asset_history_json(PontusHandle *handle, long long asset_id);

/* JSON array of per-host changes between two scans. Caller frees. */
char *pontus_diff_json(PontusHandle *handle, long long from_scan, long long to_scan);

/* JSON array of topology edges for a scan: [{"from":"..","to":".."}, ..]. Caller frees. */
char *pontus_topology_json(PontusHandle *handle, long long scan_id);

/* JSON array of hosts ranked by exploitation-weighted risk for a scan (worst
 * first), each with its vulnerabilities worst first. Caller frees. */
char *pontus_risk_json(PontusHandle *handle, long long scan_id);

/* JSON array of one scan's host observations (identity, IP, state). Caller frees. */
char *pontus_observations_json(PontusHandle *handle, long long scan_id);

/* JSON array of one scan's plugin findings (identity, plugin, severity, title,
 * description, metadata). Caller frees. */
char *pontus_findings_json(PontusHandle *handle, long long scan_id);

/* Render a scan as a report in `format` ("html", "json", "sarif" or "csv").
 * Returns the document text, or NULL on a bad handle/format/unknown scan.
 * Caller frees. */
char *pontus_export(PontusHandle *handle, long long scan_id, const char *format);

/* Fetch + verify a plugin registry index; returns its plugins as a JSON array, or
 * NULL if the index signature doesn't verify. Needs no handle. Caller frees. */
char *pontus_registry_index_json(const char *registry, const char *pubkey, long long timeout_ms);

/* Install a plugin from a registry into `dir`, verifying its signature. Returns
 * the installed file path, or NULL if verification/fetch fails (nothing written).
 * Needs no handle. Caller frees. */
char *pontus_registry_install(const char *registry, const char *name,
                              const char *pubkey, const char *dir, long long timeout_ms);

/* JSON of the local machine's network configuration (interfaces + listening
 * ports). Needs no handle — it queries the host Pontus runs on. Caller frees. */
char *pontus_local_config_json(void);

/* JSON of an asset's exposure/risk history (F-034): one point per scan the asset
 * was seen in (oldest first), each with the composite risk, band, vuln count, open
 * port count and up/down. Caller frees. */
char *pontus_asset_risk_timeline_json(PontusHandle *handle, long long asset_id);

/* JSON array of the estate-wide TLS certificate inventory (F-042), soonest expiry
 * first — one entry per certificate with subject/expiry/grade/findings. Caller
 * frees. */
char *pontus_certificates_json(PontusHandle *handle);

/* JSON of an asset's reconciled OS (F-040): every collected OS signal merged into
 * one best guess with a confidence and an evidence trail, or "null" if the asset
 * has no OS signals. Caller frees. */
char *pontus_reconciled_os_json(PontusHandle *handle, long long asset_id);

/* JSON array of the estate availability summary (F-044): per monitored asset, its
 * latest status and uptime/RTT statistics over the recent `window` samples,
 * worst-uptime first. Caller frees. */
char *pontus_availability_json(PontusHandle *handle, long long window);

/* JSON of the overview-dashboard summary (F-031): total/up/down asset counts,
 * new-since-baseline, most-exposed services and recent drift. Caller frees. */
char *pontus_overview_json(PontusHandle *handle);

/* Set an asset's annotation (F-032): tags is a comma-separated list, plus a note
 * and owner. Empty fields clear; all-empty removes the annotation. NULL is treated
 * as empty. Returns true on success. */
bool pontus_set_annotation(PontusHandle *handle, long long asset_id,
                           const char *tags, const char *note, const char *owner);

/* JSON of an asset's annotation ({tags, note, owner, updated_at}) or the literal
 * "null" if none is set. Caller frees. */
char *pontus_annotation_json(PontusHandle *handle, long long asset_id);

/* JSON of an asset's enrichment ({asn, asn_name, country, cloud, ip, updated_at})
 * or the literal "null" if the asset has not been enriched (F-027). Caller frees. */
char *pontus_enrichment_json(PontusHandle *handle, long long asset_id);

/* Designate a scan as the baseline to diff against. Returns true on success. */
bool pontus_set_baseline(PontusHandle *handle, long long scan_id);

/* The designated baseline scan id, or -1 if none is set. */
long long pontus_baseline(PontusHandle *handle);

/* Free a string returned by this library. */
void pontus_string_free(char *s);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* PONTUS_H */
