//! OS-guess reconciliation (F-040).
//!
//! Pontus collects OS evidence from several angles: the passive stack + banner
//! fingerprint (F-013), the credentialed SSH `/etc/os-release` (F-022, exact), and
//! — as future sources — SMB/SNMP disclosures. Each is a lossy view on its own.
//! This module merges them into one best-guess OS with a confidence and an
//! **evidence trail**, preferring authoritative (host-volunteered, credentialed)
//! evidence and raising confidence when independent signals agree.
//!
//! Clean-room by construction (C-001): every input is data the host itself
//! volunteered (a stack layout, a banner, its own `os-release`); nothing derives
//! from `nmap-os-db`.

use serde::{Deserialize, Serialize};

/// Where an OS signal came from. The `authority` ordering encodes how much a
/// source is trusted: the host telling us its own `os-release` over an
/// authenticated session beats any inference from packets it emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsSource {
    /// Credentialed SSH `/etc/os-release` — the host's own answer (F-022).
    Credentialed,
    /// SNMP `sysDescr` disclosure (a future source; reconciled if present).
    Snmp,
    /// SMB session OS string (a future source; reconciled if present).
    Smb,
    /// The passive stack + banner fingerprint (F-013).
    Passive,
}

impl OsSource {
    /// Higher = more trustworthy. Credentialed disclosures dominate inferences.
    pub fn authority(self) -> u8 {
        match self {
            OsSource::Credentialed => 3,
            OsSource::Snmp | OsSource::Smb => 2,
            OsSource::Passive => 1,
        }
    }

    /// Stable string used as the storage key and in evidence lines.
    pub fn as_str(self) -> &'static str {
        match self {
            OsSource::Credentialed => "credentialed",
            OsSource::Snmp => "snmp",
            OsSource::Smb => "smb",
            OsSource::Passive => "passive",
        }
    }

    /// Human label for evidence lines.
    pub fn label(self) -> &'static str {
        match self {
            OsSource::Credentialed => "SSH os-release",
            OsSource::Snmp => "SNMP sysDescr",
            OsSource::Smb => "SMB session",
            OsSource::Passive => "Passive fingerprint",
        }
    }

    /// Parse the stored key back into a source (unknown → `Passive`, the weakest).
    pub fn from_key(s: &str) -> OsSource {
        match s {
            "credentialed" => OsSource::Credentialed,
            "snmp" => OsSource::Snmp,
            "smb" => OsSource::Smb,
            _ => OsSource::Passive,
        }
    }
}

/// One OS observation from a single source, normalised to a family plus an
/// optional specific detail (e.g. family `Linux/Unix`, detail `Ubuntu 22.04.4 LTS`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsSignal {
    pub source: OsSource,
    /// Normalised family: "Linux/Unix", "Windows", "*BSD", "macOS", … (see [`os_family`]).
    pub family: String,
    /// A specific label where the source pinned one (distro/version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The source's own confidence in this signal, `0.0..=1.0`.
    pub confidence: f32,
    /// One human-readable line describing what this source saw.
    pub evidence: String,
}

/// The reconciled OS for an asset: one family + best detail, a blended confidence,
/// and an evidence trail (strongest source first).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciledOs {
    pub family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub confidence: f32,
    /// One line per contributing source, ordered by authority (strongest first);
    /// a source that disagrees with the winner is flagged `(conflicts)`.
    pub evidence: Vec<String>,
    /// The source keys that agreed with the winning family.
    pub sources: Vec<String>,
}

impl ReconciledOs {
    /// A compact label: "Linux/Unix (Ubuntu 22.04.4 LTS)" or just the family.
    pub fn label(&self) -> String {
        match &self.detail {
            Some(d) if d == &self.family => self.family.clone(),
            Some(d) if d.starts_with(&self.family) => d.clone(),
            Some(d) => format!("{} ({})", self.family, d),
            None => self.family.clone(),
        }
    }
}

/// Normalise a free-form OS string (a distro name, an `os-release` `PRETTY_NAME`,
/// an SNMP `sysDescr`) into one of Pontus's coarse families. Clean-room keyword
/// mapping over host-volunteered strings (C-001). Falls back to the trimmed input
/// so an unrecognised string is still a usable family.
pub fn os_family(s: &str) -> String {
    let l = s.to_lowercase();
    let has = |k: &str| l.contains(k);
    if has("windows") || has("microsoft") {
        "Windows".to_string()
    } else if has("darwin") || has("mac os") || has("macos") || has("os x") {
        "macOS".to_string()
    } else if has("freebsd") || has("openbsd") || has("netbsd") || has("dragonfly") {
        "*BSD".to_string()
    } else if has("ubuntu")
        || has("debian")
        || has("centos")
        || has("red hat")
        || has("redhat")
        || has("rhel")
        || has("fedora")
        || has("alpine")
        || has("arch")
        || has("suse")
        || has("rocky")
        || has("alma")
        || has("gentoo")
        || has("linux")
        || has("unix")
    {
        "Linux/Unix".to_string()
    } else {
        s.trim().to_string()
    }
}

/// Merge OS signals for one asset into a single reconciled guess, or `None` when
/// there are no signals.
///
/// The winner is the family backed by the highest-authority source (ties broken by
/// that source's own confidence). Confidence starts from the winning source and
/// rises toward certainty for each independent signal that agrees on the family;
/// it is reduced — and the dissenter flagged — when a weaker source disagrees.
pub fn reconcile(signals: &[OsSignal]) -> Option<ReconciledOs> {
    if signals.is_empty() {
        return None;
    }

    // The primary signal decides family + detail: highest authority, then its own
    // confidence, then (for determinism) a longer/more-specific detail.
    let primary = signals
        .iter()
        .enumerate()
        .max_by(|(_, a), (_, b)| {
            a.source
                .authority()
                .cmp(&b.source.authority())
                .then(a.confidence.total_cmp(&b.confidence))
                .then(a.detail.as_ref().map_or(0, |d| d.len()).cmp(&b.detail.as_ref().map_or(0, |d| d.len())))
        })
        .map(|(i, _)| i)?;
    let winner = &signals[primary];
    let family = winner.family.clone();
    let family_lc = family.to_lowercase();

    // Detail: prefer the winner's; otherwise borrow a specific detail from any
    // agreeing source (so a credentialed "Linux/Unix" with no detail can still
    // surface a passive "Ubuntu" if that's all we have — but only when they agree).
    let detail = winner.detail.clone().or_else(|| {
        signals
            .iter()
            .filter(|s| s.family.to_lowercase() == family_lc)
            .find_map(|s| s.detail.clone())
    });

    // Confidence: each agreeing independent source halves the remaining gap to 1.0.
    let mut confidence = winner.confidence;
    let mut agreeing = 0usize;
    let mut conflicts = 0usize;
    for (i, s) in signals.iter().enumerate() {
        if i == primary {
            continue;
        }
        if s.family.to_lowercase() == family_lc {
            confidence += (1.0 - confidence) * 0.5;
            agreeing += 1;
        } else {
            conflicts += 1;
        }
    }
    // A weaker source disagreeing introduces doubt (but never overturns the winner).
    if conflicts > 0 {
        confidence *= 0.85;
    }
    confidence = confidence.clamp(0.0, 0.99);
    let _ = agreeing;

    // Evidence trail: strongest source first; dissenters flagged.
    let mut ordered: Vec<&OsSignal> = signals.iter().collect();
    ordered.sort_by(|a, b| {
        b.source
            .authority()
            .cmp(&a.source.authority())
            .then(b.confidence.total_cmp(&a.confidence))
    });
    let evidence: Vec<String> = ordered
        .iter()
        .map(|s| {
            let agrees = s.family.to_lowercase() == family_lc;
            let pct = (s.confidence * 100.0).round() as u32;
            let flag = if agrees { "" } else { " (conflicts)" };
            format!("{}: {} — {} ({pct}%){flag}", s.source.label(), s.family, s.evidence)
        })
        .collect();

    let mut sources: Vec<String> = signals
        .iter()
        .filter(|s| s.family.to_lowercase() == family_lc)
        .map(|s| s.source.as_str().to_string())
        .collect();
    sources.dedup();

    Some(ReconciledOs { family, detail, confidence, evidence, sources })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(source: OsSource, family: &str, detail: Option<&str>, conf: f32) -> OsSignal {
        OsSignal {
            source,
            family: family.to_string(),
            detail: detail.map(str::to_string),
            confidence: conf,
            evidence: format!("{} evidence", source.as_str()),
        }
    }

    #[test]
    fn family_normalisation_maps_common_strings() {
        assert_eq!(os_family("Ubuntu 22.04.4 LTS"), "Linux/Unix");
        assert_eq!(os_family("Debian GNU/Linux 12"), "Linux/Unix");
        assert_eq!(os_family("Windows Server 2019"), "Windows");
        assert_eq!(os_family("Mac OS X 10.15"), "macOS");
        assert_eq!(os_family("FreeBSD 13.2-RELEASE"), "*BSD");
        assert_eq!(os_family("MikroTik RouterOS"), "MikroTik RouterOS"); // unknown → passthrough
    }

    #[test]
    fn empty_signals_reconcile_to_none() {
        assert!(reconcile(&[]).is_none());
    }

    #[test]
    fn a_lone_passive_signal_passes_through_unchanged() {
        let r = reconcile(&[sig(OsSource::Passive, "Linux/Unix", Some("Ubuntu"), 0.8)]).unwrap();
        assert_eq!(r.family, "Linux/Unix");
        assert_eq!(r.detail.as_deref(), Some("Ubuntu"));
        assert!((r.confidence - 0.8).abs() < 1e-4, "no corroboration → unchanged");
        assert_eq!(r.evidence.len(), 1);
    }

    #[test]
    fn credentialed_dominates_and_agreement_raises_confidence() {
        // Passive says Linux (0.8); the host's own os-release confirms Ubuntu (0.98).
        let r = reconcile(&[
            sig(OsSource::Passive, "Linux/Unix", None, 0.8),
            sig(OsSource::Credentialed, "Linux/Unix", Some("Ubuntu 22.04.4 LTS"), 0.98),
        ])
        .unwrap();
        assert_eq!(r.family, "Linux/Unix");
        assert_eq!(r.detail.as_deref(), Some("Ubuntu 22.04.4 LTS"), "credentialed detail wins");
        assert!(r.confidence > 0.98, "agreement lifts confidence above the strongest signal");
        // Strongest source is listed first in the trail.
        assert!(r.evidence[0].starts_with("SSH os-release"));
        assert_eq!(r.sources.len(), 2);
    }

    #[test]
    fn credentialed_overrules_a_conflicting_passive_but_flags_it() {
        // Passive misreads the stack as Windows; credentialed says Linux — Linux wins.
        let r = reconcile(&[
            sig(OsSource::Passive, "Windows", None, 0.8),
            sig(OsSource::Credentialed, "Linux/Unix", Some("Debian 12"), 0.98),
        ])
        .unwrap();
        assert_eq!(r.family, "Linux/Unix", "authoritative source wins the family");
        assert!(r.confidence < 0.98, "a conflicting signal introduces doubt");
        assert!(
            r.evidence.iter().any(|e| e.contains("Windows") && e.contains("(conflicts)")),
            "the dissenting signal is flagged: {:?}",
            r.evidence
        );
        assert_eq!(r.sources, vec!["credentialed"], "only the winning family's sources");
    }

    #[test]
    fn reconciled_beats_the_single_strongest_signal() {
        // The reversal condition: reconciliation must add value over one signal.
        let passive = sig(OsSource::Passive, "Linux/Unix", None, 0.8);
        let cred = sig(OsSource::Credentialed, "Linux/Unix", Some("Ubuntu 22.04"), 0.9);
        let lone = reconcile(std::slice::from_ref(&cred)).unwrap();
        let both = reconcile(&[passive, cred]).unwrap();
        assert!(both.confidence > lone.confidence, "agreement beats the lone strongest signal");
    }
}
