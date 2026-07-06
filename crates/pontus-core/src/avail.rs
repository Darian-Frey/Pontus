//! Availability & latency monitoring (F-044).
//!
//! A lightweight, frequently-run probe measuring each host's reachability and
//! round-trip time, accrued as a per-asset time-series (see the `availability`
//! store table). Distinct from a scan: no ports, no observation — just "is it up,
//! and how far away is it," so the daemon can run it on a fast cadence and alert on
//! a host going down or latency creeping past a threshold.
//!
//! The probe prefers a native ICMP echo (accurate RTT; needs `CAP_NET_RAW`) and
//! falls back to an unprivileged TCP-connect timing when raw sockets are denied.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// One reachability measurement: whether the host answered and, if so, its RTT.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub up: bool,
    /// Round-trip time in milliseconds, or `None` when the host was down (or up but
    /// the timing was unavailable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
}

impl Sample {
    fn up(rtt: Duration) -> Self {
        Sample { up: true, rtt_ms: Some(rtt.as_secs_f64() * 1000.0) }
    }
    const DOWN: Sample = Sample { up: false, rtt_ms: None };
}

/// Ports tried, in order, by the unprivileged TCP-connect fallback. A successful
/// connect *or* a refusal both prove the host is up (the packet round-tripped);
/// only a timeout on every port reads as down.
const FALLBACK_PORTS: [u16; 4] = [443, 80, 22, 3389];

/// Probe `ip` once: a native ICMP echo when we hold `CAP_NET_RAW`, otherwise a
/// TCP-connect timing. Never errors — an unreachable host is simply `down`.
pub async fn probe(ip: IpAddr, timeout: Duration) -> Sample {
    match crate::discovery::icmp::echo_rtt(ip, timeout).await {
        Ok(Some(rtt)) => Sample::up(rtt),
        Ok(None) => Sample::DOWN,
        // No raw-socket privilege → fall back to an unprivileged TCP-connect probe.
        Err(e) if e.is_privilege() => tcp_probe(ip, timeout).await,
        Err(_) => Sample::DOWN,
    }
}

/// Unprivileged reachability: time a TCP connect to a handful of common ports. A
/// connect or a refusal (both a full round-trip) → up; all-timeout → down.
async fn tcp_probe(ip: IpAddr, timeout: Duration) -> Sample {
    // Split the budget across the ports so the whole probe still fits `timeout`.
    let per_port = (timeout / FALLBACK_PORTS.len() as u32).max(Duration::from_millis(100));
    tokio::task::spawn_blocking(move || {
        for port in FALLBACK_PORTS {
            let addr = SocketAddr::new(ip, port);
            let started = Instant::now();
            match std::net::TcpStream::connect_timeout(&addr, per_port) {
                Ok(_) => return Sample::up(started.elapsed()),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    return Sample::up(started.elapsed());
                }
                _ => continue, // timeout / unreachable — try the next port
            }
        }
        Sample::DOWN
    })
    .await
    .unwrap_or(Sample::DOWN)
}

/// Summary statistics over a window of an asset's samples (F-044), for the
/// availability view — uptime fraction plus RTT min/mean/max over the up samples.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvailStats {
    pub samples: usize,
    pub up: usize,
    /// Fraction of samples the host answered, `0.0..=1.0`.
    pub uptime: f64,
    pub rtt_min: Option<f64>,
    pub rtt_mean: Option<f64>,
    pub rtt_max: Option<f64>,
}

/// Compute uptime + RTT statistics over `samples` (order-independent).
pub fn stats(samples: &[Sample]) -> AvailStats {
    let n = samples.len();
    let up = samples.iter().filter(|s| s.up).count();
    let rtts: Vec<f64> = samples.iter().filter_map(|s| s.rtt_ms).collect();
    let (min, mean, max) = if rtts.is_empty() {
        (None, None, None)
    } else {
        let sum: f64 = rtts.iter().sum();
        (
            Some(rtts.iter().copied().fold(f64::INFINITY, f64::min)),
            Some(sum / rtts.len() as f64),
            Some(rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max)),
        )
    };
    AvailStats {
        samples: n,
        up,
        uptime: if n == 0 { 0.0 } else { up as f64 / n as f64 },
        rtt_min: min,
        rtt_mean: mean,
        rtt_max: max,
    }
}

/// The kind of availability transition worth alerting on (F-044).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// The host was up and is now down.
    WentDown,
    /// The host's RTT crossed above the latency threshold, having been under it.
    LatencyBreached,
}

/// Detect an alert-worthy transition from an asset's two most recent samples
/// (`latest` first, `previous` second), given an optional latency threshold in ms.
///
/// Fires **only on the crossing**, so a host that stays down (or stays slow) does
/// not re-alert every run — "exactly once" falls out of comparing consecutive
/// samples, exactly as the drift alerts do (F-019). With no previous sample (the
/// first measurement) nothing fires, so a fresh monitor doesn't flood.
pub fn transition(latest: Sample, previous: Option<Sample>, latency_ms: Option<f64>) -> Option<Transition> {
    let previous = previous?;
    // Host-down: up → down.
    if previous.up && !latest.up {
        return Some(Transition::WentDown);
    }
    // Latency breach: both up, RTT crosses from at-or-under to over the threshold.
    if let (Some(threshold), true, true) = (latency_ms, latest.up, previous.up) {
        if let (Some(now), Some(before)) = (latest.rtt_ms, previous.rtt_ms) {
            if now > threshold && before <= threshold {
                return Some(Transition::LatencyBreached);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(rtt: f64) -> Sample {
        Sample { up: true, rtt_ms: Some(rtt) }
    }

    #[test]
    fn stats_summarise_uptime_and_rtt() {
        let s = stats(&[up(10.0), up(20.0), Sample::DOWN, up(30.0)]);
        assert_eq!(s.samples, 4);
        assert_eq!(s.up, 3);
        assert!((s.uptime - 0.75).abs() < 1e-9);
        assert_eq!(s.rtt_min, Some(10.0));
        assert_eq!(s.rtt_max, Some(30.0));
        assert!((s.rtt_mean.unwrap() - 20.0).abs() < 1e-9);
    }

    #[test]
    fn empty_stats_are_zeroed() {
        let s = stats(&[]);
        assert_eq!(s.samples, 0);
        assert_eq!(s.uptime, 0.0);
        assert!(s.rtt_mean.is_none());
    }

    #[test]
    fn down_transition_fires_once_on_the_edge() {
        // up → down fires; down → down (still down) does not.
        assert_eq!(transition(Sample::DOWN, Some(up(5.0)), None), Some(Transition::WentDown));
        assert_eq!(transition(Sample::DOWN, Some(Sample::DOWN), None), None);
    }

    #[test]
    fn first_sample_never_fires() {
        assert_eq!(transition(Sample::DOWN, None, None), None);
        assert_eq!(transition(up(999.0), None, Some(10.0)), None);
    }

    #[test]
    fn latency_breach_fires_only_on_the_upward_crossing() {
        let threshold = Some(100.0);
        // under → over: fires.
        assert_eq!(transition(up(150.0), Some(up(50.0)), threshold), Some(Transition::LatencyBreached));
        // over → over: already breached, no re-fire.
        assert_eq!(transition(up(150.0), Some(up(130.0)), threshold), None);
        // under → under: fine.
        assert_eq!(transition(up(50.0), Some(up(40.0)), threshold), None);
        // no threshold configured: never a latency alert.
        assert_eq!(transition(up(150.0), Some(up(50.0)), None), None);
    }
}
