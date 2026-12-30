//! The hunt: a proactive sweep that goes looking for trouble instead of waiting
//! for it. On a timer it re-probes every known device, grabs the banner of each
//! open service, and does two things the passive detectors cannot:
//!   - **drift**: compares what the device runs now against a saved baseline and
//!     flags a new open port or a changed service banner — the tell-tale of a
//!     device that was quietly taken over or reconfigured;
//!   - **known flaws**: matches each banner against a small, curated table of
//!     vulnerable fingerprints and flags a match with its CVEs.
//!
//! Read-only, like the scanner: it opens a connection, reads the banner, and
//! drops it. The first sweep only records the baseline, so a fresh install does
//! not alarm on everything at once.

use crate::config::Hunt as Cfg;
use crate::engine::Shared;
use crate::model::{Event, EventKind};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::Sender;

const CONNECT_WAIT: Duration = Duration::from_millis(600);
const READ_WAIT: Duration = Duration::from_millis(1500);
const HTTP_PORTS: [u16; 2] = [80, 8080];

/// One device's fingerprint: the open ports, and the banner of each service that
/// gave one. Serialized to the baseline file between sweeps.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct Fingerprint {
    ports: Vec<u16>,
    banners: BTreeMap<u16, String>,
}

/// A small, curated table of known-vulnerable service banners. Substring match,
/// case-insensitive. Deliberately conservative to avoid false alarms; cameras
/// are left to the RTSP check in the scanner. Extend as needed.
const VULN: &[(&str, &str)] = &[
    ("busybox", "BusyBox telnet is a default-credential and old-CVE risk. Disable telnet and change the default password."),
    ("openssh_5.", "This is a very old OpenSSH (5.x) with published CVEs."),
    ("openssh_6.", "This is an old OpenSSH (6.x) with published CVEs."),
    ("boa/0.", "The Boa web server is unmaintained and has unpatched CVEs."),
    ("lighttpd/1.4.1", "This lighttpd build is old and has published CVEs."),
    ("micro_httpd", "micro_httpd on an IoT device often ships with known flaws."),
    ("goahead", "Old GoAhead web servers have published RCE CVEs."),
];

/// Starts the sweep loop. Does nothing until the config turns it on.
pub fn spawn(cfg: Cfg, shared: Shared, tx: Sender<Event>) {
    if !cfg.enabled {
        return;
    }
    tokio::spawn(async move {
        let period = Duration::from_secs(cfg.sweep_minutes.max(1) * 60);
        let mut baseline = load_baseline();
        let mut first = baseline.is_empty();
        println!("Hunt sweep on, every {} min.", cfg.sweep_minutes.max(1));
        loop {
            // A short wait first, so the scanner has populated the device list.
            tokio::time::sleep(if first { Duration::from_secs(60) } else { period }).await;
            let ips: Vec<Ipv4Addr> = {
                let st = shared.read().await;
                st.devices.iter().filter_map(|d| d.ip.parse().ok()).collect()
            };
            for ip in ips {
                let fp = fingerprint(ip, &cfg.ports).await;
                check_vulns(ip, &fp, &tx).await;
                if !first {
                    if let Some(old) = baseline.get(&ip) {
                        report_drift(ip, old, &fp, &tx).await;
                    }
                }
                baseline.insert(ip, fp);
            }
            save_baseline(&baseline);
            first = false;
        }
    });
}

/// Probes a device: which of the configured ports are open, and the banner of
/// each service that offers one.
async fn fingerprint(ip: Ipv4Addr, ports: &[u16]) -> Fingerprint {
    let mut fp = Fingerprint::default();
    for &port in ports {
        if tokio::time::timeout(CONNECT_WAIT, TcpStream::connect((ip, port))).await.is_ok_and(|r| r.is_ok()) {
            fp.ports.push(port);
            if let Some(b) = grab(ip, port).await {
                fp.banners.insert(port, b);
            }
        }
    }
    fp.ports.sort_unstable();
    fp
}

/// Reads a service's banner. HTTP ports get a HEAD request first; the rest send
/// a banner on connect. Returns a short, printable, trimmed string.
async fn grab(ip: Ipv4Addr, port: u16) -> Option<String> {
    let mut stream = tokio::time::timeout(CONNECT_WAIT, TcpStream::connect((ip, port))).await.ok()?.ok()?;
    if HTTP_PORTS.contains(&port) {
        stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await.ok()?;
    }
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(READ_WAIT, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let line = if HTTP_PORTS.contains(&port) {
        text.lines()
            .find(|l| l.to_lowercase().starts_with("server:"))
            .and_then(|l| l.split_once(':').map(|(_, v)| v))?
            .to_string()
    } else {
        text.lines().next()?.to_string()
    };
    let clean: String = line.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(120).collect();
    let clean = clean.trim().to_string();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Emits a Vuln event for each banner that matches the curated table.
async fn check_vulns(ip: Ipv4Addr, fp: &Fingerprint, tx: &Sender<Event>) {
    for (port, banner) in &fp.banners {
        let low = banner.to_lowercase();
        if let Some((_, note)) = VULN.iter().find(|(sig, _)| low.contains(sig)) {
            let detail = format!("Port {port} answers \"{banner}\". {note}");
            let _ = tx.send(Event::new(EventKind::Vuln, ip.to_string(), format!("{ip}:{port}"), detail)).await;
        }
    }
}

/// Emits a Drift event for each new open port or changed banner.
async fn report_drift(ip: Ipv4Addr, old: &Fingerprint, now: &Fingerprint, tx: &Sender<Event>) {
    for p in &now.ports {
        if !old.ports.contains(p) {
            let detail = format!("Port {p} is open now, and it was not at the last sweep.");
            let _ = tx.send(Event::new(EventKind::Drift, ip.to_string(), ip.to_string(), detail)).await;
        }
    }
    for (p, b) in &now.banners {
        if let Some(ob) = old.banners.get(p) {
            if ob != b {
                let detail = format!("The service on port {p} changed from \"{ob}\" to \"{b}\".");
                let _ = tx.send(Event::new(EventKind::Drift, ip.to_string(), ip.to_string(), detail)).await;
            }
        }
    }
}

fn baseline_path() -> std::path::PathBuf {
    crate::engine::data_dir().join("baseline.json")
}

fn load_baseline() -> BTreeMap<Ipv4Addr, Fingerprint> {
    let Ok(text) = std::fs::read_to_string(baseline_path()) else {
        return BTreeMap::new();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

fn save_baseline(b: &BTreeMap<Ipv4Addr, Fingerprint>) {
    let Ok(json) = serde_json::to_vec_pretty(b) else { return };
    let path = baseline_path();
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(&path, json);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(ports: &[u16], banners: &[(u16, &str)]) -> Fingerprint {
        Fingerprint {
            ports: ports.to_vec(),
            banners: banners.iter().map(|(p, b)| (*p, b.to_string())).collect(),
        }
    }

    #[tokio::test]
    async fn drift_flags_a_new_port() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let old = fp(&[80], &[]);
        let now = fp(&[80, 23], &[]);
        report_drift(Ipv4Addr::new(192, 168, 86, 50), &old, &now, &tx).await;
        let ev = rx.try_recv().expect("a drift event");
        assert!(matches!(ev.kind, EventKind::Drift));
        assert!(ev.detail.contains("Port 23 is open now"));
    }

    #[tokio::test]
    async fn drift_flags_a_changed_banner() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let old = fp(&[22], &[(22, "SSH-2.0-OpenSSH_9.6")]);
        let now = fp(&[22], &[(22, "SSH-2.0-OpenSSH_6.6")]);
        report_drift(Ipv4Addr::new(192, 168, 86, 51), &old, &now, &tx).await;
        let ev = rx.try_recv().expect("a drift event");
        assert!(ev.detail.contains("changed"));
    }

    #[tokio::test]
    async fn vuln_matches_a_known_bad_banner() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let f = fp(&[23], &[(23, "BusyBox v1.01 login:")]);
        check_vulns(Ipv4Addr::new(192, 168, 86, 52), &f, &tx).await;
        let ev = rx.try_recv().expect("a vuln event");
        assert!(matches!(ev.kind, EventKind::Vuln));
        assert!(ev.detail.contains("telnet"));
    }

    #[tokio::test]
    async fn a_clean_banner_raises_nothing() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let f = fp(&[22], &[(22, "SSH-2.0-OpenSSH_9.6")]);
        check_vulns(Ipv4Addr::new(192, 168, 86, 53), &f, &tx).await;
        assert!(rx.try_recv().is_err());
    }
}
