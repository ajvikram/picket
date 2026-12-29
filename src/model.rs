use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{SystemTime, UNIX_EPOCH};

/// Something a collector observed on the network. Collectors only produce
/// events; they never decide whether an event matters.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub ts: i64,
    pub src: String,
    pub dst: String,
    pub kind: EventKind,
    pub detail: String,
}

impl Event {
    pub fn new(kind: EventKind, src: impl Into<String>, dst: impl Into<String>, detail: impl Into<String>) -> Self {
        Event { ts: now(), src: src.into(), dst: dst.into(), kind, detail: detail.into() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A decoy service was touched. Suspicious by construction.
    HoneypotHit,
    /// A reachable port was found during a scan.
    OpenPort,
    /// A device answered during a scan.
    DeviceSeen,
    /// A DNS lookup was observed (optional collector).
    DnsQuery,
    /// A camera running software with published flaws was found.
    CameraRisk,
    /// The ARP cache shows a sign of spoofing (a MAC claiming an address).
    ArpSpoof,
}

/// A grounded conclusion a detector drew from one or more events. The optional
/// `explain` is filled in later by the LLM, which never changes the facts.
/// `advice` is a fixed, plain-language recommended action; `domain` names the
/// domain the finding is about, when one applies, so the dashboard can offer a
/// block control for it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub ts: i64,
    pub level: Level,
    pub title: String,
    pub device: String,
    pub evidence: Vec<String>,
    pub explain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

impl Finding {
    pub fn new(level: Level, title: impl Into<String>, device: impl Into<String>, evidence: Vec<String>) -> Self {
        Finding { ts: now(), level, title: title.into(), device: device.into(), evidence, explain: None, advice: None, domain: None }
    }

    /// Attaches the recommended action shown under the finding.
    pub fn advise(mut self, advice: impl Into<String>) -> Self {
        self.advice = Some(advice.into());
        self
    }

    /// Marks the domain this finding concerns, so the dashboard can offer to
    /// block it.
    pub fn on_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Look,
    Fix,
    Act,
}

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Best-effort primary IPv4 of this host, so the scanner can skip itself and the
/// engine can ignore decoy touches that are really this machine's own traffic.
/// Connecting a UDP socket sends nothing; it only picks the default-route source.
pub fn own_ip() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

/// A random hex secret for the local page, from the OS random source.
pub fn random_key() -> String {
    use std::io::Read;
    let mut buf = [0u8; 16];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).is_ok() {
        return buf.iter().map(|b| format!("{b:02x}")).collect();
    }
    format!("{:016x}", now() as u64)
}
