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
    /// A sweep found a device's open ports or service banner changed.
    Drift,
    /// A sweep matched a device's service banner to a known-vulnerable fingerprint.
    Vuln,
    /// A DHCP server other than the known gateway offered a lease (rogue DHCP).
    RogueDhcp,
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

    /// A stable key for this finding: the title and device. Repeat detections of
    /// the same problem share it, so the engine can dedup and group them.
    pub fn signature(&self) -> String {
        format!("{}|{}", self.title, self.device)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Look,
    Fix,
    Act,
}

/// How much the defender agent may do on its own. Observe: watch only, never
/// act. Suggest: propose each action and wait for the user to approve. Auto:
/// carry out low-risk actions itself, and still propose the risky ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Autonomy {
    Observe,
    #[default]
    Suggest,
    Auto,
}

/// A kind of defensive response the agent can take against a threat. Only
/// `DnsBlock`, `Notify` and `Command` act today; `EgressCut` and `Quarantine`
/// are the containment responses wired in a later phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Sinkhole a domain (NXDOMAIN) so no device can reach it.
    DnsBlock,
    /// Cut a device's traffic to the internet (containment).
    EgressCut,
    /// Isolate a device from the rest of the LAN.
    Quarantine,
    /// Send an alert to the configured webhook.
    Notify,
    /// Run the configured enforcement command.
    Command,
}

/// Where a proposed response is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    /// The agent proposed it; it is waiting in the approvals inbox.
    Proposed,
    /// The user approved it; not yet carried out.
    Approved,
    /// Carried out.
    Executed,
    /// Tried and failed.
    Failed,
    /// The user rejected it.
    Denied,
    /// Carried out, then undone.
    RolledBack,
}

/// One response the agent proposes or takes against a threat. `undo` records how
/// to reverse it, so an action taken automatically stays reversible.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentAction {
    pub id: u64,
    pub ts: i64,
    pub kind: ActionKind,
    /// The domain or device the response targets.
    pub target: String,
    /// Why the agent chose this, in plain language.
    pub reason: String,
    pub status: ActionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
}

impl AgentAction {
    pub fn new(id: u64, kind: ActionKind, target: impl Into<String>, reason: impl Into<String>, status: ActionStatus) -> Self {
        AgentAction { id, ts: now(), kind, target: target.into(), reason: reason.into(), status, undo: None, result: None }
    }
}

/// Where a tracked problem stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Contained,
    Resolved,
}

/// A tracked problem: the findings about one subject, the responses taken
/// against it, and where it stands. The dashboard shows incidents, not raw
/// findings, so the user reads a story with a status instead of a log.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Incident {
    /// The finding signature ("title|device"), so repeat findings of the same
    /// problem fold into one incident.
    pub key: String,
    pub opened: i64,
    pub updated: i64,
    pub device: String,
    pub title: String,
    pub level: Level,
    pub status: IncidentStatus,
    /// How many times this problem has been detected.
    pub count: u32,
    pub findings: Vec<Finding>,
    pub actions: Vec<AgentAction>,
}

impl Incident {
    /// Opens an incident from the finding that first raised it.
    pub fn open(f: Finding) -> Self {
        Incident {
            key: f.signature(),
            opened: f.ts,
            updated: f.ts,
            device: f.device.clone(),
            title: f.title.clone(),
            level: f.level,
            status: IncidentStatus::Open,
            count: 1,
            findings: vec![f],
            actions: Vec::new(),
        }
    }

    /// Records another detection of the same problem: bumps the count and the
    /// time, and raises the level if this one is worse. The evidence of the
    /// first detection is kept; repeats do not grow the list.
    pub fn observe(&mut self, f: Finding) {
        self.updated = f.ts;
        self.count += 1;
        if f.level > self.level {
            self.level = f.level;
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autonomy_defaults_to_suggest() {
        assert_eq!(Autonomy::default(), Autonomy::Suggest);
    }

    #[test]
    fn finding_signature_is_title_and_device() {
        let f = Finding::new(Level::Fix, "Camera has flaws", "10.0.0.233", vec![]);
        assert_eq!(f.signature(), "Camera has flaws|10.0.0.233");
    }

    #[test]
    fn incident_folds_repeat_findings_and_tracks_worst_level() {
        let first = Finding::new(Level::Look, "Device reaching a flagged domain", "10.0.0.5", vec![]);
        let mut inc = Incident::open(first);
        assert_eq!(inc.findings.len(), 1);
        assert_eq!(inc.status, IncidentStatus::Open);

        let worse = Finding::new(Level::Act, "Device reaching a flagged domain", "10.0.0.5", vec![]);
        inc.observe(worse);
        assert_eq!(inc.count, 2);
        assert_eq!(inc.findings.len(), 1);
        assert_eq!(inc.level, Level::Act);
    }

    #[test]
    fn agent_action_starts_proposed_with_no_undo() {
        let a = AgentAction::new(1, ActionKind::DnsBlock, "ads.example.com", "matched tracker list", ActionStatus::Proposed);
        assert_eq!(a.status, ActionStatus::Proposed);
        assert_eq!(a.kind, ActionKind::DnsBlock);
        assert!(a.undo.is_none());
    }
}
