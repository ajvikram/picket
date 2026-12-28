use serde::{Deserialize, Serialize};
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
}

/// A grounded conclusion a detector drew from one or more events. The optional
/// `explain` is filled in later by the LLM, which never changes the facts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub ts: i64,
    pub level: Level,
    pub title: String,
    pub device: String,
    pub evidence: Vec<String>,
    pub explain: Option<String>,
}

impl Finding {
    pub fn new(level: Level, title: impl Into<String>, device: impl Into<String>, evidence: Vec<String>) -> Self {
        Finding { ts: now(), level, title: title.into(), device: device.into(), evidence, explain: None }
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
