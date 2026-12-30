//! The red team: picket attacking itself to measure what it can catch.
//!
//! A purple-team exercise. Each play is a real attack pattern mapped to a MITRE
//! ATT&CK technique, expressed as the events that attack would produce. The play
//! is replayed through a fresh copy of the real detector, and we record whether
//! the defender raised a finding. The result is an honest coverage read-out:
//! which techniques the defender catches, and where it has a gap.
//!
//! It is pure and offline — no packet is sent and nothing on the network is
//! touched. The "attacker" address is 203.0.113.9 (TEST-NET-3, reserved for
//! documentation), so it can never collide with a real device.

use crate::detect::Detector;
use crate::model::{now, Event, EventKind, Level};
use std::sync::Arc;
use tokio::sync::RwLock;

/// The latest exercise, shared so the dashboard can show it.
pub type SharedExercise = Arc<RwLock<Option<Exercise>>>;

pub fn shared() -> SharedExercise {
    Arc::new(RwLock::new(None))
}

/// Reserved documentation address; never a real device.
const ATTACKER: &str = "203.0.113.9";

#[derive(Clone, serde::Serialize)]
pub struct PlayResult {
    pub name: String,
    pub mitre: String,
    pub desc: String,
    /// Whether the defender raised a finding for this attack.
    pub caught: bool,
    /// The finding's title, or why nothing fired.
    pub outcome: String,
    pub level: Option<Level>,
}

/// One run of the whole catalog, with the coverage it scored.
#[derive(Clone, serde::Serialize)]
pub struct Exercise {
    pub ran: i64,
    pub caught: usize,
    pub total: usize,
    pub results: Vec<PlayResult>,
}

struct Play {
    name: &'static str,
    mitre: &'static str,
    desc: &'static str,
    events: Vec<Event>,
}

fn decoy(port: u16, ts: i64) -> Event {
    let mut e = Event::new(EventKind::HoneypotHit, ATTACKER, format!("decoy:{port}"), "connected to a decoy");
    e.ts = ts;
    e
}

fn open_port(port: u16) -> Event {
    Event::new(EventKind::OpenPort, ATTACKER, format!("{ATTACKER}:{port}"), format!("port {port} is open"))
}

fn dns(domain: &str) -> Event {
    Event::new(EventKind::DnsQuery, ATTACKER, domain, "")
}

/// The attack catalog. The base time keeps the timing-sensitive plays
/// (port scan, automation) inside their detection windows.
fn catalog(base: i64) -> Vec<Play> {
    vec![
        Play {
            name: "Decoy touch",
            mitre: "T1046",
            desc: "A single connection to a honeypot port no real device should reach.",
            events: vec![decoy(23, base)],
        },
        Play {
            name: "Port scan",
            mitre: "T1046",
            desc: "Several decoy ports hit fast from one source — mapping the network.",
            events: vec![decoy(23, base), decoy(80, base + 1), decoy(2323, base + 2)],
        },
        Play {
            name: "Automated probing",
            mitre: "T1595",
            desc: "Machine-paced repeat touches, far faster than a person.",
            events: (0..5).map(|i| decoy(23, base + i)).collect(),
        },
        Play {
            name: "Exposed ADB",
            mitre: "T1210",
            desc: "Android Debug Bridge open on 5555 — lets anyone install apps.",
            events: vec![open_port(5555)],
        },
        Play {
            name: "Exposed Telnet",
            mitre: "T1021",
            desc: "Telnet open on 23 — cleartext remote access.",
            events: vec![open_port(23)],
        },
        Play {
            name: "DGA C2 domain",
            mitre: "T1568.002",
            desc: "A lookup of a high-entropy, vowel-starved auto-generated name.",
            events: vec![dns("xkcdzqmvbwptrfh.com")],
        },
        Play {
            name: "DNS tunneling",
            mitre: "T1048",
            desc: "An oversized DNS label — data smuggled out over DNS.",
            events: vec![dns("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com")],
        },
        Play {
            name: "ARP spoofing (MITM)",
            mitre: "T1557.002",
            desc: "The gateway's hardware address changes — someone impersonating the router.",
            events: vec![Event::new(
                EventKind::ArpSpoof,
                ATTACKER,
                ATTACKER,
                "Gateway 192.168.86.1 changed hardware address, someone may be impersonating your router.",
            )],
        },
        Play {
            name: "Vulnerable service",
            mitre: "T1190",
            desc: "A service banner matching a known-vulnerable fingerprint.",
            events: vec![Event::new(
                EventKind::Vuln,
                ATTACKER,
                format!("{ATTACKER}:23"),
                "Port 23 answers \"BusyBox v1.01 login:\". BusyBox telnet is a default-credential risk.".to_string(),
            )],
        },
        Play {
            // The honest gap: an attacker who pads vowels into a DGA name slips
            // past the entropy rule, which picket keeps loose to avoid false
            // alarms on real hyphenated brand names.
            name: "Evasive DGA (vowel-padded)",
            mitre: "T1568.002",
            desc: "A random domain padded with vowels to dodge the entropy rule — a known blind spot.",
            events: vec![dns("qovelyxinukape.com")],
        },
    ]
}

/// Runs the whole catalog and scores it.
pub fn run() -> Exercise {
    let base = now();
    let mut results = Vec::new();
    let mut caught = 0;
    for play in catalog(base) {
        let mut det = Detector::new(Vec::new());
        let mut finding = None;
        for ev in &play.events {
            if let Some(f) = det.on(ev) {
                finding = Some(f);
            }
        }
        let got = finding.is_some();
        if got {
            caught += 1;
        }
        results.push(PlayResult {
            name: play.name.into(),
            mitre: play.mitre.into(),
            desc: play.desc.into(),
            caught: got,
            outcome: finding.as_ref().map(|f| f.title.clone()).unwrap_or_else(|| "no detection — this attack slipped past".into()),
            level: finding.map(|f| f.level),
        });
    }
    let total = results.len();
    Exercise { ran: now(), caught, total, results }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exercise_catches_the_real_attacks_and_shows_the_gap() {
        let ex = run();
        assert_eq!(ex.total, 10);
        // Every play but the evasive-DGA gap should be caught.
        assert_eq!(ex.caught, 9, "expected 9 of 10 caught");
        let gap = ex.results.iter().find(|r| r.name.starts_with("Evasive")).unwrap();
        assert!(!gap.caught, "the vowel-padded DGA is the known gap");
    }

    #[test]
    fn the_port_scan_play_is_caught_as_a_scan() {
        let ex = run();
        let scan = ex.results.iter().find(|r| r.name == "Port scan").unwrap();
        assert!(scan.caught);
        assert!(scan.outcome.to_lowercase().contains("scan"));
    }

    #[test]
    fn coverage_is_a_fraction_of_the_whole_catalog() {
        let ex = run();
        assert!(ex.caught < ex.total, "coverage should not be a perfect 100% — there is a real gap");
        assert!(ex.caught * 100 / ex.total >= 80, "most techniques should be covered");
    }
}
