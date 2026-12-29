use crate::model::{Event, EventKind, Finding, Level};
use std::collections::HashMap;

const TEMPO_WINDOW: i64 = 10;
const TEMPO_HITS: usize = 5;

/// Carries the little state the rules need between events: the timing of recent
/// decoy hits per source (for the automation heuristic), and the domains to flag
/// in the DNS log.
#[derive(Default)]
pub struct Detector {
    decoy_hits: HashMap<String, Vec<i64>>,
    dns_watch: Vec<String>,
}

impl Detector {
    pub fn new(dns_watch: Vec<String>) -> Self {
        Detector { decoy_hits: HashMap::new(), dns_watch }
    }

    /// Turns one event into at most one grounded finding using fixed rules.
    /// No model runs here: the decision is deterministic and carries evidence.
    pub fn on(&mut self, ev: &Event) -> Option<Finding> {
        match ev.kind {
            EventKind::HoneypotHit => Some(self.on_decoy(ev)),
            EventKind::OpenPort => risky_port(ev),
            EventKind::DnsQuery => self.on_dns(ev),
            EventKind::CameraRisk => Some(camera_finding(ev)),
            EventKind::DeviceSeen => None,
        }
    }

    fn on_dns(&self, ev: &Event) -> Option<Finding> {
        let domain = &ev.dst;
        let hit = self.dns_watch.iter().find(|w| domain.contains(w.as_str()))?;
        Some(Finding::new(
            Level::Fix,
            format!("{} looked up a watched domain", ev.src),
            ev.src.clone(),
            vec![format!("{} asked DNS for {domain} (matches watch: {hit}).", ev.src)],
        ))
    }

    fn on_decoy(&mut self, ev: &Event) -> Finding {
        let hits = self.decoy_hits.entry(ev.src.clone()).or_default();
        hits.push(ev.ts);
        hits.retain(|&t| ev.ts - t <= TEMPO_WINDOW);
        let rapid = hits.len() >= TEMPO_HITS;

        let mut evidence = vec![
            format!("{} touched a decoy that no real device should reach.", ev.src),
            ev.detail.clone(),
        ];
        if rapid {
            evidence.push(format!("{} decoy touches in under {TEMPO_WINDOW}s — machine-paced, not a person.", hits.len()));
            Finding::new(Level::Act, format!("{} is probing your network automatically", ev.src), ev.src.clone(), evidence)
        } else {
            Finding::new(Level::Act, format!("{} touched a decoy device", ev.src), ev.src.clone(), evidence)
        }
    }
}

/// A camera whose video service names software with published flaws. Modelled
/// on the Hipcam/Hi3510 family, where fixes are rare.
fn camera_finding(ev: &Event) -> Finding {
    Finding::new(
        Level::Fix,
        format!("{} is a camera with known security holes", ev.src),
        ev.src.clone(),
        vec![
            format!("Its video service calls itself \"{}\".", ev.detail),
            "Flaws are published for cameras with that software: CVE-2022-38970, CVE-2023-50685 and CVE-2024-5096.".into(),
        ],
    )
}

fn risky_port(ev: &Event) -> Option<Finding> {
    let port = ev.dst.rsplit(':').next()?.parse::<u16>().ok()?;
    let (level, what) = match port {
        5555 => (Level::Act, "Android debugging, which lets anyone install apps"),
        23 | 2323 => (Level::Fix, "Telnet, an old way in that sends everything in the clear"),
        _ => return None,
    };
    Some(Finding::new(
        level,
        format!("{} has a risky door open", ev.src),
        ev.src.clone(),
        vec![format!("Port {port} is open on {}: {what}.", ev.src)],
    ))
}
