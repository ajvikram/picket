use crate::model::{Event, EventKind, Finding, Level};
use std::collections::{HashMap, HashSet};

const TEMPO_WINDOW: i64 = 10;
const TEMPO_HITS: usize = 5;
const SCAN_WINDOW: i64 = 20;
const SCAN_PORTS: usize = 3;

/// Carries the little state the rules need between events: the timing of recent
/// decoy hits per source (automation heuristic), the distinct decoy ports each
/// source has touched (port-scan detection), the domains to flag in the DNS log,
/// and the C2-style domains already reported (so each is flagged once).
#[derive(Default)]
pub struct Detector {
    decoy_hits: HashMap<String, Vec<i64>>,
    scan_ports: HashMap<String, Vec<(i64, u16)>>,
    c2_seen: HashSet<String>,
    dns_watch: Vec<String>,
}

impl Detector {
    pub fn new(dns_watch: Vec<String>) -> Self {
        Detector { dns_watch, ..Default::default() }
    }

    /// Turns one event into at most one grounded finding using fixed rules.
    /// No model runs here: the decision is deterministic and carries evidence.
    pub fn on(&mut self, ev: &Event) -> Option<Finding> {
        match ev.kind {
            EventKind::HoneypotHit => Some(self.on_decoy(ev)),
            EventKind::OpenPort => risky_port(ev),
            EventKind::DnsQuery => self.on_dns(ev),
            EventKind::CameraRisk => Some(camera_finding(ev)),
            EventKind::ArpSpoof => Some(arp_finding(ev)),
            EventKind::Drift => Some(drift_finding(ev)),
            EventKind::Vuln => Some(vuln_finding(ev)),
            EventKind::RogueDhcp => Some(rogue_dhcp_finding(ev)),
            EventKind::DeviceSeen => None,
        }
    }

    fn on_dns(&mut self, ev: &Event) -> Option<Finding> {
        let domain = &ev.dst;
        if let Some(hit) = self.dns_watch.iter().find(|w| domain.contains(w.as_str())) {
            return Some(
                Finding::new(
                    Level::Fix,
                    format!("{} looked up a watched domain", ev.src),
                    ev.src.clone(),
                    vec![format!("{} asked DNS for {domain} (matches watch: {hit}).", ev.src)],
                )
                .advise("You asked picket to watch this name. If that device should not be reaching it, block the domain below.")
                .on_domain(domain.clone()),
            );
        }
        if let Some((level, title, evidence, advice)) = dns_c2(domain) {
            if self.c2_seen.insert(domain.clone()) {
                return Some(Finding::new(level, title, domain.clone(), evidence).advise(advice).on_domain(domain.clone()));
            }
        }
        None
    }

    fn on_decoy(&mut self, ev: &Event) -> Finding {
        let hits = self.decoy_hits.entry(ev.src.clone()).or_default();
        hits.push(ev.ts);
        hits.retain(|&t| ev.ts - t <= TEMPO_WINDOW);
        let rapid = hits.len() >= TEMPO_HITS;

        let distinct = if let Some(port) = ev.dst.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
            let seen = self.scan_ports.entry(ev.src.clone()).or_default();
            seen.push((ev.ts, port));
            seen.retain(|&(t, _)| ev.ts - t <= SCAN_WINDOW);
            seen.iter().map(|&(_, p)| p).collect::<HashSet<u16>>().len()
        } else {
            0
        };

        let mut evidence = vec![
            format!("{} touched a decoy that no real device should reach.", ev.src),
            ev.detail.clone(),
        ];
        if distinct >= SCAN_PORTS {
            evidence.push(format!("{} hit {distinct} different decoy ports in under {SCAN_WINDOW}s — a port scan, how an attacker maps your network.", ev.src));
            Finding::new(Level::Act, format!("{} is scanning your network", ev.src), ev.src.clone(), evidence)
                .advise("Nothing on your network should touch a decoy. Find this device and take it off the network.")
        } else if rapid {
            evidence.push(format!("{} decoy touches in under {TEMPO_WINDOW}s — machine-paced, not a person.", hits.len()));
            Finding::new(Level::Act, format!("{} is probing your network automatically", ev.src), ev.src.clone(), evidence)
                .advise("Nothing on your network should touch a decoy. Find this device and take it off the network.")
        } else {
            Finding::new(Level::Act, format!("{} touched a decoy device", ev.src), ev.src.clone(), evidence)
                .advise("Find out what this device is — nothing legitimate reaches a decoy.")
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
    .advise("Update the camera's firmware. If there is no update, keep it off the internet.")
}

fn risky_port(ev: &Event) -> Option<Finding> {
    let port = ev.dst.rsplit(':').next()?.parse::<u16>().ok()?;
    let (level, what, advice) = match port {
        5555 => (Level::Act, "Android debugging, which lets anyone install apps", "Turn off ADB / USB debugging on this device now."),
        23 | 2323 => (Level::Fix, "Telnet, an old way in that sends everything in the clear", "Turn off Telnet on this device and use SSH instead."),
        _ => return None,
    };
    Some(
        Finding::new(
            level,
            format!("{} has a risky door open", ev.src),
            ev.src.clone(),
            vec![format!("Port {port} is open on {}: {what}.", ev.src)],
        )
        .advise(advice),
    )
}

/// Registrable domains whose operator we trust not to tunnel data, and which
/// legitimately use long or random-looking hostnames (cloud, CDN, device
/// telemetry). A name under one of these skips the tunneling / DGA heuristic:
/// you cannot smuggle data out through a domain whose nameservers you do not
/// control, so an oversized label here is a false alarm, not exfiltration.
const TRUSTED_SUFFIXES: &[&str] = &[
    "a2z.com",              // Amazon device services
    "amazonaws.com",        // AWS
    "cloudfront.net",       // AWS CloudFront CDN
    "run.app",              // Google Cloud Run
    "googleusercontent.com", // Google
    "1e100.net",            // Google infrastructure
    "googlevideo.com",      // Google / YouTube
    "akadns.net",           // Akamai
    "akamaiedge.net",       // Akamai CDN
    "akamai.net",           // Akamai
    "apple-dns.net",        // Apple
    "aaplimg.com",          // Apple
    "icloud.com",           // Apple
    "windows.net",          // Azure
    "azureedge.net",        // Azure CDN
    "fastly.net",           // Fastly CDN
];

/// True when `d` is exactly a trusted suffix or a sub-name of one (on a label
/// boundary, so "evila2z.com" does not match "a2z.com").
pub(crate) fn under_trusted(d: &str) -> bool {
    TRUSTED_SUFFIXES.iter().any(|s| {
        d == *s || (d.len() > s.len() && d.ends_with(s) && d.as_bytes()[d.len() - s.len() - 1] == b'.')
    })
}

/// Flags DNS names that look like command-and-control: oversized or deeply
/// nested names (data smuggled out over DNS), and high-entropy registrable names
/// (auto-generated domains malware uses to find its controller).
fn dns_c2(domain: &str) -> Option<(Level, String, Vec<String>, &'static str)> {
    let d = domain.trim_end_matches('.');
    if d.len() < 8 || d.ends_with(".arpa") || under_trusted(d) {
        return None;
    }
    let labels: Vec<&str> = d.split('.').collect();
    let longest = labels.iter().map(|l| l.len()).max().unwrap_or(0);
    // A long single label (encoded data) or an extreme total length is the real
    // tunneling signal. Label COUNT alone is not: cloud names nest deeply
    // (region.service.prod.account...) and are perfectly legitimate.
    if longest > 40 || d.len() > 100 {
        return Some((
            Level::Fix,
            format!("Possible DNS tunneling: {d}"),
            vec![
                format!("{d} is an unusually large DNS name ({} characters, {} labels).", d.len(), labels.len()),
                "Oversized or deeply nested lookups are how data is smuggled out over DNS.".into(),
            ],
            "Block this domain below, then find the device making these lookups and clean it.",
        ));
    }
    let reg = labels.get(labels.len().checked_sub(2)?)?;
    // A DGA label is a single random token: no hyphen, and starved of vowels.
    // Human-chosen names break on one of those — hyphenated multi-word brands
    // (browser-intake-datadoghq) and ordinary words carry the vowels a person's
    // name has — so the high-entropy test alone over-fires on them.
    if reg.len() >= 14 && !reg.contains('-') && entropy(reg) >= 3.8 && vowel_ratio(reg) < 0.30 {
        return Some((
            Level::Look,
            format!("Unusual domain: {d}"),
            vec![
                format!("The name \"{reg}\" looks machine-generated (high-entropy, few vowels), not a word a person would register."),
                "Malware reaches auto-generated domains like this to find its controller.".into(),
            ],
            "Keep an eye on it. If it keeps appearing, block the domain below.",
        ));
    }
    None
}

/// Share of vowels in a label. Machine-generated names skimp on vowels; words a
/// person would register do not.
fn vowel_ratio(s: &str) -> f64 {
    let n = s.chars().count();
    if n == 0 {
        return 1.0;
    }
    let v = s.chars().filter(|c| "aeiou".contains(c.to_ascii_lowercase())).count();
    v as f64 / n as f64
}

/// Shannon entropy of a label, in bits per character, to spot machine-made names.
fn entropy(s: &str) -> f64 {
    let mut counts: HashMap<char, u32> = HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    let n = s.chars().count() as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// A sign of ARP spoofing reported by the ARP watch.
fn arp_finding(ev: &Event) -> Finding {
    Finding::new(
        Level::Act,
        "Possible ARP spoofing on your network",
        ev.src.clone(),
        vec![
            ev.detail.clone(),
            "A device claiming an address that is not its own is a classic man-in-the-middle move.".into(),
        ],
    )
    .advise("Treat it as a possible man-in-the-middle. Restart your router and unplug suspect devices one at a time to find it.")
}

/// A sweep saw a device's open ports or service change since last time: worth a
/// look, because a device that was not serving before suddenly is.
fn drift_finding(ev: &Event) -> Finding {
    Finding::new(
        Level::Look,
        format!("{} changed what it is running", ev.src),
        ev.src.clone(),
        vec![ev.detail.clone()],
    )
    .advise("If you did not change this device, find out why a new service appeared on it.")
}

/// A sweep matched a device's banner to a known-vulnerable fingerprint.
fn vuln_finding(ev: &Event) -> Finding {
    Finding::new(
        Level::Fix,
        format!("{} runs software with known flaws", ev.src),
        ev.src.clone(),
        vec![ev.detail.clone()],
    )
    .advise("Update this device's firmware or software. If there is no update, keep it off the internet.")
}

/// Decides whether lookup timestamps for one (device, domain) pair arrive on a
/// steady clock — the signature of an automated beacon or malware heartbeat, not
/// human-driven traffic. `times` is newest-first. Returns the mean interval in
/// seconds when the timing is regular enough to report.
pub(crate) fn beacon(times: &[i64]) -> Option<u64> {
    const MIN_SAMPLES: usize = 6;
    const MIN_INTERVAL: f64 = 60.0;
    const MAX_INTERVAL: f64 = 3600.0;
    const MAX_COV: f64 = 0.12;
    if times.len() < MIN_SAMPLES {
        return None;
    }
    let gaps: Vec<f64> = times.windows(2).map(|w| (w[0] - w[1]).abs() as f64).filter(|&g| g > 0.0).collect();
    if gaps.len() < MIN_SAMPLES - 1 {
        return None;
    }
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&mean) {
        return None;
    }
    let var = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
    let cov = var.sqrt() / mean;
    (cov <= MAX_COV).then_some(mean.round() as u64)
}

/// A DHCP server other than the gateway handed out a lease: a classic
/// man-in-the-middle that quietly points your devices at an attacker's DNS or
/// router. `ev.src` is the rogue server, `ev.detail` explains.
fn rogue_dhcp_finding(ev: &Event) -> Finding {
    Finding::new(
        Level::Act,
        format!("A rogue DHCP server is running: {}", ev.src),
        ev.src.clone(),
        vec![
            format!("{} offered your network a DHCP lease, but it is not your gateway.", ev.src),
            ev.detail.clone(),
            "A rogue DHCP server can silently point your devices at an attacker's DNS or gateway.".into(),
        ],
    )
    .advise("Find this device and take it off the network. If it is yours, turn off its DHCP server.")
}

#[cfg(test)]
mod tests {
    use super::{dns_c2, entropy};
    use crate::model::Level;

    #[test]
    fn beacon_flags_steady_timing() {
        use super::beacon;
        // Newest-first, a lookup every 300s: a clean heartbeat.
        let steady: Vec<i64> = (0..8).map(|i| 10_000 - i * 300).collect();
        assert_eq!(beacon(&steady), Some(300));
        // Human-irregular gaps: not a beacon.
        let jittery = [10_000i64, 9_700, 8_100, 8_050, 6_000, 5_900, 1_000, 10];
        assert!(beacon(&jittery).is_none());
        // Too few samples.
        assert!(beacon(&[10_000, 9_700, 9_400]).is_none());
        // Regular but faster than a minute: ignored as ordinary chatter.
        let fast: Vec<i64> = (0..8).map(|i| 10_000 - i * 5).collect();
        assert!(beacon(&fast).is_none());
    }

    #[test]
    fn flags_dns_tunneling() {
        let long = format!("{}.exfil.example.com", "a".repeat(60));
        assert!(matches!(dns_c2(&long), Some((Level::Fix, _, _, _))));
        assert!(dns_c2("www.google.com").is_none());
        assert!(dns_c2("1.0.0.127.in-addr.arpa").is_none());
        // deeply nested but legitimate cloud name: many labels, none long
        assert!(dns_c2("cell2.stores.us-east-1.prod.mt.paets.advertising.amazon.dev").is_none());
    }

    #[test]
    fn allowlists_legit_long_hostnames() {
        // 63-char hash label under a trusted Amazon domain: was a false positive.
        let amazon = format!("{}.minerva.devices.a2z.com", "c".repeat(63));
        assert!(dns_c2(&amazon).is_none());
        // long label under Google Cloud Run: also a false positive.
        assert!(dns_c2("antigravity-hub-auto-updater-974169037036.us-central1.run.app").is_none());
        // a look-alike that is not actually under the trusted domain still fires.
        let evil = format!("{}.exfil.evila2z.com", "a".repeat(60));
        assert!(dns_c2(&evil).is_some());
    }

    #[test]
    fn flags_high_entropy_domains() {
        assert!(matches!(dns_c2("x7k2q9z4w1p8mv3b.com"), Some((Level::Look, _, _, _))));
        assert!(dns_c2("cloudflare.com").is_none());
        // Real high-entropy-looking names that are not DGAs: hyphenated brand
        // labels and ordinary multi-word names keep their vowels.
        assert!(dns_c2("logs.browser-intake-datadoghq.com").is_none());
        assert!(dns_c2("workplaceservices.fidelity.com").is_none());
        assert!(entropy("aaaa") < entropy("abcd"));
    }
}
