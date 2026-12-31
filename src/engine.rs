use crate::config::Config;
use crate::detect::Detector;
use crate::model::{AgentAction, Autonomy, Event, EventKind, Finding, Incident, Level};
use crate::reconcile::{self, SharedBoard};
use crate::dnsserver::UserBlock;
use crate::arp;
use crate::{llm, notify};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::mpsc::Receiver;
use tokio::sync::RwLock;

const KEEP_DNS: usize = 60;
const TOP_DOMAINS: usize = 8;
const BEACON_KEEP: usize = 12;
const BEACON_MAX: usize = 300;

/// Everything the one-page dashboard shows: threats, the device inventory, and
/// the DNS traffic summary.
#[derive(Default, Clone, Serialize)]
pub struct State {
    pub findings: Vec<Finding>,
    /// Tracked problems with their lifecycle and the agent's responses.
    pub incidents: Vec<Incident>,
    /// Proposed actions awaiting the user: the approvals inbox.
    pub pending: Vec<AgentAction>,
    /// How much the agent may act on its own.
    pub autonomy: Autonomy,
    /// Devices currently cut off by ARP isolation.
    pub contained: Vec<crate::contain::ContainedView>,
    /// Whether containment can act here (on, Linux, interface found).
    pub contain_on: bool,
    /// The most recent red-team exercise, if one has been run.
    pub exercise: Option<crate::redteam::Exercise>,
    /// Destination countries currently blocked.
    pub country_blocks: Vec<String>,
    pub devices: Vec<DeviceView>,
    pub dns: DnsView,
    pub traps: Vec<u16>,
    pub since: i64,
    /// Two-letter country of this network's public IP, for the map's home
    /// marker. Empty until detected; the page falls back to the US.
    pub home: String,
}

#[derive(Clone, Serialize)]
pub struct DeviceView {
    pub ip: String,
    pub name: String,
    pub kind: String,
    pub mac: String,
    pub vendor: String,
    pub first_seen: i64,
    pub ports: Vec<u16>,
    pub level: Option<Level>,
    pub last: i64,
    pub new: bool,
    pub count: u32,
    pub lookups: u64,
    pub top: Vec<DomainCount>,
}

#[derive(Default, Clone, Serialize)]
pub struct DnsView {
    pub total: u64,
    pub blocked: u64,
    pub top: Vec<DomainCount>,
    pub countries: Vec<CountryView>,
    pub recent: Vec<DnsLine>,
}

#[derive(Clone, Serialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: u64,
}

/// One destination country with the domains that resolved there, so the Traffic
/// view can answer "what is going to Australia?" and not just "how much".
#[derive(Clone, Serialize)]
pub struct CountryView {
    pub cc: String,
    pub count: u64,
    pub domains: Vec<DomainCount>,
}

#[derive(Clone, Serialize)]
pub struct DnsLine {
    pub ts: i64,
    pub client: String,
    pub domain: String,
    pub blocked: bool,
}

pub type Shared = Arc<RwLock<State>>;

pub fn new_state(traps: Vec<u16>, since: i64) -> Shared {
    Arc::new(RwLock::new(State { traps, since, ..Default::default() }))
}

#[derive(Default)]
struct Dev {
    ports: BTreeSet<u16>,
    last: i64,
    name: String,
}

/// The one place that turns events into the dashboard. Detectors decide
/// findings; the inventory and traffic views are accumulated from the events.
pub async fn run(mut rx: Receiver<Event>, shared: Shared, cfg: Config, board: SharedBoard, user_block: Option<UserBlock>, macs: arp::Macs) {
    let mut detector = Detector::new(cfg.dns_watch.clone());
    let local: HashSet<String> = ["127.0.0.1".to_string(), "::1".to_string()]
        .into_iter()
        .chain(crate::model::own_ip().map(|ip| ip.to_string()))
        .chain(cfg.ignore.iter().cloned())
        .collect();
    let mut known = load_known();
    let first_run = known.is_empty();
    let mut first_seen: HashMap<String, i64> = load_first();
    let mut fresh: HashSet<String> = HashSet::new();

    let mut devices: BTreeMap<String, Dev> = BTreeMap::new();
    let mut counts: HashMap<String, u64> = HashMap::new();
    let mut per_dev: HashMap<String, HashMap<String, u64>> = HashMap::new();
    let mut recent: VecDeque<DnsLine> = VecDeque::new();
    let mut total: u64 = 0;
    let mut blocked: u64 = 0;
    let mut countries: HashMap<String, u64> = HashMap::new();
    let mut country_domains: HashMap<String, HashMap<String, u64>> = HashMap::new();
    let mut dns_log = if cfg.dns_history { DnsLog::open() } else { None };
    let threats: Vec<String> = cfg.dns_block.iter().map(|d| d.trim().to_lowercase()).filter(|d| !d.is_empty()).collect();
    let mut threat_seen: HashSet<String> = HashSet::new();
    // Gates the one-time enrichment (LLM explanation) and the alert/command seam
    // so a repeat detection does not re-run them; the board itself dedups cards.
    let mut fseen: HashSet<String> = HashSet::new();
    let mut beacon: HashMap<String, VecDeque<i64>> = HashMap::new();
    let mut beacon_seen: HashSet<String> = HashSet::new();
    let mut dev_cc: HashMap<String, HashSet<String>> = load_dev_cc();
    let mut cc_seen: HashSet<String> = HashSet::new();

    while let Some(ev) = rx.recv().await {
        let mut new_finding: Vec<Finding> = Vec::new();
        match ev.kind {
            EventKind::DeviceSeen => {
                let d = devices.entry(ev.dst.clone()).or_default();
                d.last = ev.ts;
                if !ev.detail.is_empty() {
                    d.name = ev.detail.clone();
                }
                if !first_seen.contains_key(&ev.dst) {
                    first_seen.insert(ev.dst.clone(), ev.ts);
                    save_first(&first_seen);
                }
                if !known.contains(&ev.dst) {
                    known.insert(ev.dst.clone());
                    save_known(&known);
                    if !first_run {
                        fresh.insert(ev.dst.clone());
                        let mac = macs.read().await.get(&ev.dst).cloned().unwrap_or_default();
                        let vendor = vendor_for(&mac);
                        let who = if !d.name.is_empty() {
                            d.name.clone()
                        } else if !vendor.is_empty() {
                            format!("{vendor} device")
                        } else {
                            "An unknown device".to_string()
                        };
                        let mut why = vec![format!("{who} ({}) appeared on your network and was not here before.", ev.dst)];
                        if !mac.is_empty() {
                            let tail = if vendor.is_empty() { String::new() } else { format!(" ({vendor})") };
                            why.push(format!("Hardware address {mac}{tail}."));
                        }
                        new_finding.push(
                            Finding::new(Level::Look, format!("New device joined: {who}"), ev.dst.clone(), why)
                                .advise("If this is not one of yours, find it and remove it from the network."),
                        );
                    }
                }
            }
            EventKind::OpenPort => {
                if let Some(port) = ev.dst.rsplit(':').next().and_then(|p| p.parse().ok()) {
                    let d = devices.entry(ev.src.clone()).or_default();
                    d.ports.insert(port);
                    d.last = ev.ts;
                }
            }
            EventKind::DnsQuery => {
                total += 1;
                let was_blocked = ev.detail == "blocked";
                if let Some(lg) = dns_log.as_mut() {
                    lg.write(ev.ts, &ev.src, &ev.dst, was_blocked);
                }
                if was_blocked {
                    blocked += 1;
                } else if !ev.detail.is_empty() {
                    *countries.entry(ev.detail.clone()).or_default() += 1;
                    *country_domains.entry(ev.detail.clone()).or_default().entry(ev.dst.clone()).or_default() += 1;
                }
                *counts.entry(ev.dst.clone()).or_default() += 1;
                *per_dev.entry(ev.src.clone()).or_default().entry(ev.dst.clone()).or_default() += 1;
                recent.push_front(DnsLine { ts: ev.ts, client: ev.src.clone(), domain: ev.dst.clone(), blocked: was_blocked });
                recent.truncate(KEEP_DNS);
                if !threats.is_empty() {
                    let dom = ev.dst.to_lowercase();
                    if matches_threat(&dom, &threats) && threat_seen.insert(dom) {
                        new_finding.push(
                            Finding::new(
                                Level::Act,
                                format!("A device is reaching a flagged threat: {}", ev.dst),
                                ev.dst.clone(),
                                vec![
                                    format!("{} matches a domain you flagged as a threat. picket blocks it, but a device on your network still tried to reach it.", ev.dst),
                                    "That device may be compromised — find it and clean it.".into(),
                                ],
                            )
                            .advise("Already blocked. The device that asked may be infected — find and clean it (a Nest mesh hides which one).")
                            .on_domain(ev.dst.clone()),
                        );
                    }
                }
                // Beaconing: steady-interval lookups to one domain look automated.
                if !was_blocked && !crate::detect::under_trusted(&ev.dst) && beacon_seen.len() < BEACON_MAX {
                    let bk = format!("{}|{}", ev.src, ev.dst);
                    let tv = beacon.entry(bk.clone()).or_default();
                    tv.push_front(ev.ts);
                    tv.truncate(BEACON_KEEP);
                    let times: Vec<i64> = tv.iter().copied().collect();
                    if let Some(iv) = crate::detect::beacon(&times) {
                        if beacon_seen.insert(bk) {
                            // A router / AP / mesh unit NATs many devices, so their
                            // combined lookups look like one host beaconing: skip it.
                            let mac = macs.read().await.get(&ev.src).cloned().unwrap_or_default();
                            let vendor = vendor_for(&mac);
                            let dname = devices.get(&ev.src).map(|d| d.name.clone()).unwrap_or_default();
                            let dports = devices.get(&ev.src).map(|d| d.ports.clone()).unwrap_or_default();
                            let dkind = kind(&dname, &dports, &vendor, &mac);
                            if !is_mesh_host(&ev.src, &dkind, &vendor) {
                            new_finding.push(
                                Finding::new(
                                    Level::Look,
                                    format!("Possible beacon: {} keeps calling {}", ev.src, ev.dst),
                                    ev.src.clone(),
                                    vec![
                                        format!("{} looked up {} about every {iv}s, {} times in a row.", ev.src, ev.dst, times.len()),
                                        "Clockwork timing like this is how automated software and malware check in.".into(),
                                    ],
                                )
                                .advise("If this device and destination are expected, ignore it. If not, find the device and block the domain below.")
                                .on_domain(ev.dst.clone()),
                            );
                            }
                        }
                    }
                }
                // Drift: a device reaching a country it never reached before.
                if !was_blocked && ev.detail.len() == 2 {
                    let entry = dev_cc.entry(ev.src.clone()).or_default();
                    if !entry.contains(&ev.detail) {
                        let established = !entry.is_empty();
                        entry.insert(ev.detail.clone());
                        let snap = dev_cc.clone();
                        tokio::task::spawn_blocking(move || save_dev_cc(&snap));
                        let ck = format!("{}|{}", ev.src, ev.detail);
                        if established && !first_run && cc_seen.insert(ck) {
                            // A router / AP / mesh unit NATs many devices, so every
                            // country they reach shows up as the one host: skip it.
                            let mac = macs.read().await.get(&ev.src).cloned().unwrap_or_default();
                            let vendor = vendor_for(&mac);
                            let dname = devices.get(&ev.src).map(|d| d.name.clone()).unwrap_or_default();
                            let dports = devices.get(&ev.src).map(|d| d.ports.clone()).unwrap_or_default();
                            let dkind = kind(&dname, &dports, &vendor, &mac);
                            if !is_mesh_host(&ev.src, &dkind, &vendor) {
                                new_finding.push(
                                    Finding::new(
                                        Level::Look,
                                        format!("{} reached a new country: {}", ev.src, ev.detail),
                                        ev.src.clone(),
                                        vec![
                                            format!("{} looked up a name that resolves to {}, somewhere it had not reached before.", ev.src, ev.detail),
                                            "A device suddenly talking to a new country can be normal, or a sign it was taken over.".into(),
                                        ],
                                    )
                                    .advise("If this device has a reason to reach there, ignore it. If not, watch it or isolate it."),
                                );
                            }
                        }
                    }
                }
            }
            EventKind::HoneypotHit | EventKind::CameraRisk | EventKind::ArpSpoof | EventKind::Drift | EventKind::Vuln | EventKind::RogueDhcp => {}
        }

        // A finding, unless the event is this host's own traffic.
        let mut added = false;
        if !local.contains(&ev.src) {
            if let Some(mut f) = detector.on(&ev) {
                if fseen.insert(f.signature()) {
                    if let Some(llm) = &cfg.llm {
                        match llm::explain(llm, &f).await {
                            Ok(t) => f.explain = Some(t),
                            Err(e) => eprintln!("picket: could not explain finding: {e}"),
                        }
                    }
                    enforce(&cfg, &f).await;
                }
                if reconcile::ingest(&board, f, &user_block).await {
                    added = true;
                }
            }
        }

        for f in new_finding {
            if fseen.insert(f.signature()) {
                enforce(&cfg, &f).await;
            }
            if reconcile::ingest(&board, f, &user_block).await {
                added = true;
            }
        }

        let (findings, incidents, pending, autonomy) = {
            let b = board.read().await;
            (b.findings(), b.incidents.clone(), b.pending(), b.autonomy)
        };
        let macsnap = macs.read().await.clone();
        publish(&shared, &devices, &counts, &per_dev, &recent, total, blocked, &countries, &country_domains, &fresh, &findings, incidents, pending, autonomy, &macsnap, &first_seen).await;
        if added {
            save(&findings);
        }
    }
}

async fn enforce(cfg: &Config, f: &Finding) {
    if let Some(n) = &cfg.notify {
        if let Err(e) = notify::send(&n.webhook, f).await {
            eprintln!("picket: notify failed: {e}");
        }
    }
    if let Some(a) = &cfg.action {
        if f.level >= a.min_level {
            let cmd = a.command.clone();
            let ff = f.clone();
            match tokio::task::spawn_blocking(move || crate::action::run(&cmd, &ff)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("picket: action failed: {e}"),
                Err(e) => eprintln!("picket: action task failed: {e}"),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn publish(shared: &Shared, devices: &BTreeMap<String, Dev>, counts: &HashMap<String, u64>, per_dev: &HashMap<String, HashMap<String, u64>>, recent: &VecDeque<DnsLine>, total: u64, blocked: u64, countries: &HashMap<String, u64>, country_domains: &HashMap<String, HashMap<String, u64>>, fresh: &HashSet<String>, findings: &[Finding], incidents: Vec<Incident>, pending: Vec<AgentAction>, autonomy: Autonomy, macs: &HashMap<String, String>, first_seen: &HashMap<String, i64>) {
    let mut worst: HashMap<&str, Level> = HashMap::new();
    for f in findings {
        let e = worst.entry(f.device.as_str()).or_insert(f.level);
        if f.level > *e {
            *e = f.level;
        }
    }
    let device_views: Vec<DeviceView> = devices
        .iter()
        .map(|(ip, d)| {
            let seen = per_dev.get(ip);
            let lookups = seen.map(|m| m.values().sum()).unwrap_or(0);
            let mut top: Vec<DomainCount> = seen
                .map(|m| m.iter().map(|(dm, c)| DomainCount { domain: dm.clone(), count: *c }).collect())
                .unwrap_or_default();
            top.sort_by(|a, b| b.count.cmp(&a.count).then(a.domain.cmp(&b.domain)));
            top.truncate(5);
            let mac = macs.get(ip).cloned().unwrap_or_default();
            let vendor = vendor_for(&mac);
            DeviceView {
                ip: ip.clone(),
                name: d.name.clone(),
                kind: kind(&d.name, &d.ports, &vendor, &mac),
                vendor,
                first_seen: first_seen.get(ip).copied().unwrap_or(0),
                mac,
                ports: d.ports.iter().copied().collect(),
                level: worst.get(ip.as_str()).copied(),
                last: d.last,
                new: fresh.contains(ip),
                count: 1,
                lookups,
                top,
            }
        })
        .collect();
    let device_views = dedup_named(device_views);

    let mut top: Vec<DomainCount> = counts
        .iter()
        .map(|(domain, count)| DomainCount { domain: domain.clone(), count: *count })
        .collect();
    top.sort_by(|a, b| b.count.cmp(&a.count).then(a.domain.cmp(&b.domain)));
    top.truncate(TOP_DOMAINS);

    let mut geo: Vec<CountryView> = countries
        .iter()
        .map(|(cc, n)| {
            let mut domains: Vec<DomainCount> = country_domains
                .get(cc)
                .map(|m| m.iter().map(|(dm, c)| DomainCount { domain: dm.clone(), count: *c }).collect())
                .unwrap_or_default();
            domains.sort_by(|a, b| b.count.cmp(&a.count).then(a.domain.cmp(&b.domain)));
            domains.truncate(8);
            CountryView { cc: cc.clone(), count: *n, domains }
        })
        .collect();
    geo.sort_by(|a, b| b.count.cmp(&a.count).then(a.cc.cmp(&b.cc)));
    geo.truncate(12);

    let mut st = shared.write().await;
    st.findings = findings.to_vec();
    st.incidents = incidents;
    st.pending = pending;
    st.autonomy = autonomy;
    st.devices = device_views;
    st.dns = DnsView { total, blocked, top, countries: geo, recent: recent.iter().take(40).cloned().collect() };
}

/// Folds devices that share a reverse-DNS name into one card, so two Wi-Fi
/// points or a phone on two addresses do not read as duplicates. Unnamed
/// devices stay separate, since only their address tells them apart.
fn dedup_named(views: Vec<DeviceView>) -> Vec<DeviceView> {
    let mut out: Vec<DeviceView> = Vec::new();
    for v in views {
        if !v.name.is_empty() {
            if let Some(e) = out.iter_mut().find(|e| e.name == v.name) {
                e.count += 1;
                for p in v.ports {
                    if !e.ports.contains(&p) {
                        e.ports.push(p);
                    }
                }
                e.ports.sort_unstable();
                e.lookups += v.lookups;
                if v.level > e.level {
                    e.level = v.level;
                }
                e.new = e.new || v.new;
                continue;
            }
        }
        out.push(v);
    }
    out
}

/// A rough kind, guessed from the reverse-DNS name first, the MAC vendor and
/// open ports next, so the house groups devices the way a person would. On a
/// subnet with no reverse DNS (a router that names nothing), the MAC vendor is
/// often the only clue, so it earns its own pass before the port heuristics.
fn kind(name: &str, ports: &BTreeSet<u16>, vendor: &str, mac: &str) -> String {
    let n = name.to_lowercase();
    let has = |pats: &[&str]| pats.iter().any(|p| n.contains(p));
    let v = vendor.to_lowercase();
    let ven = |pats: &[&str]| pats.iter().any(|p| v.contains(p));
    if has(&["iphone", "ipad", "pixel", "galaxy", "-phone", "android"]) {
        "Phone or tablet".into()
    } else if has(&["apple-tv", "appletv", "directv", "roku", "firetv", "fire-tv", "chromecast", "shield", "-tv"]) {
        "TV or box".into()
    } else if has(&["soundbar", "speaker", "sonos", "bose", "homepod", "nest-audio", "nest-mini", "echo"]) {
        "Speaker".into()
    } else if has(&["camera", "ipcam", "webcam", "doorbell", "nestcam", "wyze", "hipcam"]) {
        "Camera".into()
    } else if has(&["printer", "epson", "canon", "brother", "kyocera", "officejet"]) {
        "Printer".into()
    } else if has(&["macbook", "imac", "-mac", "mac.", "laptop", "desktop", "-pc", "server", "-nas"]) {
        "Computer".into()
    } else if has(&["nest-wifi", "eero", "router", "gateway", "orbi", "unifi"]) {
        "Router or Wi-Fi".into()
    } else if has(&["myq", "plug", "kasa", "shelly", "tasmota", "bulb", "thermostat", "-lock", "charger"]) {
        "Smart home".into()
    } else if ven(&["sonos", "bose"]) {
        "Speaker".into()
    } else if ven(&["blink", "amcrest", "hikvision", "dahua", "reolink", "lorex"]) {
        "Camera".into()
    } else if ven(&["roku"]) {
        "TV or box".into()
    } else if ven(&["espressif", "tuya", "wyze", "chamberlain", "ecobee", "signify", "belkin"]) {
        "Smart home".into()
    } else if ven(&["raspberry"]) {
        "Computer".into()
    } else if ven(&["ubiquiti", "netgear"]) {
        "Router or Wi-Fi".into()
    } else if ven(&["epson", "canon", "brother"]) {
        "Printer".into()
    } else if ports.contains(&5555) {
        "TV or box".into()
    } else if ports.contains(&554) {
        "Camera".into()
    } else if ports.contains(&23) || ports.contains(&2323) {
        "Smart home".into()
    } else if ports.contains(&22) {
        "Computer".into()
    } else if ports.contains(&80) || ports.contains(&443) {
        "Router or Wi-Fi".into()
    } else if is_random_mac(mac) {
        // A locally-administered (randomised) MAC with no other clue is almost
        // always a phone or tablet using MAC privacy.
        "Phone or tablet".into()
    } else {
        "Device".into()
    }
}

/// True for a locally-administered (randomised) MAC — the U/L bit set in the
/// first octet. Phones and tablets use these for Wi-Fi privacy.
fn is_random_mac(mac: &str) -> bool {
    u8::from_str_radix(mac.get(0..2).unwrap_or(""), 16)
        .map(|b| b & 0x02 != 0)
        .unwrap_or(false)
}

fn save(findings: &[Finding]) {
    let Ok(json) = serde_json::to_vec_pretty(findings) else { return };
    let path = history_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&path, json) {
        eprintln!("picket: could not write history: {e}");
    }
}

fn history_path() -> std::path::PathBuf {
    data_dir().join("history.json")
}

/// True if `domain` is one of the flagged threats or a subdomain of one.
fn matches_threat(domain: &str, threats: &[String]) -> bool {
    threats.iter().any(|t| domain == t || domain.ends_with(&format!(".{t}")))
}

pub fn data_dir() -> std::path::PathBuf {
    let base = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    std::path::Path::new(&base).join(".picket")
}

/// One line of the DNS history, for the dashboard's search.
#[derive(Serialize)]
pub struct HistLine {
    pub ts: i64,
    pub client: String,
    pub domain: String,
    pub blocked: bool,
}

/// Searches the DNS log newest-first for lines whose domain or client contains
/// `q` (case-insensitive). An empty `q` returns the most recent lines. Skips the
/// first `offset` matches (for pagination), then returns up to `limit`. Reads
/// the current file then the rolled-over one.
pub fn search_dns_log(q: &str, limit: usize, offset: usize) -> Vec<HistLine> {
    let q = q.to_lowercase();
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for path in [data_dir().join("dns.log"), data_dir().join("dns.log.1")] {
        if out.len() >= limit {
            break;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines().rev() {
            if out.len() >= limit {
                break;
            }
            let mut it = line.split('\t');
            let (Some(ts), Some(client), Some(domain), Some(tag)) = (it.next(), it.next(), it.next(), it.next()) else {
                continue;
            };
            if !q.is_empty() && !domain.to_lowercase().contains(&q) && !client.contains(&q) {
                continue;
            }
            let Ok(ts) = ts.parse::<i64>() else {
                continue;
            };
            if skipped < offset {
                skipped += 1;
                continue;
            }
            out.push(HistLine { ts, client: client.to_string(), domain: domain.to_string(), blocked: tag == "blocked" });
        }
    }
    out
}

const DNS_LOG_CAP: u64 = 20 * 1024 * 1024;

/// Appends every DNS lookup to a rolling file, so an alert that arrives minutes
/// later can still be traced to what was queried around that time. One previous
/// file is kept (dns.log.1); together they are capped near 40 MB.
struct DnsLog {
    file: std::fs::File,
    path: std::path::PathBuf,
    bytes: u64,
}

impl DnsLog {
    fn open() -> Option<DnsLog> {
        let path = data_dir().join("dns.log");
        let _ = std::fs::create_dir_all(data_dir());
        let file = std::fs::OpenOptions::new().create(true).append(true).open(&path).ok()?;
        let bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        Some(DnsLog { file, path, bytes })
    }

    fn write(&mut self, ts: i64, client: &str, domain: &str, blocked: bool) {
        use std::io::Write;
        let line = format!("{ts}\t{client}\t{domain}\t{}\n", if blocked { "blocked" } else { "ok" });
        if self.file.write_all(line.as_bytes()).is_ok() {
            self.bytes += line.len() as u64;
            if self.bytes > DNS_LOG_CAP {
                self.rotate();
            }
        }
    }

    fn rotate(&mut self) {
        let old = self.path.with_extension("log.1");
        if std::fs::rename(&self.path, old).is_ok() {
            if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
                self.file = f;
                self.bytes = 0;
            }
        }
    }
}

/// The set of device IPs seen before, so a genuinely new one can be flagged.
/// A small, best-effort table of MAC prefixes (OUIs) to vendors, for the common
/// home-network makers. Partial by design; an unknown prefix shows no vendor.
const OUI: &[(&str, &str)] = &[
    ("B8:27:EB", "Raspberry Pi"),
    ("DC:A6:32", "Raspberry Pi"),
    ("E4:5F:01", "Raspberry Pi"),
    ("3C:5A:B4", "Google"),
    ("54:60:09", "Google"),
    ("F4:F5:D8", "Google"),
    ("F4:F5:E8", "Google"),
    ("1C:F2:9A", "Google"),
    ("00:1A:11", "Google"),
    ("24:0A:C4", "Espressif (ESP IoT)"),
    ("30:AE:A4", "Espressif (ESP IoT)"),
    ("7C:9E:BD", "Espressif (ESP IoT)"),
    ("A0:20:A6", "Espressif (ESP IoT)"),
    ("8C:AA:B5", "Espressif (ESP IoT)"),
    ("A4:83:E7", "Apple"),
    ("F0:18:98", "Apple"),
    ("3C:07:54", "Apple"),
    ("DC:A9:04", "Apple"),
    ("88:66:5A", "Apple"),
    ("AC:BC:32", "Apple"),
    ("00:0E:58", "Sonos"),
    ("48:A6:B8", "Sonos"),
    ("5C:AA:FD", "Sonos"),
    ("B8:E9:37", "Sonos"),
    ("94:9F:3E", "Sonos"),
    ("CC:6D:A0", "Roku"),
    ("B0:A7:37", "Roku"),
    ("D8:31:34", "Roku"),
    ("AC:3A:7A", "Roku"),
    ("44:65:0D", "Amazon"),
    ("F0:81:73", "Amazon"),
    ("68:37:E9", "Amazon"),
    ("74:C2:46", "Amazon"),
    ("FC:65:DE", "Amazon"),
    ("FC:EC:DA", "Ubiquiti"),
    ("78:8A:20", "Ubiquiti"),
    ("E0:63:DA", "Ubiquiti"),
    ("50:C7:BF", "TP-Link"),
    ("EC:08:6B", "TP-Link"),
    ("00:1B:21", "Intel"),
    ("8C:16:45", "Intel"),
    ("94:65:9C", "Intel"),
    ("00:03:93", "Apple"),
    ("00:0A:95", "Apple"),
    ("00:17:F2", "Apple"),
    ("00:1E:C2", "Apple"),
    ("00:21:E9", "Apple"),
    ("00:23:DF", "Apple"),
    ("00:25:00", "Apple"),
    ("00:26:BB", "Apple"),
    ("28:CF:E9", "Apple"),
    ("3C:15:C2", "Apple"),
    ("40:6C:8F", "Apple"),
    ("68:A8:6D", "Apple"),
    ("70:56:81", "Apple"),
    ("7C:D1:C3", "Apple"),
    ("88:63:DF", "Apple"),
    ("90:B2:1F", "Apple"),
    ("A4:5E:60", "Apple"),
    ("AC:87:A3", "Apple"),
    ("B8:17:C2", "Apple"),
    ("D0:03:4B", "Apple"),
    ("F0:DB:F8", "Apple"),
    ("F4:0F:24", "Apple"),
    ("00:12:FB", "Samsung"),
    ("00:15:99", "Samsung"),
    ("00:16:32", "Samsung"),
    ("34:23:BA", "Samsung"),
    ("5C:0A:5B", "Samsung"),
    ("78:1F:DB", "Samsung"),
    ("8C:77:12", "Samsung"),
    ("BC:20:A4", "Samsung"),
    ("E8:50:8B", "Samsung"),
    ("20:DF:B9", "Google"),
    ("48:D6:D5", "Google"),
    ("6C:AD:F8", "Google"),
    ("94:EB:2C", "Google"),
    ("A4:77:33", "Google"),
    ("D8:6C:63", "Google"),
    ("E4:F0:42", "Google"),
    ("14:22:3B", "Google"),
    ("34:D2:70", "Amazon"),
    ("40:B4:CD", "Amazon"),
    ("50:DC:E7", "Amazon"),
    ("68:54:FD", "Amazon"),
    ("84:D6:D0", "Amazon"),
    ("AC:63:BE", "Amazon"),
    ("F0:27:2D", "Amazon"),
    ("08:05:81", "Roku"),
    ("20:EF:BD", "Roku"),
    ("B8:3E:59", "Roku"),
    ("DC:3A:5E", "Roku"),
    ("24:6F:28", "Espressif (ESP IoT)"),
    ("3C:61:05", "Espressif (ESP IoT)"),
    ("48:3F:DA", "Espressif (ESP IoT)"),
    ("60:01:94", "Espressif (ESP IoT)"),
    ("84:0D:8E", "Espressif (ESP IoT)"),
    ("84:F3:EB", "Espressif (ESP IoT)"),
    ("8C:CE:4E", "Espressif (ESP IoT)"),
    ("98:F4:AB", "Espressif (ESP IoT)"),
    ("A4:CF:12", "Espressif (ESP IoT)"),
    ("B4:E6:2D", "Espressif (ESP IoT)"),
    ("C4:4F:33", "Espressif (ESP IoT)"),
    ("CC:50:E3", "Espressif (ESP IoT)"),
    ("DC:4F:22", "Espressif (ESP IoT)"),
    ("EC:FA:BC", "Espressif (ESP IoT)"),
    ("00:31:92", "TP-Link"),
    ("14:CC:20", "TP-Link"),
    ("1C:3B:F3", "TP-Link"),
    ("60:32:B1", "TP-Link"),
    ("98:DA:C4", "TP-Link"),
    ("AC:84:C6", "TP-Link"),
    ("B0:4E:26", "TP-Link"),
    ("C0:06:C3", "TP-Link"),
    ("04:18:D6", "Ubiquiti"),
    ("24:5A:4C", "Ubiquiti"),
    ("68:72:51", "Ubiquiti"),
    ("74:83:C2", "Ubiquiti"),
    ("80:2A:A8", "Ubiquiti"),
    ("B4:FB:E4", "Ubiquiti"),
    ("DC:9F:DB", "Ubiquiti"),
    ("F0:9F:C2", "Ubiquiti"),
    ("00:14:6C", "Netgear"),
    ("20:E5:2A", "Netgear"),
    ("28:C6:8E", "Netgear"),
    ("44:94:FC", "Netgear"),
    ("9C:3D:CF", "Netgear"),
    ("A0:40:A0", "Netgear"),
    ("C0:3F:0E", "Netgear"),
    ("E0:46:9A", "Netgear"),
    ("04:52:C7", "Bose"),
    ("2C:41:A1", "Bose"),
    ("40:3F:8C", "Bose"),
    ("60:AB:D2", "Bose"),
    ("88:4A:EA", "Bose"),
    ("C8:DF:84", "Bose"),
    ("00:13:A9", "Sony"),
    ("00:24:BE", "Sony"),
    ("30:F9:ED", "Sony"),
    ("54:42:49", "Sony"),
    ("78:84:3C", "Sony"),
    ("AC:9B:0A", "Sony"),
    ("FC:F1:52", "Sony"),
    ("00:1C:62", "LG"),
    ("00:1E:75", "LG"),
    ("10:F9:6F", "LG"),
    ("2C:54:CF", "LG"),
    ("34:FC:EF", "LG"),
    ("58:A2:B5", "LG"),
    ("88:C9:D0", "LG"),
    ("A8:16:B2", "LG"),
    ("C4:36:6C", "LG"),
    ("00:00:48", "Epson"),
    ("00:26:AB", "Epson"),
    ("38:1A:52", "Epson"),
    ("44:D2:44", "Epson"),
    ("64:EB:8C", "Epson"),
    ("00:1E:8F", "Canon"),
    ("2C:9E:FC", "Canon"),
    ("88:87:17", "Canon"),
    ("00:1B:A9", "Brother"),
    ("00:80:77", "Brother"),
    ("30:05:5C", "Brother"),
    ("00:1F:29", "HP"),
    ("3C:D9:2B", "HP"),
    ("70:5A:0F", "HP"),
    ("9C:B6:54", "HP"),
    ("A0:48:1C", "HP"),
    ("00:17:88", "Signify"),
    ("EC:B5:FA", "Signify"),
    ("2C:AA:8E", "Wyze"),
    ("7C:78:B2", "Wyze"),
    ("A4:DA:22", "Wyze"),
    ("34:3E:A4", "Ring"),
    ("54:E0:19", "Ring"),
    ("74:C6:3B", "Ring"),
    ("B0:09:DA", "Ring"),
    ("44:61:32", "Ecobee"),
    ("64:52:99", "Chamberlain"),
    ("94:4A:0C", "Chamberlain"),
    ("08:86:3B", "Belkin"),
    ("14:91:82", "Belkin"),
    ("24:F5:A2", "Belkin"),
    ("94:10:3E", "Belkin"),
    ("EC:1A:59", "Belkin"),
    ("10:D5:61", "Tuya"),
    ("18:DE:50", "Tuya"),
    ("50:02:91", "Tuya"),
    ("68:57:2D", "Tuya"),
    ("84:E3:42", "Tuya"),
    ("D4:A6:51", "Tuya"),
    ("28:CD:C1", "Raspberry Pi"),
    ("D8:3A:DD", "Raspberry Pi"),
    ("2C:CF:67", "Raspberry Pi"),
];

/// A fuller OUI table loaded at runtime from `~/.picket/oui.tsv` (lines of
/// "AA:BB:CC\tVendor"), if present. The built-in table above is a fallback, so
/// picket still names the common makers even without the file. Loaded once.
fn oui_file() -> &'static std::collections::HashMap<String, String> {
    static MAP: std::sync::OnceLock<std::collections::HashMap<String, String>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = std::collections::HashMap::new();
        if let Ok(text) = std::fs::read_to_string(data_dir().join("oui.tsv")) {
            for line in text.lines() {
                if let Some((prefix, vendor)) = line.split_once('\t') {
                    let vendor = vendor.trim();
                    if !vendor.is_empty() {
                        m.insert(prefix.trim().to_uppercase(), vendor.to_string());
                    }
                }
            }
        }
        m
    })
}

/// Best-effort vendor for a MAC, by its OUI prefix: the loaded `oui.tsv` first,
/// then the small built-in table. Empty when unknown.
pub fn vendor_for(mac: &str) -> String {
    if mac.len() < 8 {
        return String::new();
    }
    let prefix = mac[..8].to_uppercase();
    if let Some(v) = oui_file().get(&prefix) {
        return v.clone();
    }
    OUI.iter().find(|(p, _)| *p == prefix).map(|(_, v)| v.to_string()).unwrap_or_default()
}

fn first_path() -> std::path::PathBuf {
    data_dir().join("first_seen.json")
}

fn load_first() -> HashMap<String, i64> {
    std::fs::read_to_string(first_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_first(map: &HashMap<String, i64>) {
    if let Ok(json) = serde_json::to_vec(map) {
        let _ = std::fs::create_dir_all(data_dir());
        let _ = std::fs::write(first_path(), json);
    }
}

fn load_known() -> HashSet<String> {
    std::fs::read_to_string(data_dir().join("known.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_known(set: &HashSet<String>) {
    if let Ok(json) = serde_json::to_vec(set) {
        let _ = std::fs::create_dir_all(data_dir());
        let _ = std::fs::write(data_dir().join("known.json"), json);
    }
}

/// Per-device set of destination countries seen so far, persisted so a restart
/// does not re-alert on countries a device already reaches (drift detection).
fn load_dev_cc() -> HashMap<String, HashSet<String>> {
    std::fs::read(data_dir().join("dev_cc.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_dev_cc(map: &HashMap<String, HashSet<String>>) {
    if let Ok(json) = serde_json::to_vec(map) {
        let _ = std::fs::create_dir_all(data_dir());
        let _ = std::fs::write(data_dir().join("dev_cc.json"), json);
    }
}

/// A host that routes or bridges other devices behind it: the gateway itself, a
/// router/AP kind, or a known mesh vendor. Such a host carries the whole fleet's
/// traffic, so country-drift on it is everyone's countries at once — not a signal
/// about one device — and is excluded.
fn is_mesh_host(ip: &str, kind: &str, vendor: &str) -> bool {
    if ip.ends_with(".1") || kind == "Router or Wi-Fi" {
        return true;
    }
    let v = vendor.to_ascii_lowercase();
    ["google", "eero", "netgear", "ubiquiti", "linksys", "asus", "tp-link", "tplink"]
        .iter()
        .any(|m| v.starts_with(m))
}

#[cfg(test)]
mod tests {
    use super::{is_mesh_host, is_random_mac, kind, vendor_for};
    use std::collections::BTreeSet;

    fn ports(list: &[u16]) -> BTreeSet<u16> {
        list.iter().copied().collect()
    }

    #[test]
    fn mesh_hosts_excluded_from_drift() {
        assert!(is_mesh_host("10.0.0.1", "Device", ""));             // the gateway
        assert!(is_mesh_host("10.0.0.42", "Device", "Google, Inc.")); // a mesh unit
        assert!(is_mesh_host("10.0.0.5", "Router or Wi-Fi", ""));    // a router by kind
        assert!(!is_mesh_host("10.0.0.88", "Computer", "Intel"));    // an ordinary host
    }

    #[test]
    fn name_wins_over_everything() {
        assert_eq!(kind("apple-tv.lan", &ports(&[]), "", ""), "TV or box");
        assert_eq!(kind("bose-soundbar.lan", &ports(&[]), "", ""), "Speaker");
    }

    #[test]
    fn vendor_classifies_when_no_name() {
        // A quiet neighbour with only a MAC vendor still gets a kind.
        assert_eq!(kind("", &ports(&[]), "Sonos", "00:0e:58:11:22:33"), "Speaker");
        assert_eq!(kind("", &ports(&[]), "Roku", "cc:6d:a0:11:22:33"), "TV or box");
        assert_eq!(kind("", &ports(&[]), "Espressif (ESP IoT)", "a0:20:a6:11:22:33"), "Smart home");
        assert_eq!(kind("", &ports(&[]), "Ubiquiti", "fc:ec:da:11:22:33"), "Router or Wi-Fi");
        assert_eq!(kind("", &ports(&[]), "Raspberry Pi", "b8:27:eb:11:22:33"), "Computer");
    }

    #[test]
    fn ports_still_classify_without_name_or_vendor() {
        assert_eq!(kind("", &ports(&[554]), "", "00:11:22:33:44:55"), "Camera");
        assert_eq!(kind("", &ports(&[22]), "", "00:11:22:33:44:55"), "Computer");
    }

    #[test]
    fn randomised_mac_reads_as_a_phone() {
        // Locally-administered MAC, no other clue: almost always a phone.
        assert_eq!(kind("", &ports(&[]), "", "2a:2a:15:28:01:a4"), "Phone or tablet");
        // A real OUI with no other clue stays unknown, not a phone.
        assert_eq!(kind("", &ports(&[]), "", "00:11:22:33:44:55"), "Device");
    }

    #[test]
    fn random_mac_bit() {
        assert!(is_random_mac("2a:2a:15:28:01:a4")); // U/L bit set
        assert!(!is_random_mac("a0:20:a6:23:76:e4")); // globally unique
    }

    #[test]
    fn vendor_table_resolves_new_prefixes() {
        assert_eq!(vendor_for("24:6f:28:11:22:33"), "Espressif (ESP IoT)");
        assert_eq!(vendor_for("d0:03:4b:04:eb:fb"), "Apple");
        assert_eq!(vendor_for("ff:ff:ff:ff:ff:ff"), "");
    }
}
