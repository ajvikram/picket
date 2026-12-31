use crate::model::{Autonomy, Level};
use serde::Deserialize;
use std::path::Path;

/// Everything picket reads at startup. A missing config.toml is fine; the
/// defaults run the decoys and the local page with no LLM attached.
#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_honeypot_ports")]
    pub honeypot_ports: Vec<u16>,
    /// A private /24 to scan, e.g. "192.168.86.0/24". None means no scan.
    #[serde(default)]
    pub scan_cidr: Option<String>,
    /// More private /24s to scan, e.g. your main router's network as well as
    /// the mesh. Each is scanned the same way.
    #[serde(default)]
    pub scan_cidrs: Vec<String>,
    #[serde(default)]
    pub llm: Option<Llm>,
    #[serde(default)]
    pub notify: Option<Notify>,
    #[serde(default)]
    pub action: Option<Action>,
    /// A secret that the local page must carry (as ?k=KEY). Left out, picket
    /// generates one at startup and prints the URL with it.
    #[serde(default)]
    pub web_key: Option<String>,
    /// A DNS query log to tail (dnsmasq/Pi-hole/AdGuard). Left out, no DNS.
    #[serde(default)]
    pub dns_log: Option<String>,
    /// Domains to flag when they appear in a DNS lookup (substring match).
    #[serde(default)]
    pub dns_watch: Vec<String>,
    /// Domains to block (sinkhole to NXDOMAIN). A match covers subdomains.
    #[serde(default)]
    pub dns_block: Vec<String>,
    /// A blocklist file to load, one domain per line or hosts format.
    #[serde(default)]
    pub dns_block_file: Option<String>,
    /// Run picket's own DNS forwarder so devices pointed at it are logged.
    #[serde(default)]
    pub dns_serve: bool,
    /// Watch the ARP cache for spoofing (gateway impersonation). On by default.
    #[serde(default = "default_true")]
    pub arp_watch: bool,
    /// Append every DNS lookup to ~/.picket/dns.log (rolling), so a later alert
    /// can be traced back to what was queried when. On by default.
    #[serde(default = "default_true")]
    pub dns_history: bool,
    /// Watch for a rogue DHCP server handing out leases (Linux only). On by default.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[serde(default = "default_true")]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub dhcp_watch: bool,
    #[serde(default = "default_dns_port")]
    pub dns_port: u16,
    /// Address the DNS forwarder binds. Default all interfaces; set it to this
    /// host's LAN IP to avoid a conflict with a local resolver on 127.0.0.53.
    #[serde(default = "default_dns_bind")]
    pub dns_bind: String,
    #[serde(default = "default_dns_upstream")]
    pub dns_upstream: String,
    /// Forward DNS over HTTPS to this endpoint instead of the UDP upstream, e.g.
    /// "https://cloudflare-dns.com/dns-query". Private from your ISP.
    #[serde(default)]
    pub dns_doh: Option<String>,
    /// A MaxMind GeoLite2-Country .mmdb, to label where traffic goes by country.
    #[serde(default)]
    pub geoip_db: Option<String>,
    /// IPs whose findings to ignore, e.g. your other picket hosts.
    #[serde(default)]
    pub ignore: Vec<String>,
    /// Send a summary to the webhook every this-many hours (needs [notify]).
    #[serde(default)]
    pub digest_hours: Option<u64>,
    /// The desired state the agent reconciles toward: how much it may act on its
    /// own, and which destinations are allowed. Missing means the defaults.
    #[serde(default)]
    pub policy: Policy,
    /// ARP-isolation containment. Off by default; a disruptive, human-triggered
    /// action, so picket never arms it unless this turns it on.
    #[serde(default)]
    pub contain: Contain,
    /// Proactive sweep: re-probe known devices, flag drift and known-vulnerable
    /// service banners. Off by default.
    #[serde(default)]
    pub hunt: Hunt,
    /// Publish state to an MQTT broker (for Home Assistant) and, optionally,
    /// accept commands back. Off by default.
    #[serde(default)]
    pub mqtt: Mqtt,
}

/// MQTT bridge settings. Publishes picket's state for Home Assistant's MQTT
/// discovery; command handling is opt-in because a command can cut a device off.
#[derive(Clone, Debug, Deserialize)]
pub struct Mqtt {
    #[serde(default)]
    pub enabled: bool,
    /// The broker, host:port (e.g. "192.168.86.10:1883").
    #[serde(default)]
    pub broker: Option<String>,
    #[serde(default = "default_base_topic")]
    pub base_topic: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default = "default_mqtt_interval")]
    pub interval_secs: u64,
    /// Accept contain/release/block/drill commands over MQTT. Off by default.
    #[serde(default)]
    pub accept_commands: bool,
}

impl Default for Mqtt {
    fn default() -> Self {
        Mqtt {
            enabled: false,
            broker: None,
            base_topic: default_base_topic(),
            username: None,
            password: None,
            interval_secs: default_mqtt_interval(),
            accept_commands: false,
        }
    }
}

fn default_base_topic() -> String {
    "picket".into()
}

fn default_mqtt_interval() -> u64 {
    30
}

/// Settings for the proactive hunt sweep.
#[derive(Clone, Debug, Deserialize)]
pub struct Hunt {
    /// Must be true for the sweep to run. Default false.
    #[serde(default)]
    pub enabled: bool,
    /// How often to sweep, in minutes. Default 60.
    #[serde(default = "default_sweep")]
    pub sweep_minutes: u64,
    /// Ports to probe on each device for drift and banners.
    #[serde(default = "default_hunt_ports")]
    pub ports: Vec<u16>,
}

impl Default for Hunt {
    fn default() -> Self {
        Hunt { enabled: false, sweep_minutes: default_sweep(), ports: default_hunt_ports() }
    }
}

fn default_sweep() -> u64 {
    60
}

fn default_hunt_ports() -> Vec<u16> {
    vec![21, 22, 23, 25, 80, 443, 2323, 5555, 8080, 8443]
}

/// Settings for ARP-isolation containment (Linux only, needs CAP_NET_RAW).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Contain {
    /// Must be true for picket to cut any device off. Default false.
    #[serde(default)]
    pub enabled: bool,
    /// A cut auto-releases after this many minutes, so it never lingers. Default 30.
    #[serde(default = "default_lease")]
    pub lease_minutes: u64,
    /// Log the frames it would send and send nothing, to verify targeting safely.
    #[serde(default)]
    pub dry_run: bool,
    /// Override the interface to send from; otherwise the default route's.
    #[serde(default)]
    pub iface: Option<String>,
}

fn default_lease() -> u64 {
    30
}

/// The desired state the defender agent reconciles the network toward: how much
/// it may act on its own, and which destination countries are allowed or denied.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub autonomy: Autonomy,
    /// Two-letter country codes to block traffic to (DNS-level: a lookup that
    /// resolves into one of these countries is sinkholed). Seeds the country
    /// block set at startup; the dashboard can add or remove more.
    #[serde(default)]
    pub deny_countries: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_dns_port() -> u16 {
    53
}

fn default_dns_bind() -> String {
    "0.0.0.0".into()
}

fn default_dns_upstream() -> String {
    "1.1.1.1:53".into()
}

/// A webhook (e.g. an ntfy topic) that receives a line per finding.
#[derive(Clone, Debug, Deserialize)]
pub struct Notify {
    pub webhook: String,
}

/// A command picket runs for a finding at or above `min_level`. The enforcement
/// seam: wire it to a router block, a Pi-hole rule, or your own script.
#[derive(Clone, Debug, Deserialize)]
pub struct Action {
    pub command: Vec<String>,
    #[serde(default = "default_min_level")]
    pub min_level: Level,
}

fn default_min_level() -> Level {
    Level::Act
}

/// The bring-your-own-LLM endpoint. Any OpenAI-compatible server works: a
/// hosted API, or a local one such as Ollama, llama.cpp or vLLM.
#[derive(Clone, Debug, Deserialize)]
pub struct Llm {
    pub base_url: String,
    #[serde(default)]
    pub api_key: String,
    pub model: String,
}

fn default_bind() -> String {
    "127.0.0.1:8787".into()
}

fn default_honeypot_ports() -> Vec<u16> {
    vec![23, 80, 2323, 5555]
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bind: default_bind(),
            honeypot_ports: default_honeypot_ports(),
            scan_cidr: None,
            scan_cidrs: Vec::new(),
            llm: None,
            notify: None,
            action: None,
            web_key: None,
            dns_log: None,
            dns_watch: Vec::new(),
            dns_block: Vec::new(),
            dns_block_file: None,
            dns_serve: false,
            arp_watch: true,
            dns_history: true,
            dhcp_watch: true,
            dns_port: default_dns_port(),
            dns_bind: default_dns_bind(),
            dns_upstream: default_dns_upstream(),
            dns_doh: None,
            geoip_db: None,
            ignore: Vec::new(),
            digest_hours: None,
            policy: Policy::default(),
            contain: Contain::default(),
            hunt: Hunt::default(),
            mqtt: Mqtt::default(),
        }
    }
}

pub fn load() -> anyhow::Result<Config> {
    let path = Path::new("config.toml");
    if !path.exists() {
        return Ok(Config::default());
    }
    let text = std::fs::read_to_string(path)?;
    Ok(toml::from_str(&text)?)
}
