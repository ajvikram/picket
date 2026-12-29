use crate::model::Level;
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
    /// Domains to flag when they appear in the DNS log (substring match).
    #[serde(default)]
    pub dns_watch: Vec<String>,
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
            llm: None,
            notify: None,
            action: None,
            web_key: None,
            dns_log: None,
            dns_watch: Vec::new(),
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
