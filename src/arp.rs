use crate::model::{Event, EventKind};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::sync::RwLock;

/// A live IPv4 -> MAC map of the ARP cache, so the dashboard can show each
/// device's hardware address and vendor.
pub type Macs = Arc<RwLock<HashMap<String, String>>>;

/// Refreshes the shared MAC map from the ARP cache every 20s. Read-only.
pub fn spawn_table(macs: Macs) {
    tokio::spawn(async move {
        loop {
            let table = read_arp().await;
            {
                let mut m = macs.write().await;
                m.clear();
                for (ip, mac) in table {
                    m.insert(ip, mac);
                }
            }
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });
}

const POLL: u64 = 30;
const MANY_IPS: usize = 4;

/// Watches the system ARP cache for the tell-tale of ARP spoofing: the gateway's
/// hardware address changing (someone impersonating the router), or one hardware
/// address answering for many addresses at once. Read-only — it only reads the
/// ARP table, never writes to the network.
pub fn spawn(tx: Sender<Event>) {
    tokio::spawn(async move {
        let gw = gateway_ip();
        let mut gw_mac: Option<String> = None;
        let mut flagged: HashSet<String> = HashSet::new();
        loop {
            let table = read_arp().await;

            if let Some(gw) = &gw {
                if let Some(mac) = table.iter().find(|(ip, _)| ip == gw).map(|(_, m)| m.clone()) {
                    if let Some(prev) = &gw_mac {
                        if prev != &mac {
                            let detail = format!("Gateway {gw} changed hardware address from {prev} to {mac} — someone may be impersonating your router.");
                            let _ = tx.send(Event::new(EventKind::ArpSpoof, gw.clone(), gw.clone(), detail)).await;
                        }
                    }
                    gw_mac = Some(mac);
                }
            }

            let mut by_mac: HashMap<String, Vec<String>> = HashMap::new();
            for (ip, mac) in &table {
                by_mac.entry(mac.clone()).or_default().push(ip.clone());
            }
            for (mac, mut ips) in by_mac {
                if ips.len() >= MANY_IPS && flagged.insert(mac.clone()) {
                    ips.sort();
                    let detail = format!("One device ({mac}) is answering for {} addresses: {}.", ips.len(), ips.join(", "));
                    let _ = tx.send(Event::new(EventKind::ArpSpoof, ips[0].clone(), ips[0].clone(), detail)).await;
                }
            }

            tokio::time::sleep(Duration::from_secs(POLL)).await;
        }
    });
}

/// The likely default gateway: the .1 of this host's own /24. Good enough for a
/// home network, and it keeps the watch to the address worth protecting.
fn gateway_ip() -> Option<String> {
    let o = crate::model::own_ip()?.octets();
    Some(format!("{}.{}.{}.1", o[0], o[1], o[2]))
}

async fn read_arp() -> Vec<(String, String)> {
    let out = tokio::process::Command::new("arp").arg("-an").output().await;
    let text = match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => return Vec::new(),
    };
    text.lines().filter_map(parse_arp_line).collect()
}

/// Reads one `arp -an` line: "? (192.168.86.1) at aa:bb:cc:dd:ee:ff on en0 ...".
/// Same shape on Linux and macOS. None for incomplete or non-IPv4 rows.
fn parse_arp_line(line: &str) -> Option<(String, String)> {
    let ip_start = line.find('(')? + 1;
    let ip_end = line[ip_start..].find(')')? + ip_start;
    let ip = &line[ip_start..ip_end];
    ip.parse::<std::net::Ipv4Addr>().ok()?;
    let at = line[ip_end..].find(" at ")? + ip_end + 4;
    let mac = line[at..].split_whitespace().next()?;
    if !mac.contains(':') || mac.contains("incomplete") {
        return None;
    }
    Some((ip.to_string(), mac.to_string()))
}

#[cfg(test)]
mod tests {
    use super::parse_arp_line;

    #[test]
    fn reads_an_arp_line() {
        let line = "? (192.168.86.1) at 3c:5a:b4:11:22:33 on en0 ifscope [ethernet]";
        assert_eq!(parse_arp_line(line), Some(("192.168.86.1".to_string(), "3c:5a:b4:11:22:33".to_string())));
        assert_eq!(parse_arp_line("? (192.168.86.9) at (incomplete) on en0"), None);
        assert_eq!(parse_arp_line("nonsense"), None);
    }
}
