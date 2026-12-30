use crate::model::{Event, EventKind};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::sync::RwLock;

/// A live IPv4 -> MAC map of the ARP cache, so the dashboard can show each
/// device's hardware address and vendor.
pub type Macs = Arc<RwLock<HashMap<String, String>>>;

/// Refreshes the shared MAC map from the ARP cache every 20s, and announces each
/// neighbour as a seen device. On a segment with no port scan and no DNS traffic
/// (and on macOS, where a background agent can't actively probe peers), the ARP
/// cache is the one inventory signal available — so a quiet neighbour still shows
/// up, with its MAC and vendor. Read-only: it only reads the ARP table.
pub fn spawn_table(macs: Macs, tx: Sender<Event>) {
    tokio::spawn(async move {
        let me = crate::model::own_ip().map(|ip| ip.to_string());
        let mut warned = false;
        loop {
            let table = read_arp().await;
            if table.is_empty() && !warned {
                warned = true;
                eprintln!("picket: the ARP table reads empty. On macOS this usually means the Local Network permission is off — grant it under System Settings > Privacy & Security > Local Network so picket can see its neighbours.");
            }
            {
                let mut m = macs.write().await;
                m.clear();
                for (ip, mac) in &table {
                    m.insert(ip.clone(), mac.clone());
                }
            }
            for (ip, mac) in &table {
                if Some(ip) == me.as_ref() || !is_lan_host(ip) || !is_unicast_mac(mac) {
                    continue;
                }
                let _ = tx.send(Event::new(EventKind::DeviceSeen, "arp", ip.clone(), String::new())).await;
            }
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });
}

/// A host address picket may list as a device: private IPv4 only, so multicast,
/// broadcast, link-local and public addresses are left out.
fn is_lan_host(ip: &str) -> bool {
    ip.parse::<std::net::Ipv4Addr>().map(|a| a.is_private()).unwrap_or(false)
}

/// True for a normal unicast MAC. Multicast and broadcast MACs set the I/G bit in
/// the first octet, so those ARP rows (224.x, 255.255.255.255) are skipped.
fn is_unicast_mac(mac: &str) -> bool {
    u8::from_str_radix(mac.get(0..2).unwrap_or(""), 16).map(|b| b & 0x01 == 0).unwrap_or(false)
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
    // launchd on macOS can run an agent with a bare PATH that omits /usr/sbin, so
    // try the common absolute locations before the plain name gives up.
    for bin in ["arp", "/usr/sbin/arp", "/sbin/arp"] {
        if let Ok(o) = tokio::process::Command::new(bin).arg("-an").output().await {
            if o.status.success() {
                let text = String::from_utf8_lossy(&o.stdout);
                let rows: Vec<(String, String)> = text.lines().filter_map(parse_arp_line).collect();
                if !rows.is_empty() {
                    return rows;
                }
            }
        }
    }
    Vec::new()
}

/// Reads one `arp -an` line: "? (192.168.86.1) at aa:bb:cc:dd:ee:ff on en0 ...".
/// Same shape on Linux and macOS. None for incomplete or non-IPv4 rows.
fn parse_arp_line(line: &str) -> Option<(String, String)> {
    let ip_start = line.find('(')? + 1;
    let ip_end = line[ip_start..].find(')')? + ip_start;
    let ip = &line[ip_start..ip_end];
    ip.parse::<std::net::Ipv4Addr>().ok()?;
    let at = line[ip_end..].find(" at ")? + ip_end + 4;
    let raw = line[at..].split_whitespace().next()?;
    if !raw.contains(':') || raw.contains("incomplete") {
        return None;
    }
    Some((ip.to_string(), normalize_mac(raw)?))
}

/// Canonicalises a MAC to six lower-case, zero-padded octets. macOS `arp` prints
/// octets without the leading zero ("0:3:7f:..."), which would otherwise break
/// the prefix slicing in vendor and unicast checks.
fn normalize_mac(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (i, p) in parts.iter().enumerate() {
        let b = u8::from_str_radix(p, 16).ok()?;
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{b:02x}"));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::parse_arp_line;

    #[test]
    fn lan_host_and_unicast_filters() {
        assert!(super::is_lan_host("192.168.86.44"));
        assert!(super::is_lan_host("10.0.0.129"));
        assert!(!super::is_lan_host("8.8.8.8"));
        assert!(!super::is_lan_host("224.0.0.251"));
        assert!(super::is_unicast_mac("a0:20:a6:23:76:e4"));
        assert!(!super::is_unicast_mac("01:00:5e:00:00:fb"));
        assert!(!super::is_unicast_mac("ff:ff:ff:ff:ff:ff"));
    }

    #[test]
    fn reads_an_arp_line() {
        let line = "? (192.168.86.1) at 3c:5a:b4:11:22:33 on en0 ifscope [ethernet]";
        assert_eq!(parse_arp_line(line), Some(("192.168.86.1".to_string(), "3c:5a:b4:11:22:33".to_string())));
        // macOS prints octets without the leading zero; they must be padded.
        assert_eq!(
            parse_arp_line("? (10.0.0.108) at 0:3:7f:3b:33:42 on en1 ifscope [ethernet]"),
            Some(("10.0.0.108".to_string(), "00:03:7f:3b:33:42".to_string()))
        );
        assert_eq!(parse_arp_line("? (192.168.86.9) at (incomplete) on en0"), None);
        assert_eq!(parse_arp_line("nonsense"), None);
    }
}
