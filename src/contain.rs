//! ARP-isolation containment: cut one device's path to the gateway, and — the
//! part that matters most — restore it reliably.
//!
//! The whole design is **fail-open**. A cut exists only while picket keeps
//! re-sending a forged ARP reply to the target; the moment that stops, for any
//! reason, the device re-learns the real gateway and recovers:
//!   - the user releases it  -> a corrective-ARP burst restores it at once;
//!   - the lease expires      -> same corrective burst, automatically;
//!   - picket is shut down     -> it corrects every contained device first;
//!   - picket crashes or is killed -> poisoning simply stops; the device heals
//!     on its normal ARP timeout (tens of seconds), and on restart picket sends
//!     a corrective burst for anything it had been holding, then forgets it.
//!
//! picket refuses to contain unless it already knows the gateway's real MAC, so
//! a recovery path is proven to exist *before* anything is cut. It never targets
//! the gateway, its own hosts, the ignore list, or an address off its own /24,
//! so it can cut a single device without touching the rest of the network.
//!
//! Linux only (it needs raw frames and CAP_NET_RAW); elsewhere it refuses.

use crate::config::Contain as Cfg;
use crate::model::now;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;

const TICK_SECS: u64 = 2;
const CORRECT_BURST: usize = 5;

/// One contained device. `gw_mac` is the gateway's real hardware address, kept so
/// recovery works even if the live ARP cache has since changed.
#[derive(Clone)]
pub struct Target {
    pub ip: Ipv4Addr,
    mac: [u8; 6],
    gw_mac: [u8; 6],
    pub since: i64,
    pub until: i64,
}

#[derive(Clone)]
struct Iface {
    name: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    index: i32,
    mac: [u8; 6],
}

pub struct ContainState {
    cfg: Cfg,
    iface: Option<Iface>,
    gateway_ip: Ipv4Addr,
    own_ip: Ipv4Addr,
    ignore: Vec<String>,
    active: HashMap<Ipv4Addr, Target>,
}

pub type SharedContain = Arc<RwLock<ContainState>>;

/// A snapshot of one contained device for the dashboard.
#[derive(Clone, serde::Serialize)]
pub struct ContainedView {
    pub ip: String,
    pub since: i64,
    pub until: i64,
}

/// Builds the containment state at startup: discovers the interface and the
/// likely gateway. Containment stays off unless the config turns it on.
pub fn init(cfg: Cfg, ignore: Vec<String>) -> SharedContain {
    let own = crate::model::own_ip().unwrap_or(Ipv4Addr::new(0, 0, 0, 0));
    let o = own.octets();
    let gateway_ip = Ipv4Addr::new(o[0], o[1], o[2], 1);
    let iface = discover_iface(cfg.iface.as_deref());
    if cfg.enabled {
        match &iface {
            Some(i) => println!("Containment armed on {} (gateway {gateway_ip}){}.", i.name, if cfg.dry_run { ", dry-run" } else { "" }),
            None => eprintln!("picket: containment is enabled but no usable interface was found; it will refuse to act."),
        }
    }
    Arc::new(RwLock::new(ContainState {
        cfg,
        iface,
        gateway_ip,
        own_ip: own,
        ignore,
        active: HashMap::new(),
    }))
}

impl ContainState {
    /// Whether containment can act at all here: turned on, on Linux, with an
    /// interface. The dashboard uses this to show or hide the control.
    pub fn available(&self) -> bool {
        self.cfg.enabled && cfg!(target_os = "linux") && self.iface.is_some()
    }

    pub fn view(&self) -> Vec<ContainedView> {
        let mut v: Vec<ContainedView> = self
            .active
            .values()
            .map(|t| ContainedView { ip: t.ip.to_string(), since: t.since, until: t.until })
            .collect();
        v.sort_by(|a, b| a.ip.cmp(&b.ip));
        v
    }

    /// Refuses the addresses it must never cut: the gateway, picket's own host,
    /// the ignore list, and anything off this host's /24.
    fn excluded(&self, ip: Ipv4Addr) -> Option<&'static str> {
        if ip == self.gateway_ip {
            return Some("that is the gateway");
        }
        if ip == self.own_ip {
            return Some("that is picket's own host");
        }
        if ip.octets()[3] == 1 {
            return Some("that looks like a router");
        }
        if self.ignore.iter().any(|s| s == &ip.to_string()) {
            return Some("that address is on the ignore list");
        }
        if ip.octets()[..3] != self.own_ip.octets()[..3] {
            return Some("that address is not on this network");
        }
        None
    }
}

/// Cuts a device's internet by poisoning its view of the gateway. Learns the
/// target's and the gateway's real MACs first and refuses if either is unknown,
/// so recovery is always possible. The user's own action — never the agent's.
pub async fn contain(state: &SharedContain, ip: Ipv4Addr) -> Result<(), String> {
    let (iface, gateway_ip, dry, lease) = {
        let s = state.read().await;
        if !s.cfg.enabled {
            return Err("containment is turned off (set [contain] enabled = true)".into());
        }
        if !cfg!(target_os = "linux") {
            return Err("ARP isolation runs on Linux only".into());
        }
        if let Some(why) = s.excluded(ip) {
            return Err(format!("refusing to contain {ip}: {why}"));
        }
        let Some(iface) = s.iface.clone() else {
            return Err("no usable network interface for containment".into());
        };
        (iface, s.gateway_ip, s.cfg.dry_run, s.cfg.lease_minutes.max(1))
    };

    let table = read_arp_table().await;
    let Some(mac) = table.get(&ip).copied() else {
        return Err(format!("don't know {ip}'s hardware address yet; cannot contain or recover it"));
    };
    let Some(gw_mac) = table.get(&gateway_ip).copied() else {
        return Err("don't know the gateway's hardware address yet; refusing to cut without a way back".into());
    };

    let t = Target { ip, mac, gw_mac, since: now(), until: now() + (lease as i64) * 60 };
    // Poison once right away, then the driver keeps it up.
    if !dry {
        let _ = send_poison(&iface, &t, gateway_ip);
    } else {
        println!("picket: [dry-run] would poison {ip} (gateway {gateway_ip} -> {})", mac_str(&iface.mac));
    }
    {
        let mut s = state.write().await;
        s.active.insert(ip, t);
    }
    persist(state).await;
    Ok(())
}

/// Restores a contained device at once with a corrective-ARP burst, then forgets
/// it. Safe to call for an address that is not contained.
pub async fn release(state: &SharedContain, ip: Ipv4Addr) -> Result<(), String> {
    let removed = {
        let mut s = state.write().await;
        s.active.remove(&ip)
    };
    if let Some((iface, gateway_ip, dry)) = {
        let s = state.read().await;
        s.iface.clone().map(|i| (i, s.gateway_ip, s.cfg.dry_run))
    } {
        if let Some(t) = &removed {
            if dry {
                println!("picket: [dry-run] would restore {ip}");
            } else {
                correct(&iface, t, gateway_ip);
            }
        }
    }
    persist(state).await;
    Ok(())
}

/// The driver: keeps every contained device cut, and auto-releases one whose
/// lease has run out. Runs for the life of the process.
pub async fn run(state: SharedContain) {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(TICK_SECS)).await;
        let (iface, gateway_ip, dry) = {
            let s = state.read().await;
            match s.iface.clone() {
                Some(i) if s.cfg.enabled => (i, s.gateway_ip, s.cfg.dry_run),
                _ => continue,
            }
        };
        let (keep, expired): (Vec<Target>, Vec<Target>) = {
            let s = state.read().await;
            let n = now();
            s.active.values().cloned().partition(|t| t.until > n)
        };
        for t in &keep {
            if !dry {
                let _ = send_poison(&iface, t, gateway_ip);
            }
        }
        if !expired.is_empty() {
            for t in &expired {
                if !dry {
                    correct(&iface, t, gateway_ip);
                }
                println!("picket: containment lease ended for {}, restored it.", t.ip);
            }
            let mut s = state.write().await;
            for t in &expired {
                s.active.remove(&t.ip);
            }
            drop(s);
            persist(&state).await;
        }
    }
}

/// Restores every contained device. Called on shutdown so a stop never leaves a
/// device cut.
pub async fn release_all(state: &SharedContain) {
    let (iface, gateway_ip, dry, targets) = {
        let s = state.read().await;
        (s.iface.clone(), s.gateway_ip, s.cfg.dry_run, s.active.values().cloned().collect::<Vec<_>>())
    };
    if let Some(iface) = iface {
        for t in &targets {
            if !dry {
                correct(&iface, t, gateway_ip);
            }
        }
    }
    if !targets.is_empty() {
        println!("picket: restored {} contained device(s) on shutdown.", targets.len());
    }
    let mut s = state.write().await;
    s.active.clear();
    drop(s);
    persist(state).await;
}

/// On startup, send a corrective burst for anything that was contained when
/// picket last stopped, then forget it. A restart never silently keeps a device
/// cut; it heals and starts clean.
pub async fn boot_recover(state: &SharedContain) {
    let saved = load_persisted();
    if saved.is_empty() {
        return;
    }
    let (iface, gateway_ip) = {
        let s = state.read().await;
        (s.iface.clone(), s.gateway_ip)
    };
    if let Some(iface) = iface {
        for (ip, mac, gw_mac) in &saved {
            let t = Target { ip: *ip, mac: *mac, gw_mac: *gw_mac, since: 0, until: 0 };
            correct(&iface, &t, gateway_ip);
        }
        println!("picket: cleared {} leftover containment(s) from a previous run.", saved.len());
    }
    let _ = std::fs::remove_file(persist_path());
}

// --- ARP frames -----------------------------------------------------------

/// Sends the poison: tells the target that the gateway's IP is at picket's MAC,
/// so the target's gateway-bound traffic lands on picket and is dropped.
fn send_poison(iface: &Iface, t: &Target, gateway_ip: Ipv4Addr) -> Result<(), String> {
    let frame = arp_reply(iface.mac, t.mac, iface.mac, gateway_ip, t.mac, t.ip);
    raw_send(iface, t.mac, &frame)
}

/// Sends the cure: tells the target the gateway's IP is at its real MAC again.
fn correct(iface: &Iface, t: &Target, gateway_ip: Ipv4Addr) {
    let frame = arp_reply(iface.mac, t.mac, t.gw_mac, gateway_ip, t.mac, t.ip);
    for _ in 0..CORRECT_BURST {
        let _ = raw_send(iface, t.mac, &frame);
    }
}

/// Builds a 42-byte Ethernet+ARP reply frame.
/// `eth_src`/`eth_dst` address the frame; `sha`/`spa` are the claim it makes
/// (hardware and protocol address of the sender it impersonates); `tha`/`tpa`
/// are the device being told.
fn arp_reply(eth_src: [u8; 6], eth_dst: [u8; 6], sha: [u8; 6], spa: Ipv4Addr, tha: [u8; 6], tpa: Ipv4Addr) -> [u8; 42] {
    let mut f = [0u8; 42];
    f[0..6].copy_from_slice(&eth_dst);
    f[6..12].copy_from_slice(&eth_src);
    f[12..14].copy_from_slice(&[0x08, 0x06]); // ethertype ARP
    f[14..16].copy_from_slice(&[0x00, 0x01]); // htype Ethernet
    f[16..18].copy_from_slice(&[0x08, 0x00]); // ptype IPv4
    f[18] = 6; // hlen
    f[19] = 4; // plen
    f[20..22].copy_from_slice(&[0x00, 0x02]); // op reply
    f[22..28].copy_from_slice(&sha);
    f[28..32].copy_from_slice(&spa.octets());
    f[32..38].copy_from_slice(&tha);
    f[38..42].copy_from_slice(&tpa.octets());
    f
}

#[cfg(target_os = "linux")]
fn raw_send(iface: &Iface, dst_mac: [u8; 6], frame: &[u8]) -> Result<(), String> {
    use std::os::raw::c_void;
    unsafe {
        let proto = (libc::ETH_P_ARP as u16).to_be();
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto as i32);
        if fd < 0 {
            return Err("raw socket failed (needs CAP_NET_RAW)".into());
        }
        let mut sa: libc::sockaddr_ll = std::mem::zeroed();
        sa.sll_family = libc::AF_PACKET as u16;
        sa.sll_protocol = proto;
        sa.sll_ifindex = iface.index;
        sa.sll_halen = 6;
        sa.sll_addr[..6].copy_from_slice(&dst_mac);
        let r = libc::sendto(
            fd,
            frame.as_ptr() as *const c_void,
            frame.len(),
            0,
            &sa as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        );
        libc::close(fd);
        if r < 0 {
            return Err("sending ARP frame failed".into());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn raw_send(_iface: &Iface, _dst_mac: [u8; 6], _frame: &[u8]) -> Result<(), String> {
    Err("ARP isolation runs on Linux only".into())
}

// --- discovery and helpers -------------------------------------------------

/// Finds the interface to send from: the one named in config, else the default
/// route's. Reads its index and MAC from /sys. Linux only.
fn discover_iface(override_name: Option<&str>) -> Option<Iface> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let name = match override_name {
        Some(n) => n.to_string(),
        None => default_route_iface()?,
    };
    let index: i32 = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok()?.trim().parse().ok()?;
    let mac = parse_mac(std::fs::read_to_string(format!("/sys/class/net/{name}/address")).ok()?.trim())?;
    Some(Iface { name, index, mac })
}

#[cfg(target_os = "linux")]
fn default_route_iface() -> Option<String> {
    let out = std::process::Command::new("ip").args(["route", "show", "default"]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // "default via 192.168.86.1 dev eth0 ..."
    let mut it = text.split_whitespace();
    while let Some(w) = it.next() {
        if w == "dev" {
            return it.next().map(|s| s.to_string());
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn default_route_iface() -> Option<String> {
    None
}

/// Reads the whole ARP cache as a map of IPv4 -> MAC bytes.
async fn read_arp_table() -> HashMap<Ipv4Addr, [u8; 6]> {
    let out = tokio::process::Command::new("arp").arg("-an").output().await;
    let text = match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(),
        Err(_) => return HashMap::new(),
    };
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some((ip, mac)) = parse_ip_mac(line) {
            map.insert(ip, mac);
        }
    }
    map
}

/// "? (192.168.86.1) at aa:bb:cc:dd:ee:ff on eth0 ...". None for incomplete rows.
fn parse_ip_mac(line: &str) -> Option<(Ipv4Addr, [u8; 6])> {
    let s = line.find('(')? + 1;
    let e = line[s..].find(')')? + s;
    let ip: Ipv4Addr = line[s..e].parse().ok()?;
    let at = line[e..].find(" at ")? + e + 4;
    let mac = line[at..].split_whitespace().next()?;
    Some((ip, parse_mac(mac)?))
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut n = 0;
    for part in s.split(':') {
        if n >= 6 {
            return None;
        }
        out[n] = u8::from_str_radix(part, 16).ok()?;
        n += 1;
    }
    if n == 6 {
        Some(out)
    } else {
        None
    }
}

fn mac_str(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn persist_path() -> PathBuf {
    crate::engine::data_dir().join("contained.txt")
}

/// Mirrors the contained set to disk (ip, target mac, gateway mac per line) so a
/// restart can send a corrective burst for anything left cut.
async fn persist(state: &SharedContain) {
    let lines: Vec<String> = {
        let s = state.read().await;
        s.active.values().map(|t| format!("{}\t{}\t{}", t.ip, mac_str(&t.mac), mac_str(&t.gw_mac))).collect()
    };
    let path = persist_path();
    if lines.is_empty() {
        let _ = std::fs::remove_file(&path);
        return;
    }
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(&path, lines.join("\n"));
}

fn load_persisted() -> Vec<(Ipv4Addr, [u8; 6], [u8; 6])> {
    let Ok(text) = std::fs::read_to_string(persist_path()) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| {
            let mut it = l.split('\t');
            let ip = it.next()?.parse().ok()?;
            let mac = parse_mac(it.next()?)?;
            let gw = parse_mac(it.next()?)?;
            Some((ip, mac, gw))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_mac() {
        assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff"), Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        assert_eq!(parse_mac("aa:bb:cc"), None);
        assert_eq!(parse_mac("zz:bb:cc:dd:ee:ff"), None);
    }

    #[test]
    fn builds_a_well_formed_arp_reply() {
        let sha = [0x02, 0, 0, 0, 0, 0x11];
        let tha = [0x02, 0, 0, 0, 0, 0x22];
        let f = arp_reply(sha, tha, sha, Ipv4Addr::new(192, 168, 86, 1), tha, Ipv4Addr::new(192, 168, 86, 50));
        assert_eq!(&f[0..6], &tha, "destination is the target");
        assert_eq!(&f[6..12], &sha, "source is us");
        assert_eq!(&f[12..14], &[0x08, 0x06], "ethertype ARP");
        assert_eq!(&f[20..22], &[0x00, 0x02], "op is reply");
        assert_eq!(&f[28..32], &[192, 168, 86, 1], "claims the gateway IP");
        assert_eq!(&f[38..42], &[192, 168, 86, 50], "addressed to the target IP");
    }

    #[test]
    fn exclusions_protect_the_network() {
        let s = ContainState {
            cfg: Cfg::default(),
            iface: None,
            gateway_ip: Ipv4Addr::new(192, 168, 86, 1),
            own_ip: Ipv4Addr::new(192, 168, 86, 106),
            ignore: vec!["192.168.86.64".into()],
            active: HashMap::new(),
        };
        assert!(s.excluded(Ipv4Addr::new(192, 168, 86, 1)).is_some(), "gateway");
        assert!(s.excluded(Ipv4Addr::new(192, 168, 86, 106)).is_some(), "own host");
        assert!(s.excluded(Ipv4Addr::new(192, 168, 86, 64)).is_some(), "ignore list");
        assert!(s.excluded(Ipv4Addr::new(10, 0, 0, 5)).is_some(), "off-subnet");
        assert!(s.excluded(Ipv4Addr::new(192, 168, 86, 233)).is_none(), "a normal device is allowed");
    }
}
