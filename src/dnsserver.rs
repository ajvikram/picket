use crate::model::{Event, EventKind};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Sender;
use tokio::sync::RwLock;

/// A set of domains the homeowner has blocked by hand from the dashboard. It is
/// held behind a lock so the web handler can change it while the forwarder runs,
/// and mirrored to a file so it survives a restart.
pub type UserBlock = Arc<RwLock<HashSet<String>>>;

/// A small DNS forwarder: devices point their DNS here, picket records every
/// lookup (which device asked for which domain), blocks anything on the
/// blocklist (returns NXDOMAIN), and relays the rest to an upstream resolver.
/// This feeds the Traffic view and gives ad/tracker/malware blocking.
#[allow(clippy::too_many_arguments)]
pub fn spawn(bind: String, port: u16, upstream: String, doh: Option<String>, geoip: Arc<Option<maxminddb::Reader<Vec<u8>>>>, block: Arc<HashSet<String>>, user_block: UserBlock, country_block: UserBlock, tx: Sender<Event>) {
    tokio::spawn(async move {
        match upstream.parse::<SocketAddr>() {
            Ok(up) => {
                if let Err(e) = serve(&bind, port, up, doh, geoip, block, user_block, country_block, tx).await {
                    eprintln!("picket: dns forwarder on {bind}:{port} stopped: {e}");
                }
            }
            Err(e) => eprintln!("picket: bad dns_upstream {upstream}: {e}"),
        }
    });
}

/// Builds the blocked-domain set from an inline list and an optional file. The
/// file is one domain per line, or hosts format (`0.0.0.0 domain`); `#` is a
/// comment.
pub fn blocklist(inline: &[String], file: &Option<String>) -> HashSet<String> {
    let mut set: HashSet<String> = inline.iter().map(|d| d.trim().to_lowercase()).filter(|d| !d.is_empty()).collect();
    if let Some(path) = file {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                for line in text.lines() {
                    let line = line.split('#').next().unwrap_or("").trim();
                    if line.is_empty() {
                        continue;
                    }
                    if let Some(domain) = line.split_whitespace().last() {
                        set.insert(domain.to_lowercase());
                    }
                }
            }
            Err(e) => eprintln!("picket: could not read dns_block_file {path}: {e}"),
        }
    }
    set
}

/// The file that mirrors the homeowner's hand-picked blocks, one domain a line.
pub fn user_block_path() -> PathBuf {
    crate::engine::data_dir().join("user_block.txt")
}

/// Loads the hand-picked blocks saved by earlier dashboard clicks.
pub fn load_user_block() -> HashSet<String> {
    match std::fs::read_to_string(user_block_path()) {
        Ok(text) => text.lines().map(|l| l.trim().to_lowercase()).filter(|l| !l.is_empty()).collect(),
        Err(_) => HashSet::new(),
    }
}

/// Writes the hand-picked blocks back to disk, sorted, so they survive a restart.
pub fn save_user_block(set: &HashSet<String>) {
    let path = user_block_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut domains: Vec<&String> = set.iter().collect();
    domains.sort();
    let body: String = domains.iter().map(|d| format!("{d}\n")).collect();
    if let Err(e) = std::fs::write(&path, body) {
        eprintln!("picket: could not write {}: {e}", path.display());
    }
}

/// The file mirroring the blocked destination countries, one two-letter code a line.
pub fn country_block_path() -> PathBuf {
    crate::engine::data_dir().join("country_block.txt")
}

/// Loads the blocked countries saved earlier.
pub fn load_country_block() -> HashSet<String> {
    match std::fs::read_to_string(country_block_path()) {
        Ok(text) => text.lines().map(|l| l.trim().to_uppercase()).filter(|l| l.len() == 2).collect(),
        Err(_) => HashSet::new(),
    }
}

/// Writes the blocked countries back to disk, sorted.
pub fn save_country_block(set: &HashSet<String>) {
    let path = country_block_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut cc: Vec<&String> = set.iter().collect();
    cc.sort();
    let body: String = cc.iter().map(|c| format!("{c}\n")).collect();
    if let Err(e) = std::fs::write(&path, body) {
        eprintln!("picket: could not write {}: {e}", path.display());
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve(bind: &str, port: u16, upstream: SocketAddr, doh: Option<String>, geoip: Arc<Option<maxminddb::Reader<Vec<u8>>>>, block: Arc<HashSet<String>>, user_block: UserBlock, country_block: UserBlock, tx: Sender<Event>) -> anyhow::Result<()> {
    let sock = Arc::new(UdpSocket::bind((bind, port)).await?);
    let doh = Arc::new(doh);
    let http = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().unwrap_or_default();
    let mut buf = [0u8; 1500];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let query = buf[..n].to_vec();
        let sock = sock.clone();
        let tx = tx.clone();
        let block = block.clone();
        let user_block = user_block.clone();
        let country_block = country_block.clone();
        let doh = doh.clone();
        let http = http.clone();
        let geoip = geoip.clone();
        tokio::spawn(async move {
            let domain = qname(&query);
            let blocked = match domain.as_deref() {
                Some(d) => {
                    is_blocked(d, &block) || {
                        let picked = user_block.read().await;
                        is_blocked(d, &picked)
                    }
                }
                None => false,
            };
            if blocked {
                if let Some(d) = &domain {
                    let _ = tx.send(Event::new(EventKind::DnsQuery, peer.ip().to_string(), d.clone(), "blocked")).await;
                }
                let _ = sock.send_to(&nxdomain(&query), peer).await;
                return;
            }
            let answer = forward(&query, upstream, &doh, &http).await;
            let country = match &answer {
                Ok(a) => geoip
                    .as_ref()
                    .as_ref()
                    .and_then(|r| first_a(a).and_then(|ip| country_of(r, ip)))
                    .unwrap_or_default(),
                Err(_) => String::new(),
            };
            if !country.is_empty() && { country_block.read().await.contains(&country) } {
                if let Some(d) = &domain {
                    let _ = tx.send(Event::new(EventKind::DnsQuery, peer.ip().to_string(), d.clone(), "blocked")).await;
                }
                let _ = sock.send_to(&nxdomain(&query), peer).await;
                return;
            }
            if let Some(d) = &domain {
                let _ = tx.send(Event::new(EventKind::DnsQuery, peer.ip().to_string(), d.clone(), country.as_str())).await;
            }
            if let Ok(a) = answer {
                let _ = sock.send_to(&a, peer).await;
            }
        });
    }
}

/// Looks up the two-letter country of an IPv4 address in the GeoLite2 database.
fn country_of(reader: &maxminddb::Reader<Vec<u8>>, ip: std::net::Ipv4Addr) -> Option<String> {
    let found: Result<maxminddb::geoip2::Country, _> = reader.lookup(std::net::IpAddr::V4(ip));
    found.ok().and_then(|c| c.country).and_then(|c| c.iso_code).map(|s| s.to_string())
}

/// Pulls the first A-record address out of a DNS response, walking the answer
/// section and following name-compression pointers. None if there is no A record.
fn first_a(buf: &[u8]) -> Option<std::net::Ipv4Addr> {
    if buf.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        p = skip_name(buf, p)?;
        p = p.checked_add(4)?;
    }
    for _ in 0..an {
        p = skip_name(buf, p)?;
        if p + 10 > buf.len() {
            return None;
        }
        let typ = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let rdlen = u16::from_be_bytes([buf[p + 8], buf[p + 9]]) as usize;
        p += 10;
        if p + rdlen > buf.len() {
            return None;
        }
        if typ == 1 && rdlen == 4 {
            return Some(std::net::Ipv4Addr::new(buf[p], buf[p + 1], buf[p + 2], buf[p + 3]));
        }
        p += rdlen;
    }
    None
}

/// Advances past a DNS name, which is a run of length-prefixed labels ending in a
/// zero byte, or a two-byte compression pointer.
fn skip_name(buf: &[u8], mut p: usize) -> Option<usize> {
    loop {
        let len = *buf.get(p)?;
        if len & 0xC0 == 0xC0 {
            return Some(p + 2);
        }
        if len == 0 {
            return Some(p + 1);
        }
        p += 1 + len as usize;
    }
}

async fn forward(query: &[u8], upstream: SocketAddr, doh: &Option<String>, http: &reqwest::Client) -> anyhow::Result<Vec<u8>> {
    if let Some(url) = doh.as_deref() {
        let resp = http
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(query.to_vec())
            .send()
            .await?
            .error_for_status()?;
        return Ok(resp.bytes().await?.to_vec());
    }
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(query, upstream).await?;
    let mut buf = vec![0u8; 1500];
    let n = tokio::time::timeout(Duration::from_secs(4), sock.recv(&mut buf)).await??;
    buf.truncate(n);
    Ok(buf)
}

/// A domain is blocked if it, or any parent domain, is on the list.
fn is_blocked(domain: &str, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    let mut d = domain;
    loop {
        if set.contains(d) {
            return true;
        }
        match d.split_once('.') {
            Some((_, rest)) => d = rest,
            None => return false,
        }
    }
}

/// Turns a query into an NXDOMAIN answer: QR set, RCODE 3, no records, question
/// echoed. The client treats the domain as non-existent.
fn nxdomain(query: &[u8]) -> Vec<u8> {
    let mut r = query.to_vec();
    if r.len() >= 12 {
        r[2] = 0x81; // QR=1, RD copied
        r[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
        for b in &mut r[6..12] {
            *b = 0; // no answer/authority/additional records
        }
    }
    r
}

/// Extracts the queried domain from a DNS packet (the first question's QNAME).
fn qname(packet: &[u8]) -> Option<String> {
    if packet.len() < 13 {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(i)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        i += 1;
        let label = packet.get(i..i + len)?;
        labels.push(String::from_utf8_lossy(label).to_lowercase());
        i += len;
        if labels.len() > 20 {
            return None;
        }
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

#[cfg(test)]
mod tests {
    use super::{first_a, is_blocked, qname};
    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    #[test]
    fn reads_the_first_a_record() {
        let mut p = vec![0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]; // header: 1 question, 1 answer
        p.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]); // question: "a" A IN
        p.extend_from_slice(&[0xC0, 0x0C]); // answer name: pointer to the question
        p.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0x3C]); // A, IN, ttl
        p.extend_from_slice(&[0, 4, 1, 2, 3, 4]); // rdlength 4, 1.2.3.4
        assert_eq!(first_a(&p), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(first_a(&[0u8; 12]), None);
    }

    #[test]
    fn reads_the_queried_name() {
        let mut p = vec![0u8; 12];
        for part in ["www", "example", "com"] {
            p.push(part.len() as u8);
            p.extend_from_slice(part.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(qname(&p).as_deref(), Some("www.example.com"));
        assert_eq!(qname(&[0u8; 4]), None);
    }

    #[test]
    fn blocks_a_domain_and_its_subdomains() {
        let set: HashSet<String> = ["doubleclick.net".to_string()].into_iter().collect();
        assert!(is_blocked("doubleclick.net", &set));
        assert!(is_blocked("ads.g.doubleclick.net", &set));
        assert!(!is_blocked("example.com", &set));
        assert!(!is_blocked("notdoubleclick.net", &set));
    }
}
