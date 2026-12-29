use crate::model::{Event, EventKind};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Sender;

/// A small DNS forwarder: devices point their DNS here, picket records every
/// lookup (which device asked for which domain), blocks anything on the
/// blocklist (returns NXDOMAIN), and relays the rest to an upstream resolver.
/// This feeds the Traffic view and gives ad/tracker/malware blocking.
pub fn spawn(bind: String, port: u16, upstream: String, doh: Option<String>, block: Arc<HashSet<String>>, tx: Sender<Event>) {
    tokio::spawn(async move {
        match upstream.parse::<SocketAddr>() {
            Ok(up) => {
                if let Err(e) = serve(&bind, port, up, doh, block, tx).await {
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

async fn serve(bind: &str, port: u16, upstream: SocketAddr, doh: Option<String>, block: Arc<HashSet<String>>, tx: Sender<Event>) -> anyhow::Result<()> {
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
        let doh = doh.clone();
        let http = http.clone();
        tokio::spawn(async move {
            let domain = qname(&query);
            let blocked = domain.as_deref().map(|d| is_blocked(d, &block)).unwrap_or(false);
            if let Some(d) = &domain {
                let detail = if blocked { "blocked" } else { "" };
                let _ = tx.send(Event::new(EventKind::DnsQuery, peer.ip().to_string(), d.clone(), detail)).await;
            }
            if blocked {
                let _ = sock.send_to(&nxdomain(&query), peer).await;
            } else if let Ok(answer) = forward(&query, upstream, &doh, &http).await {
                let _ = sock.send_to(&answer, peer).await;
            }
        });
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
    use super::{is_blocked, qname};
    use std::collections::HashSet;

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
