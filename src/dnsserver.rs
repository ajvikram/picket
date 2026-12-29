use crate::model::{Event, EventKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::Sender;

/// A small DNS forwarder: devices point their DNS here, picket records every
/// lookup (which device asked for which domain) and relays it to an upstream
/// resolver. This feeds the Traffic view without a separate Pi-hole.
pub fn spawn(bind: String, port: u16, upstream: String, tx: Sender<Event>) {
    tokio::spawn(async move {
        match upstream.parse::<SocketAddr>() {
            Ok(up) => {
                if let Err(e) = serve(&bind, port, up, tx).await {
                    eprintln!("picket: dns forwarder on {bind}:{port} stopped: {e}");
                }
            }
            Err(e) => eprintln!("picket: bad dns_upstream {upstream}: {e}"),
        }
    });
}

async fn serve(bind: &str, port: u16, upstream: SocketAddr, tx: Sender<Event>) -> anyhow::Result<()> {
    let sock = Arc::new(UdpSocket::bind((bind, port)).await?);
    let mut buf = [0u8; 1500];
    loop {
        let (n, client) = sock.recv_from(&mut buf).await?;
        let query = buf[..n].to_vec();
        let sock = sock.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Some(domain) = qname(&query) {
                let _ = tx
                    .send(Event::new(EventKind::DnsQuery, client.ip().to_string(), domain, String::new()))
                    .await;
            }
            if let Ok(answer) = forward(&query, upstream).await {
                let _ = sock.send_to(&answer, client).await;
            }
        });
    }
}

async fn forward(query: &[u8], upstream: SocketAddr) -> anyhow::Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(query, upstream).await?;
    let mut buf = vec![0u8; 1500];
    let n = tokio::time::timeout(Duration::from_secs(4), sock.recv(&mut buf)).await??;
    buf.truncate(n);
    Ok(buf)
}

/// Extracts the queried domain from a DNS packet (the first question's QNAME).
fn qname(packet: &[u8]) -> Option<String> {
    if packet.len() < 13 {
        return None;
    }
    let mut i = 12; // past the fixed 12-byte header
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(i)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None; // a question has no compression
        }
        i += 1;
        let label = packet.get(i..i + len)?;
        labels.push(String::from_utf8_lossy(label).to_string());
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
    use super::qname;

    #[test]
    fn reads_the_queried_name() {
        // header (12 bytes) + 3"www"7"example"3"com"0 + qtype/qclass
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
}
