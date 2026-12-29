use crate::model::{Event, EventKind};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc::Sender;
use tokio::sync::Semaphore;

const PORTS: [u16; 5] = [22, 23, 80, 554, 5555];
const CONNECT_WAIT: Duration = Duration::from_millis(600);
const RESCAN_EVERY: Duration = Duration::from_secs(3600);
const MAX_INFLIGHT: usize = 128;

/// Periodically probes a private /24 for reachable ports. This is active but
/// read-only: it opens a connection and drops it, changing nothing.
pub fn spawn(cidr: String, tx: Sender<Event>) {
    tokio::spawn(async move {
        loop {
            match hosts(&cidr) {
                Ok(addrs) => sweep(addrs, &tx).await,
                Err(e) => eprintln!("picket: not scanning {cidr}: {e}"),
            }
            tokio::time::sleep(RESCAN_EVERY).await;
        }
    });
}

async fn sweep(addrs: Vec<Ipv4Addr>, tx: &Sender<Event>) {
    let me = crate::model::own_ip();
    let limit = Arc::new(Semaphore::new(MAX_INFLIGHT));
    let mut tasks = Vec::new();
    for ip in addrs {
        if Some(ip) == me {
            continue;
        }
        for port in PORTS {
            let permit = limit.clone().acquire_owned().await.expect("semaphore open");
            let tx = tx.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = permit;
                if tokio::time::timeout(CONNECT_WAIT, TcpStream::connect((ip, port))).await.is_ok_and(|r| r.is_ok()) {
                    let _ = tx.send(Event::new(EventKind::DeviceSeen, "scan", ip.to_string(), "answered a connection")).await;
                    let _ = tx.send(Event::new(EventKind::OpenPort, ip.to_string(), format!("{ip}:{port}"), format!("port {port} is open"))).await;
                }
            }));
        }
    }
    for t in tasks {
        let _ = t.await;
    }
}

/// Expands a private /24 into its usable host addresses. Only private ranges
/// are allowed, so picket never scans the public internet.
fn hosts(cidr: &str) -> anyhow::Result<Vec<Ipv4Addr>> {
    let (base, bits) = cidr.split_once('/').ok_or_else(|| anyhow::anyhow!("expected a.b.c.0/24"))?;
    if bits.trim() != "24" {
        anyhow::bail!("only /24 is supported in this version");
    }
    let net: Ipv4Addr = base.trim().parse()?;
    if !net.is_private() {
        anyhow::bail!("refusing to scan a non-private range");
    }
    let [a, b, c, _] = net.octets();
    Ok((1u8..=254).map(|d| Ipv4Addr::new(a, b, c, d)).collect())
}
