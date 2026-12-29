use crate::model::{Event, EventKind};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc::Sender;
use tokio::sync::Semaphore;

const PORTS: [u16; 6] = [22, 23, 80, 443, 554, 5555];
const CONNECT_WAIT: Duration = Duration::from_millis(600);
const RESCAN_EVERY: Duration = Duration::from_secs(3600);
const MAX_INFLIGHT: usize = 96;

/// Periodically finds the live devices on a private /24: a device counts if it
/// answers a ping or a connection. Each is named by reverse DNS where the router
/// knows it. Read-only: it opens a connection and drops it, changing nothing.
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
        let permit = limit.clone().acquire_owned().await.expect("semaphore open");
        let tx = tx.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let open = open_ports(ip).await;
            if open.is_empty() && !pings(ip).await {
                return;
            }
            let name = reverse(ip).await.unwrap_or_default();
            let _ = tx.send(Event::new(EventKind::DeviceSeen, "scan", ip.to_string(), name)).await;
            for port in &open {
                let _ = tx.send(Event::new(EventKind::OpenPort, ip.to_string(), format!("{ip}:{port}"), format!("port {port} is open"))).await;
            }
            if open.contains(&554) {
                if let Some(server) = rtsp_server(ip).await {
                    let low = server.to_lowercase();
                    if low.contains("hipcam") || low.contains("realserver") {
                        let _ = tx.send(Event::new(EventKind::CameraRisk, ip.to_string(), format!("camera:{ip}"), server)).await;
                    }
                }
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
}

async fn open_ports(ip: Ipv4Addr) -> Vec<u16> {
    let mut open = Vec::new();
    for port in PORTS {
        if tokio::time::timeout(CONNECT_WAIT, TcpStream::connect((ip, port))).await.is_ok_and(|r| r.is_ok()) {
            open.push(port);
        }
    }
    open
}

/// True if the host answers one ICMP echo. Uses the system `ping`, which is
/// unprivileged on Linux, so no raw-socket capability is needed for discovery.
async fn pings(ip: Ipv4Addr) -> bool {
    Command::new("ping")
        .args(["-c", "1", "-W", "1", &ip.to_string()])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Asks an RTSP camera what its video server software is (the Server header),
/// so a known-vulnerable one can be flagged. Sends no credentials.
async fn rtsp_server(ip: Ipv4Addr) -> Option<String> {
    let mut stream = tokio::time::timeout(CONNECT_WAIT, TcpStream::connect((ip, 554))).await.ok()?.ok()?;
    let req = format!("OPTIONS rtsp://{ip}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await.ok()?.ok()?;
    let text = String::from_utf8_lossy(&buf[..n]);
    text.lines()
        .find(|l| l.to_lowercase().starts_with("server:"))
        .and_then(|l| l.split_once(':').map(|(_, v)| v))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// The device's name by reverse DNS, as the router knows it, or None.
async fn reverse(ip: Ipv4Addr) -> Option<String> {
    let out = Command::new("getent").args(["hosts", &ip.to_string()]).output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let name = text.split_whitespace().nth(1)?.trim_end_matches('.').to_string();
    if name.is_empty() || name == ip.to_string() {
        None
    } else {
        Some(name)
    }
}

/// Expands a private /24 into its usable host addresses. Only private ranges are
/// allowed, so picket never scans the public internet.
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
