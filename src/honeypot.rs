use crate::model::{Event, EventKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::Sender;

/// Opens a decoy TCP service on each port. Nothing on the network should ever
/// connect to these, so any connection is reported as a honeypot hit. This is
/// the low-false-positive core: a decoy touch is suspicious by construction.
///
/// Returns the ports that were actually bound, so the UI only claims a trap is
/// set when it really is (privileged ports fail to bind without root).
pub async fn spawn(ports: Vec<u16>, tx: Sender<Event>) -> Vec<u16> {
    let mut bound = Vec::new();
    for port in ports {
        match TcpListener::bind(("0.0.0.0", port)).await {
            Ok(listener) => {
                bound.push(port);
                let tx = tx.clone();
                tokio::spawn(async move { serve(listener, port, tx).await });
            }
            Err(e) => eprintln!("picket: decoy on port {port} not set: {e}"),
        }
    }
    bound
}

async fn serve(listener: TcpListener, port: u16, tx: Sender<Event>) {
    loop {
        let (mut sock, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("picket: decoy on port {port} stopped: {e}");
                return;
            }
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut first = [0u8; 256];
            let n = sock.read(&mut first).await.unwrap_or(0);
            let probe = String::from_utf8_lossy(&first[..n]).trim().to_string();
            let _ = sock.write_all(banner(port).as_bytes()).await;
            let detail = if probe.is_empty() {
                format!("connected to the decoy on port {port}")
            } else {
                format!("sent {:?} to the decoy on port {port}", truncate(&probe, 80))
            };
            let _ = tx.send(Event::new(EventKind::HoneypotHit, peer.ip().to_string(), format!("decoy:{port}"), detail)).await;
        });
    }
}

/// A plausible banner so a scanner believes the decoy is a real service.
fn banner(port: u16) -> &'static str {
    match port {
        80 => "HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"router\"\r\n\r\n",
        23 | 2323 => "\r\nlogin: ",
        5555 => "",
        _ => "\r\n",
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}…")
    }
}
