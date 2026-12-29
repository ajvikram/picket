use crate::model::{Event, EventKind};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

/// Tails a DNS query log (dnsmasq, Pi-hole or AdGuard Home) and reports each
/// lookup as a DnsQuery event, so picket can see where devices reach out. It
/// needs a log to read; it does not intercept DNS itself.
pub fn spawn(path: String, tx: Sender<Event>) {
    tokio::spawn(async move {
        if let Err(e) = tail(&path, tx).await {
            eprintln!("picket: dns log {path}: {e}");
        }
    });
}

async fn tail(path: &str, tx: Sender<Event>) -> anyhow::Result<()> {
    let mut pos = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let Ok(file) = std::fs::File::open(path) else { continue };
        let len = file.metadata()?.len();
        if len < pos {
            pos = 0; // the log was rotated
        }
        if len == pos {
            continue;
        }
        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(pos))?;
        for line in reader.lines().map_while(Result::ok) {
            if let Some((client, domain)) = parse(&line) {
                let _ = tx.send(Event::new(EventKind::DnsQuery, client, domain, line)).await;
            }
        }
        pos = len;
    }
}

/// Parses a dnsmasq-style line, e.g.
/// "... dnsmasq[1]: query[A] example.com from 192.168.1.5".
fn parse(line: &str) -> Option<(String, String)> {
    let after = line.split("query[").nth(1)?.split_once("] ")?.1;
    let (domain, rest) = after.split_once(' ')?;
    let client = rest.strip_prefix("from ")?.trim();
    if domain.is_empty() || client.is_empty() {
        return None;
    }
    Some((client.to_string(), domain.to_string()))
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn reads_a_dnsmasq_line() {
        let line = "Dec 28 12:00:00 host dnsmasq[1]: query[A] ads.example.com from 192.168.86.40";
        assert_eq!(parse(line), Some(("192.168.86.40".into(), "ads.example.com".into())));
        assert_eq!(parse("not a query line"), None);
    }
}
