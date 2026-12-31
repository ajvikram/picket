//! Watches for a rogue DHCP server: a box other than the gateway handing out
//! leases, the classic way a man-in-the-middle points your devices at its own
//! DNS or router. On a timer it broadcasts one DHCPDISCOVER and reads the
//! OFFERs that come back; any server identifier that is not the gateway is
//! reported. It never REQUESTs or accepts a lease — it only listens.
//!
//! The socket half is Linux-only (it needs broadcast and, ideally, port 68).
//! The packet build/parse are plain functions so they can be unit-tested
//! anywhere.

#[cfg(target_os = "linux")]
use crate::model::{Event, EventKind};
#[cfg(target_os = "linux")]
use std::net::UdpSocket;
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::sync::mpsc::Sender;

use std::net::Ipv4Addr;

const COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Start the rogue-DHCP watch on its own thread (Linux only). `gateway` is the
/// address we expect DHCP to come from; any other server is flagged.
#[cfg(target_os = "linux")]
pub fn spawn(gateway: Option<String>, tx: Sender<Event>) {
    const SWEEP: Duration = Duration::from_secs(600);
    std::thread::spawn(move || loop {
        if let Err(e) = sweep(gateway.as_deref(), &tx) {
            eprintln!("picket: dhcp watch: {e}");
        }
        std::thread::sleep(SWEEP);
    });
}

/// One probe: broadcast a DISCOVER and report every non-gateway server that
/// offers a lease before the listen window closes.
#[cfg(target_os = "linux")]
fn sweep(gateway: Option<&str>, tx: &Sender<Event>) -> std::io::Result<()> {
    // Port 68 is usually held by the system's own DHCP client; fall back to an
    // ephemeral port so we still send the probe and read any broadcast replies.
    let sock = UdpSocket::bind("0.0.0.0:68").or_else(|_| UdpSocket::bind("0.0.0.0:0"))?;
    sock.set_broadcast(true)?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;

    let xid = rand_xid();
    sock.send_to(&build_discover(xid), "255.255.255.255:67")?;

    let mut buf = [0u8; 1024];
    let mut seen = std::collections::HashSet::new();
    while let Ok((n, from)) = sock.recv_from(&mut buf) {
        if let Some(server) = parse_offer(&buf[..n], xid) {
            let sid = server.to_string();
            if Some(sid.as_str()) != gateway && seen.insert(sid.clone()) {
                let detail = format!(
                    "It offered a DHCP lease from {from}; your gateway is {}.",
                    gateway.unwrap_or("unknown")
                );
                let _ = tx.blocking_send(Event::new(EventKind::RogueDhcp, sid.clone(), sid, detail));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rand_xid() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ (d.as_secs() as u32))
        .unwrap_or(0x1234_5678)
}

/// Build a minimal BOOTP/DHCP DISCOVER with a locally-administered client MAC
/// derived from `xid` (we never use the result of any lease, so the MAC only has
/// to be well-formed).
#[allow(dead_code)]
fn build_discover(xid: u32) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1; // op: BOOTREQUEST
    p[1] = 1; // htype: ethernet
    p[2] = 6; // hlen
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80; // flags: broadcast
    let x = xid.to_be_bytes();
    p[28..34].copy_from_slice(&[0x02, x[0], x[1], x[2], x[3], 0x01]); // chaddr
    p[236..240].copy_from_slice(&COOKIE);
    p.extend_from_slice(&[53, 1, 1]); // option 53: DHCPDISCOVER
    p.extend_from_slice(&[55, 3, 1, 3, 6]); // option 55: ask for subnet, router, DNS
    p.push(255); // end
    p
}

/// Parse a reply: return the DHCP server identifier when the packet is a valid
/// OFFER for our transaction. `None` for anything else (wrong xid, not an offer,
/// malformed).
#[allow(dead_code)]
fn parse_offer(buf: &[u8], xid: u32) -> Option<Ipv4Addr> {
    if buf.len() < 240 || buf[0] != 2 || buf[4..8] != xid.to_be_bytes() || buf[236..240] != COOKIE {
        return None;
    }
    let mut i = 240;
    let mut is_offer = false;
    let mut server: Option<Ipv4Addr> = None;
    while i < buf.len() {
        match buf[i] {
            255 => break, // end
            0 => {
                i += 1; // pad
                continue;
            }
            code => {
                let len = *buf.get(i + 1)? as usize;
                let data = buf.get(i + 2..i + 2 + len)?;
                match code {
                    53 if data.first() == Some(&2) => is_offer = true,
                    54 if len == 4 => server = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
                    _ => {}
                }
                i += 2 + len;
            }
        }
    }
    if is_offer {
        server
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{build_discover, parse_offer, COOKIE};
    use std::net::Ipv4Addr;

    fn offer(xid: u32, server: [u8; 4], is_offer: bool) -> Vec<u8> {
        let mut p = vec![0u8; 240];
        p[0] = 2; // BOOTREPLY
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[236..240].copy_from_slice(&COOKIE);
        p.extend_from_slice(&[53, 1, if is_offer { 2 } else { 5 }]);
        p.extend_from_slice(&[54, 4, server[0], server[1], server[2], server[3]]);
        p.push(255);
        p
    }

    #[test]
    fn discover_is_well_formed() {
        let d = build_discover(0xABCD_1234);
        assert_eq!(d[0], 1);
        assert_eq!(&d[236..240], &COOKIE);
        assert_eq!(&d[4..8], &0xABCD_1234u32.to_be_bytes());
        assert!(d.ends_with(&[255]));
    }

    #[test]
    fn parses_server_id_from_offer() {
        let xid = 0x1111_2222;
        let pkt = offer(xid, [10, 0, 0, 1], true);
        assert_eq!(parse_offer(&pkt, xid), Some(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn ignores_wrong_xid_and_non_offers() {
        let xid = 0x1111_2222;
        assert!(parse_offer(&offer(xid, [10, 0, 0, 1], true), 0x9999).is_none());
        assert!(parse_offer(&offer(xid, [10, 0, 0, 1], false), xid).is_none()); // an ACK, not an OFFER
        assert!(parse_offer(&[0u8; 10], xid).is_none()); // truncated
    }
}
