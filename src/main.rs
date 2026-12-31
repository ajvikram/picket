mod action;
mod arp;
mod config;
mod contain;
mod detect;
mod dhcp;
mod dns;
mod dnsserver;
mod engine;
mod honeypot;
mod hunt;
mod llm;
mod model;
mod mqtt;
mod notify;
mod reconcile;
mod redteam;
mod scan;
mod web;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = config::load()?;
    let key = cfg.web_key.clone().unwrap_or_else(model::random_key);
    let (tx, rx) = tokio::sync::mpsc::channel(1024);

    let traps = honeypot::spawn(cfg.honeypot_ports.clone(), tx.clone()).await;
    let shared = engine::new_state(traps, model::now());

    if let Some(cidr) = cfg.scan_cidr.clone() {
        scan::spawn(cidr, tx.clone());
    }
    for cidr in &cfg.scan_cidrs {
        scan::spawn(cidr.clone(), tx.clone());
    }
    if cfg.arp_watch {
        arp::spawn(tx.clone());
    }
    let macs: arp::Macs = std::sync::Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
    arp::spawn_table(macs.clone(), tx.clone());

    #[cfg(target_os = "linux")]
    if cfg.dhcp_watch {
        let gw = crate::model::own_ip().map(|ip| {
            let o = ip.octets();
            format!("{}.{}.{}.1", o[0], o[1], o[2])
        });
        dhcp::spawn(gw, tx.clone());
    }
    hunt::spawn(cfg.hunt.clone(), shared.clone(), tx.clone());
    if let Some(log) = cfg.dns_log.clone() {
        dns::spawn(log, tx.clone());
    }
    let geoip = std::sync::Arc::new(cfg.geoip_db.as_ref().and_then(|p| {
        match maxminddb::Reader::open_readfile(p) {
            Ok(r) => {
                println!("GeoIP country labels on.");
                Some(r)
            }
            Err(e) => {
                eprintln!("picket: geoip_db {p}: {e}");
                None
            }
        }
    }));
    if geoip.is_some() {
        let geoip = geoip.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            if let Some(cc) = public_country(geoip.as_ref().as_ref()).await {
                shared.write().await.home = cc;
            }
        });
    }
    let user_block: dnsserver::UserBlock = std::sync::Arc::new(tokio::sync::RwLock::new(dnsserver::load_user_block()));
    let country_block: dnsserver::UserBlock = std::sync::Arc::new(tokio::sync::RwLock::new({
        let mut set = dnsserver::load_country_block();
        for c in &cfg.policy.deny_countries {
            let c = c.trim().to_uppercase();
            if c.len() == 2 {
                set.insert(c);
            }
        }
        set
    }));
    // The dashboard can block domains only when the forwarder is actually running.
    let (web_block, web_country) = if cfg.dns_serve {
        let block = std::sync::Arc::new(dnsserver::blocklist(&cfg.dns_block, &cfg.dns_block_file));
        if !block.is_empty() {
            println!("DNS blocking {} domains.", block.len());
        }
        {
            let n = user_block.read().await.len();
            if n > 0 {
                println!("{n} domains blocked by hand from the dashboard.");
            }
        }
        dnsserver::spawn(cfg.dns_bind.clone(), cfg.dns_port, cfg.dns_upstream.clone(), cfg.dns_doh.clone(), geoip, block, user_block.clone(), country_block.clone(), tx.clone());
        (Some(user_block.clone()), Some(country_block.clone()))
    } else {
        (None, None)
    };
    if let (Some(hours), Some(n)) = (cfg.digest_hours, cfg.notify.clone()) {
        let shared = shared.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(hours.max(1) * 3600)).await;
                let st = shared.read().await;
                let act = st.findings.iter().filter(|f| matches!(f.level, model::Level::Act)).count();
                let body = format!(
                    "Picket summary: {} devices, {} DNS lookups ({} blocked), {} findings, {} need you now.",
                    st.devices.len(), st.dns.total, st.dns.blocked, st.findings.len(), act
                );
                drop(st);
                if let Err(e) = notify::send_text(&n.webhook, &body).await {
                    eprintln!("picket: digest failed: {e}");
                }
            }
        });
    }
    let board = reconcile::new_board(cfg.policy.autonomy);
    let contain = contain::init(cfg.contain.clone(), cfg.ignore.clone());
    let exercise = redteam::shared();
    mqtt::spawn(cfg.mqtt.clone(), mqtt::Handles {
        shared: shared.clone(),
        board: board.clone(),
        contain: contain.clone(),
        exercise: exercise.clone(),
        user_block: web_block.clone(),
        country_block: web_country.clone(),
    });
    contain::boot_recover(&contain).await;
    tokio::spawn(contain::run(contain.clone()));
    let engine = tokio::spawn(engine::run(rx, shared.clone(), cfg.clone(), board.clone(), web_block.clone(), macs.clone()));

    println!("picket is watching. Open http://{}/?k={key}", cfg.bind);
    if cfg.llm.is_none() {
        println!("No LLM configured; findings show without a plain-language explanation.");
    }

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        r = web::serve(&cfg.bind, shared.clone(), key, cfg.action.clone(), web_block, board.clone(), contain.clone(), exercise.clone(), web_country) => r?,
        _ = tokio::signal::ctrl_c() => println!("\npicket stopping."),
        _ = term.recv() => println!("\npicket stopping (terminated)."),
    }
    engine.abort();
    // Fail-open: never leave a device cut when picket exits.
    contain::release_all(&contain).await;
    Ok(())
}

/// Best-effort: ask a public service for our egress IP, then label its country
/// from the GeoIP database, so the map's home marker sits in the right place.
/// Sends no personal data — the request only reveals the IP it comes from.
async fn public_country(reader: Option<&maxminddb::Reader<Vec<u8>>>) -> Option<String> {
    let reader = reader?;
    let text = reqwest::get("https://api.ipify.org").await.ok()?.text().await.ok()?;
    let ip: std::net::IpAddr = text.trim().parse().ok()?;
    let found: Result<maxminddb::geoip2::Country, _> = reader.lookup(ip);
    found.ok().and_then(|c| c.country).and_then(|c| c.iso_code).map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use crate::detect::Detector;
    use crate::model::{Event, EventKind, Level};

    fn decoy_hit(src: &str, ts: i64) -> Event {
        let mut ev = Event::new(EventKind::HoneypotHit, src, "decoy:23", "connected");
        ev.ts = ts;
        ev
    }

    #[test]
    fn decoy_touch_is_an_act_finding() {
        let mut d = Detector::default();
        let f = d.on(&decoy_hit("10.0.0.5", 100)).expect("decoy hit must produce a finding");
        assert_eq!(f.level, Level::Act);
        assert_eq!(f.device, "10.0.0.5");
    }

    #[test]
    fn rapid_decoy_touches_read_as_automated() {
        let mut d = Detector::default();
        let mut last = None;
        for ts in 100..106 {
            last = d.on(&decoy_hit("10.0.0.9", ts));
        }
        let f = last.expect("finding");
        assert!(f.title.contains("automatically"), "expected automation wording, got {:?}", f.title);
    }

    #[test]
    fn slow_decoy_touches_do_not_escalate() {
        let mut d = Detector::default();
        let mut last = None;
        for i in 0..6 {
            last = d.on(&decoy_hit("10.0.0.7", 100 + i * 100));
        }
        let f = last.expect("finding");
        assert!(!f.title.contains("automatically"), "spaced-out touches should not read as automated");
    }

    #[test]
    fn open_adb_port_is_an_act_finding() {
        let mut d = Detector::default();
        let ev = Event::new(EventKind::OpenPort, "10.0.0.8", "10.0.0.8:5555", "port 5555 is open");
        let f = d.on(&ev).expect("open adb port must produce a finding");
        assert_eq!(f.level, Level::Act);
    }

    #[test]
    fn a_seen_device_alone_is_not_a_finding() {
        let mut d = Detector::default();
        let ev = Event::new(EventKind::DeviceSeen, "scan", "10.0.0.2", "answered");
        assert!(d.on(&ev).is_none());
    }

    #[test]
    fn action_runs_the_command_and_reports_failure() {
        use crate::action;
        use crate::model::Finding;
        let f = Finding::new(Level::Act, "t", "10.0.0.5", vec!["e".into()]);
        assert!(action::run(&["true".to_string()], &f).is_ok());
        assert!(action::run(&["false".to_string()], &f).is_err());
        assert!(action::run(&[], &f).is_err());
    }
}
