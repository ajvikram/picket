//! An MQTT bridge, mainly for Home Assistant. picket publishes its state as
//! Home-Assistant-discovered sensors, so a hub can show device counts, threats,
//! blocked lookups, contained devices and the red-team coverage, and build
//! automations on them. Optionally — and off by default, because a command can
//! cut a device off — it also accepts commands back (contain, release, block a
//! domain or country, run a drill), so a Home Assistant automation can, say,
//! switch off a smart plug and tell picket to contain the device at the same time.
//!
//! Publishing is read-only and safe. Command handling only runs when
//! `[mqtt] accept_commands = true`.

use crate::config::Mqtt as Cfg;
use crate::contain::{self, SharedContain};
use crate::dnsserver::{self, UserBlock};
use crate::engine::Shared;
use crate::reconcile::{self, SharedBoard};
use crate::redteam::{self, SharedExercise};
use rumqttc::{AsyncClient, Event, LastWill, MqttOptions, Packet, QoS};
use std::time::Duration;

/// Everything the bridge needs: state to publish, and the handles a command acts
/// on. The block handles are present only when picket runs its own DNS.
#[derive(Clone)]
pub struct Handles {
    pub shared: Shared,
    pub board: SharedBoard,
    pub contain: SharedContain,
    pub exercise: SharedExercise,
    pub user_block: Option<UserBlock>,
    pub country_block: Option<UserBlock>,
}

/// Starts the bridge if it is enabled and a broker is set.
pub fn spawn(cfg: Cfg, h: Handles) {
    if !cfg.enabled {
        return;
    }
    let Some(broker) = cfg.broker.clone() else {
        eprintln!("picket: [mqtt] enabled but no broker set; not connecting.");
        return;
    };
    let Some((host, port)) = parse_broker(&broker) else {
        eprintln!("picket: [mqtt] bad broker {broker}; expected host:port.");
        return;
    };

    let base = cfg.base_topic.trim_end_matches('/').to_string();
    let avail = format!("{base}/availability");
    let state_topic = format!("{base}/state");

    let mut opts = MqttOptions::new("picket", host, port);
    opts.set_keep_alive(Duration::from_secs(30));
    if let Some(u) = &cfg.username {
        opts.set_credentials(u.clone(), cfg.password.clone().unwrap_or_default());
    }
    opts.set_last_will(LastWill::new(avail.clone(), "offline", QoS::AtLeastOnce, true));

    let (client, mut eventloop) = AsyncClient::new(opts, 20);
    println!("MQTT bridge on: publishing to {state_topic} on {broker}{}.", if cfg.accept_commands { ", commands accepted" } else { "" });

    // Publisher: push a state snapshot on an interval. client.publish queues onto
    // the event loop, which the poll task below drives.
    {
        let client = client.clone();
        let h = h.clone();
        let state_topic = state_topic.clone();
        let every = cfg.interval_secs.max(5);
        tokio::spawn(async move {
            loop {
                let payload = state_json(&h).await;
                let _ = client.publish(&state_topic, QoS::AtLeastOnce, false, payload).await;
                tokio::time::sleep(Duration::from_secs(every)).await;
            }
        });
    }

    // Event loop: drives the connection, (re)announces discovery on each connect,
    // and handles incoming commands.
    tokio::spawn(async move {
        let cmd_topic = format!("{base}/cmd/#");
        loop {
            match eventloop.poll().await {
                Ok(Event::Incoming(Packet::ConnAck(_))) => {
                    let _ = client.publish(&avail, QoS::AtLeastOnce, true, "online").await;
                    announce(&client, &base, &state_topic, &avail).await;
                    if cfg.accept_commands {
                        let _ = client.subscribe(&cmd_topic, QoS::AtLeastOnce).await;
                    }
                }
                Ok(Event::Incoming(Packet::Publish(p))) => {
                    if cfg.accept_commands {
                        handle_command(&p.topic, &p.payload, &h).await;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("picket: mqtt connection lost: {e}; retrying.");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
}

/// Builds the state payload Home Assistant reads.
async fn state_json(h: &Handles) -> String {
    let (devices, lookups, blocked) = {
        let st = h.shared.read().await;
        (st.devices.len(), st.dns.total, st.dns.blocked)
    };
    let (threats, pending) = {
        let b = h.board.read().await;
        let open = b.incidents.iter().filter(|i| !matches!(i.status, crate::model::IncidentStatus::Resolved)).count();
        (open, b.pending().len())
    };
    let contained = h.contain.read().await.view().len();
    let coverage = h
        .exercise
        .read()
        .await
        .as_ref()
        .map(|e| if e.total > 0 { e.caught * 100 / e.total } else { 0 })
        .unwrap_or(0);
    format!(
        "{{\"devices\":{devices},\"threats\":{threats},\"pending\":{pending},\"lookups\":{lookups},\"blocked\":{blocked},\"contained\":{contained},\"coverage\":{coverage}}}"
    )
}

/// Publishes Home Assistant MQTT-discovery configs so each metric shows up as a
/// sensor under one "Picket" device, no manual YAML.
async fn announce(client: &AsyncClient, base: &str, state_topic: &str, avail: &str) {
    let device = r#""device":{"identifiers":["picket"],"name":"Picket","manufacturer":"picket","model":"home-network defender"}"#;
    let sensors = [
        ("devices", "Picket Devices", "devices", "mdi:devices"),
        ("threats", "Picket Threats", "threats", "mdi:shield-alert"),
        ("pending", "Picket Pending Approvals", "approvals", "mdi:clipboard-check"),
        ("lookups", "Picket DNS Lookups", "lookups", "mdi:dns"),
        ("blocked", "Picket Blocked Lookups", "lookups", "mdi:cancel"),
        ("contained", "Picket Contained Devices", "devices", "mdi:lan-disconnect"),
        ("coverage", "Picket Drill Coverage", "%", "mdi:target"),
    ];
    for (key, name, unit, icon) in sensors {
        let topic = format!("homeassistant/sensor/picket/{key}/config");
        let payload = format!(
            "{{\"name\":\"{name}\",\"state_topic\":\"{state_topic}\",\"value_template\":\"{{{{ value_json.{key} }}}}\",\"unit_of_measurement\":\"{unit}\",\"icon\":\"{icon}\",\"unique_id\":\"picket_{key}\",\"availability_topic\":\"{avail}\",{device}}}"
        );
        let _ = client.publish(&topic, QoS::AtLeastOnce, true, payload).await;
    }
    let _ = base; // base reserved for future per-topic sensors
}

/// Runs a command addressed to `<base>/cmd/<what>`; payload is the target.
async fn handle_command(topic: &str, payload: &[u8], h: &Handles) {
    let what = topic.rsplit('/').next().unwrap_or("");
    let arg = String::from_utf8_lossy(payload).trim().to_string();
    match what {
        "contain" => {
            if let Ok(ip) = arg.parse() {
                if contain::contain(&h.contain, ip).await.is_ok() {
                    reconcile::record_contain(&h.board, &arg).await;
                    println!("picket: mqtt command contained {arg}");
                }
            }
        }
        "release" => {
            if let Ok(ip) = arg.parse() {
                let _ = contain::release(&h.contain, ip).await;
                reconcile::record_release(&h.board, &arg).await;
                println!("picket: mqtt command released {arg}");
            }
        }
        "blockdomain" => {
            if let Some(set) = &h.user_block {
                let d = arg.to_lowercase();
                if d.contains('.') {
                    let snap = {
                        let mut s = set.write().await;
                        s.insert(d);
                        s.clone()
                    };
                    let _ = tokio::task::spawn_blocking(move || dnsserver::save_user_block(&snap)).await;
                }
            }
        }
        "countryblock" => {
            if let Some(set) = &h.country_block {
                let cc = arg.to_uppercase();
                if cc.len() == 2 {
                    let snap = {
                        let mut s = set.write().await;
                        s.insert(cc);
                        s.clone()
                    };
                    let _ = tokio::task::spawn_blocking(move || dnsserver::save_country_block(&snap)).await;
                }
            }
        }
        "drill" => {
            if let Ok(ex) = tokio::task::spawn_blocking(redteam::run).await {
                *h.exercise.write().await = Some(ex);
            }
        }
        _ => {}
    }
}

/// Splits "host:port" into its parts.
fn parse_broker(s: &str) -> Option<(String, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    let port: u16 = port.trim().parse().ok()?;
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::parse_broker;

    #[test]
    fn parses_broker_host_and_port() {
        assert_eq!(parse_broker("192.168.86.10:1883"), Some(("192.168.86.10".to_string(), 1883)));
        assert_eq!(parse_broker("mqtt.local:8883"), Some(("mqtt.local".to_string(), 8883)));
        assert_eq!(parse_broker("noport"), None);
        assert_eq!(parse_broker(":1883"), None);
    }
}
