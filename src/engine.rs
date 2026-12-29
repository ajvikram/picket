use crate::config::Config;
use crate::detect::Detector;
use crate::model::{Event, Finding};
use crate::{llm, notify};
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use tokio::sync::mpsc::Receiver;
use tokio::sync::RwLock;

const KEEP_EVENTS: usize = 200;

/// What the local page shows. Held behind a lock so the web task can read it
/// while the engine writes.
#[derive(Default, Clone, Serialize)]
pub struct State {
    pub findings: Vec<Finding>,
    pub recent: Vec<Event>,
    pub devices: BTreeSet<String>,
    pub traps: Vec<u16>,
    pub since: i64,
}

pub type Shared = Arc<RwLock<State>>;

pub fn new_state(traps: Vec<u16>, since: i64) -> Shared {
    Arc::new(RwLock::new(State { traps, since, ..Default::default() }))
}

/// The one place that turns events into findings. Detectors decide; the LLM, if
/// configured, only explains what they already concluded.
pub async fn run(mut rx: Receiver<Event>, shared: Shared, cfg: Config) {
    let mut detector = Detector::new(cfg.dns_watch.clone());
    let local: HashSet<String> = ["127.0.0.1".to_string(), "::1".to_string()]
        .into_iter()
        .chain(crate::model::own_ip().map(|ip| ip.to_string()))
        .collect();
    while let Some(ev) = rx.recv().await {
        // This machine scanning its own decoys is not an attacker.
        let finding = if local.contains(&ev.src) { None } else { detector.on(&ev) };
        {
            let mut st = shared.write().await;
            if let crate::model::EventKind::DeviceSeen = ev.kind {
                st.devices.insert(ev.dst.clone());
            }
            st.recent.push(ev);
            let overflow = st.recent.len().saturating_sub(KEEP_EVENTS);
            if overflow > 0 {
                st.recent.drain(0..overflow);
            }
        }

        let Some(mut finding) = finding else { continue };
        if let Some(llm) = &cfg.llm {
            match llm::explain(llm, &finding).await {
                Ok(text) => finding.explain = Some(text),
                Err(e) => eprintln!("picket: could not explain finding: {e}"),
            }
        }
        {
            let mut st = shared.write().await;
            st.findings.push(finding.clone());
        }
        save(&shared).await;

        if let Some(n) = &cfg.notify {
            if let Err(e) = notify::send(&n.webhook, &finding).await {
                eprintln!("picket: notify failed: {e}");
            }
        }
        if let Some(a) = &cfg.action {
            if finding.level >= a.min_level {
                let cmd = a.command.clone();
                let f = finding.clone();
                match tokio::task::spawn_blocking(move || crate::action::run(&cmd, &f)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => eprintln!("picket: action failed: {e}"),
                    Err(e) => eprintln!("picket: action task failed: {e}"),
                }
            }
        }
    }
}

async fn save(shared: &Shared) {
    let st = shared.read().await;
    let Ok(json) = serde_json::to_vec_pretty(&st.findings) else { return };
    let path = history_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&path, json) {
        eprintln!("picket: could not write history: {e}");
    }
}

fn history_path() -> std::path::PathBuf {
    let base = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".into());
    std::path::Path::new(&base).join(".picket").join("history.json")
}
