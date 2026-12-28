use crate::config::Llm;
use crate::detect::Detector;
use crate::llm;
use crate::model::{Event, Finding};
use serde::Serialize;
use std::collections::BTreeSet;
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
}

pub type Shared = Arc<RwLock<State>>;

pub fn new_state() -> Shared {
    Arc::new(RwLock::new(State::default()))
}

/// The one place that turns events into findings. Detectors decide; the LLM, if
/// configured, only explains what they already concluded.
pub async fn run(mut rx: Receiver<Event>, shared: Shared, llm_cfg: Option<Llm>) {
    let mut detector = Detector::default();
    while let Some(ev) = rx.recv().await {
        let finding = detector.on(&ev);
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
        if let Some(cfg) = &llm_cfg {
            match llm::explain(cfg, &finding).await {
                Ok(text) => finding.explain = Some(text),
                Err(e) => eprintln!("picket: could not explain finding: {e}"),
            }
        }
        {
            let mut st = shared.write().await;
            st.findings.push(finding);
        }
        save(&shared).await;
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
    let base = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    std::path::Path::new(&base).join(".picket").join("history.json")
}
