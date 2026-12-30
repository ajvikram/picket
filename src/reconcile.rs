//! The reconciler: the defender agent's decide-and-act core. Findings flow in;
//! the board groups them into incidents and, for a new suspicious domain, the
//! agent proposes a DNS block. Under `Autonomy::Auto` it carries the block out
//! itself; under `Suggest` it waits in the approvals inbox; under `Observe` it
//! only watches. Every executed action records how to undo it, so nothing the
//! agent does on its own is one-way.

use crate::dnsserver::{save_user_block, UserBlock};
use crate::model::{
    now, ActionKind, ActionStatus, AgentAction, Autonomy, Finding, Incident, IncidentStatus, Level,
};
use std::sync::Arc;
use tokio::sync::RwLock;

/// The agent's working memory: the open incidents, how much it may act on its
/// own, and the next action id. Shared between the engine (which adds incidents)
/// and the web layer (which approves or denies the proposed actions).
#[derive(Default)]
pub struct Board {
    pub autonomy: Autonomy,
    pub incidents: Vec<Incident>,
    next_id: u64,
}

pub type SharedBoard = Arc<RwLock<Board>>;

pub fn new_board(autonomy: Autonomy) -> SharedBoard {
    Arc::new(RwLock::new(Board { autonomy, incidents: Vec::new(), next_id: 1 }))
}

impl Board {
    /// The proposed actions awaiting the user, newest first: the approvals inbox.
    pub fn pending(&self) -> Vec<AgentAction> {
        let mut v: Vec<AgentAction> = self
            .incidents
            .iter()
            .flat_map(|i| i.actions.iter().filter(|a| a.status == ActionStatus::Proposed).cloned())
            .collect();
        v.sort_by(|a, b| b.ts.cmp(&a.ts));
        v
    }

    /// Every finding across the incidents, so the rest of the dashboard (device
    /// levels, digests) keeps working from a flat list.
    pub fn findings(&self) -> Vec<Finding> {
        self.incidents.iter().flat_map(|i| i.findings.iter().cloned()).collect()
    }

    fn locate(&self, id: u64) -> Option<(usize, usize)> {
        for (i, inc) in self.incidents.iter().enumerate() {
            if let Some(j) = inc.actions.iter().position(|a| a.id == id) {
                return Some((i, j));
            }
        }
        None
    }
}

/// Routes one finding into the board. An existing incident just records the
/// repeat; a new one is opened, and for a new, not-yet-blocked suspicious domain
/// the agent proposes a DNS block (executing it now when autonomy is Auto).
/// Returns true if the board changed, so the caller knows to persist and publish.
pub async fn ingest(board: &SharedBoard, f: Finding, user_block: &Option<UserBlock>) -> bool {
    let key = f.signature();
    let mut b = board.write().await;

    if let Some(idx) = b.incidents.iter().position(|i| i.key == key) {
        b.incidents[idx].observe(f);
        return true;
    }

    let mut inc = Incident::open(f.clone());

    // Propose a block only for a domain-bearing finding that is not already an
    // Act (the Act "reaching a flagged threat" finding is blocked already).
    if let (Some(dom), true) = (f.domain.as_ref(), f.level < Level::Act) {
        let autonomy = b.autonomy;
        if autonomy != Autonomy::Observe {
            let id = b.next_id;
            b.next_id += 1;
            let mut act = AgentAction::new(
                id,
                ActionKind::DnsBlock,
                dom.clone(),
                format!("picket flagged {dom}. Blocking it stops any device here from reaching it."),
                ActionStatus::Proposed,
            );
            if autonomy == Autonomy::Auto {
                act.status = ActionStatus::Approved;
                settle(&mut act, execute(ActionKind::DnsBlock, dom, user_block).await);
                if act.status == ActionStatus::Executed {
                    inc.status = IncidentStatus::Contained;
                }
            }
            inc.actions.push(act);
        }
    }

    b.incidents.push(inc);
    true
}

/// Approves a proposed action and carries it out, moving its incident to
/// Contained on success. Used by the dashboard's approvals inbox.
pub async fn approve(board: &SharedBoard, id: u64, user_block: &Option<UserBlock>) -> Result<(), String> {
    let (kind, target) = {
        let mut b = board.write().await;
        let Some((i, j)) = b.locate(id) else { return Err("no such action".into()) };
        let a = &mut b.incidents[i].actions[j];
        if a.status != ActionStatus::Proposed {
            return Err("action is not awaiting approval".into());
        }
        a.status = ActionStatus::Approved;
        (a.kind, a.target.clone())
    };

    let result = execute(kind, &target, user_block).await;

    let mut b = board.write().await;
    let Some((i, j)) = b.locate(id) else { return Err("action vanished".into()) };
    settle(&mut b.incidents[i].actions[j], result);
    if b.incidents[i].actions[j].status == ActionStatus::Executed {
        b.incidents[i].status = IncidentStatus::Contained;
    }
    Ok(())
}

/// Rejects a proposed action; the incident stays open.
pub async fn deny(board: &SharedBoard, id: u64) -> Result<(), String> {
    let mut b = board.write().await;
    let Some((i, j)) = b.locate(id) else { return Err("no such action".into()) };
    if b.incidents[i].actions[j].status != ActionStatus::Proposed {
        return Err("action is not awaiting approval".into());
    }
    b.incidents[i].actions[j].status = ActionStatus::Denied;
    Ok(())
}

/// Reverses an executed action and marks it rolled back, so the agent's moves
/// are never one-way.
pub async fn undo(board: &SharedBoard, id: u64, user_block: &Option<UserBlock>) -> Result<(), String> {
    let (kind, target) = {
        let b = board.read().await;
        let Some((i, j)) = b.locate(id) else { return Err("no such action".into()) };
        let a = &b.incidents[i].actions[j];
        if a.status != ActionStatus::Executed {
            return Err("action is not in effect".into());
        }
        (a.kind, a.target.clone())
    };

    reverse(kind, &target, user_block).await?;

    let mut b = board.write().await;
    if let Some((i, j)) = b.locate(id) {
        b.incidents[i].actions[j].status = ActionStatus::RolledBack;
        b.incidents[i].status = IncidentStatus::Open;
    }
    Ok(())
}

/// Marks an incident resolved, so a handled problem leaves the active list.
pub async fn resolve(board: &SharedBoard, key: &str) -> Result<(), String> {
    let mut b = board.write().await;
    let Some(inc) = b.incidents.iter_mut().find(|i| i.key == key) else {
        return Err("no such incident".into());
    };
    inc.status = IncidentStatus::Resolved;
    Ok(())
}

/// Sets how much the agent may do on its own.
pub async fn set_autonomy(board: &SharedBoard, autonomy: Autonomy) {
    board.write().await.autonomy = autonomy;
}

/// Carries out one action. Only the DNS block is wired today; the containment
/// responses land in a later phase.
async fn execute(kind: ActionKind, target: &str, user_block: &Option<UserBlock>) -> Result<Option<String>, String> {
    match kind {
        ActionKind::DnsBlock => block(target, user_block).await.map(Some),
        ActionKind::Notify | ActionKind::Command => Err("this response is not available from the inbox yet".into()),
        ActionKind::EgressCut | ActionKind::Quarantine => Err("containment is not wired yet (Phase 2)".into()),
    }
}

/// Reverses one action. Mirrors `execute`.
async fn reverse(kind: ActionKind, target: &str, user_block: &Option<UserBlock>) -> Result<(), String> {
    match kind {
        ActionKind::DnsBlock => unblock(target, user_block).await,
        _ => Err("nothing to undo for this response".into()),
    }
}

/// Adds a domain to the live block set and mirrors it to disk. Returns the undo
/// hint. Fails when the DNS forwarder is off on this host.
async fn block(domain: &str, user_block: &Option<UserBlock>) -> Result<String, String> {
    let Some(ub) = user_block else {
        return Err("picket's DNS forwarder is off on this host, so it cannot block".into());
    };
    let snapshot = {
        let mut set = ub.write().await;
        set.insert(domain.to_string());
        set.clone()
    };
    let _ = tokio::task::spawn_blocking(move || save_user_block(&snapshot)).await;
    Ok(format!("unblock {domain}"))
}

/// Removes a domain from the live block set and mirrors it to disk.
async fn unblock(domain: &str, user_block: &Option<UserBlock>) -> Result<(), String> {
    let Some(ub) = user_block else {
        return Err("picket's DNS forwarder is off on this host".into());
    };
    let snapshot = {
        let mut set = ub.write().await;
        set.remove(domain);
        set.clone()
    };
    let _ = tokio::task::spawn_blocking(move || save_user_block(&snapshot)).await;
    Ok(())
}

/// Writes the outcome of an execution onto the action.
fn settle(a: &mut AgentAction, result: Result<Option<String>, String>) {
    match result {
        Ok(undo) => {
            a.status = ActionStatus::Executed;
            a.undo = undo;
            a.result = Some("done".into());
        }
        Err(e) => {
            a.status = ActionStatus::Failed;
            a.result = Some(e);
        }
    }
}

/// Records a human-initiated containment as an incident with an executed
/// EgressCut action, so the cut shows in the agent's log with an Undo path. The
/// ARP work lives in the contain module; this only writes the story.
pub async fn record_contain(board: &SharedBoard, ip: &str) {
    let f = Finding::new(
        Level::Act,
        "You contained a device",
        ip,
        vec![format!("{ip} was cut off the network by ARP isolation, on your command.")],
    )
    .advise("The cut lasts until you release it or its lease ends. Release restores it at once.");
    let key = f.signature();
    let mut b = board.write().await;
    let id = b.next_id;
    b.next_id += 1;
    let mut act = AgentAction::new(id, ActionKind::EgressCut, ip, "Cut this device off the network (ARP isolation).", ActionStatus::Executed);
    act.undo = Some("release".into());
    act.result = Some("done".into());
    if let Some(inc) = b.incidents.iter_mut().find(|i| i.key == key) {
        inc.status = IncidentStatus::Contained;
        inc.updated = now();
        inc.actions.push(act);
    } else {
        let mut inc = Incident::open(f);
        inc.status = IncidentStatus::Contained;
        inc.actions.push(act);
        b.incidents.push(inc);
    }
}

/// Marks a device's containment released in the log.
pub async fn record_release(board: &SharedBoard, ip: &str) {
    let key = format!("You contained a device|{ip}");
    let mut b = board.write().await;
    if let Some(inc) = b.incidents.iter_mut().find(|i| i.key == key) {
        for a in inc.actions.iter_mut() {
            if a.kind == ActionKind::EgressCut && a.status == ActionStatus::Executed {
                a.status = ActionStatus::RolledBack;
            }
        }
        inc.status = IncidentStatus::Resolved;
        inc.updated = now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Level;

    fn dns_finding(level: Level, dom: &str) -> Finding {
        Finding::new(level, format!("{dom} looks suspicious"), "10.0.0.5", vec![])
            .on_domain(dom.to_string())
    }

    #[tokio::test]
    async fn suggest_proposes_a_block_and_waits() {
        let board = new_board(Autonomy::Suggest);
        ingest(&board, dns_finding(Level::Fix, "bad.example.com"), &None).await;
        let b = board.read().await;
        assert_eq!(b.incidents.len(), 1);
        assert_eq!(b.pending().len(), 1, "a block should be waiting for approval");
        assert_eq!(b.incidents[0].status, IncidentStatus::Open);
    }

    #[tokio::test]
    async fn observe_proposes_nothing() {
        let board = new_board(Autonomy::Observe);
        ingest(&board, dns_finding(Level::Fix, "bad.example.com"), &None).await;
        assert_eq!(board.read().await.pending().len(), 0);
    }

    #[tokio::test]
    async fn auto_without_a_forwarder_marks_the_block_failed() {
        let board = new_board(Autonomy::Auto);
        ingest(&board, dns_finding(Level::Fix, "bad.example.com"), &None).await;
        let b = board.read().await;
        let a = &b.incidents[0].actions[0];
        assert_eq!(a.status, ActionStatus::Failed);
        assert!(b.pending().is_empty());
    }

    #[tokio::test]
    async fn repeat_finding_folds_into_one_incident() {
        let board = new_board(Autonomy::Suggest);
        ingest(&board, dns_finding(Level::Fix, "bad.example.com"), &None).await;
        ingest(&board, dns_finding(Level::Fix, "bad.example.com"), &None).await;
        let b = board.read().await;
        assert_eq!(b.incidents.len(), 1);
        assert_eq!(b.incidents[0].count, 2);
    }

    #[tokio::test]
    async fn deny_leaves_no_pending_and_keeps_incident_open() {
        let board = new_board(Autonomy::Suggest);
        ingest(&board, dns_finding(Level::Fix, "bad.example.com"), &None).await;
        let id = board.read().await.pending()[0].id;
        deny(&board, id).await.unwrap();
        let b = board.read().await;
        assert!(b.pending().is_empty());
        assert_eq!(b.incidents[0].actions[0].status, ActionStatus::Denied);
    }
}
