use crate::config::Action;
use crate::dnsserver::UserBlock;
use crate::engine::Shared;
use crate::model::{Autonomy, Finding, Level};
use crate::reconcile::{self, SharedBoard};
use crate::contain::{self, SharedContain};
use crate::redteam::{self, SharedExercise};
use axum::extract::{Query, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;

#[derive(Clone)]
struct Ctx {
    shared: Shared,
    key: String,
    action: Option<Action>,
    blocks: Option<UserBlock>,
    board: SharedBoard,
    contain: SharedContain,
    exercise: SharedExercise,
    country_block: Option<UserBlock>,
}

/// Serves the homeowner dashboard and a JSON view of the current state. The data
/// endpoint requires the secret key, so the page is safe to reach over the
/// network; the page carries the key as ?k=KEY. `blocks` is the hand-picked
/// block set, present only when the DNS forwarder is running.
#[allow(clippy::too_many_arguments)]
pub async fn serve(bind: &str, shared: Shared, key: String, action: Option<Action>, blocks: Option<UserBlock>, board: SharedBoard, contain: SharedContain, exercise: SharedExercise, country_block: Option<UserBlock>) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/", get(index))
        .route("/state", get(state))
        .route("/history", get(history))
        .route("/blocks", get(blocks_list))
        .route("/blockdomain", post(block_domain))
        .route("/block", post(block))
        .route("/autonomy", post(set_autonomy))
        .route("/approve", post(approve))
        .route("/deny", post(deny))
        .route("/undo", post(undo))
        .route("/resolve", post(resolve))
        .route("/contain", post(contain_device))
        .route("/release", post(release_device))
        .route("/drill", post(drill))
        .route("/countryblock", post(country_block_toggle))
        .with_state(Ctx { shared, key, action, blocks, board, contain, exercise, country_block });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[derive(Deserialize)]
struct HistReq {
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

/// Searches the persistent DNS log, so a lookup from minutes or hours ago can be
/// found. Requires the secret key, like /state. `offset` pages back through
/// older matches.
async fn history(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<HistReq>) -> Response {
    let given = headers.get("x-picket-key").and_then(|v| v.to_str().ok());
    if !ctx.key.is_empty() && given != Some(ctx.key.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let q = r.q.unwrap_or_default();
    let limit = r.limit.unwrap_or(100).clamp(1, 500);
    let offset = r.offset.unwrap_or(0);
    Json(crate::engine::search_dns_log(&q, limit, offset)).into_response()
}

/// Returns the domains the homeowner has blocked by hand, and whether blocking
/// is available at all (it needs the DNS forwarder). Lets the page show a
/// block/unblock control in the right state.
async fn blocks_list(AxState(ctx): AxState<Ctx>, headers: HeaderMap) -> Response {
    let given = headers.get("x-picket-key").and_then(|v| v.to_str().ok());
    if !ctx.key.is_empty() && given != Some(ctx.key.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let domains: Vec<String> = match &ctx.blocks {
        Some(b) => {
            let mut v: Vec<String> = b.read().await.iter().cloned().collect();
            v.sort();
            v
        }
        None => Vec::new(),
    };
    Json(serde_json::json!({ "active": ctx.blocks.is_some(), "domains": domains })).into_response()
}

#[derive(Deserialize)]
struct BlockDomReq {
    domain: String,
    /// 1 (default) blocks the domain; 0 stops blocking it.
    on: Option<u8>,
}

/// Adds or removes one domain from the hand-picked block set, which the DNS
/// forwarder consults live, and mirrors the change to disk so it survives a
/// restart.
async fn block_domain(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<BlockDomReq>) -> Response {
    let given = headers.get("x-picket-key").and_then(|v| v.to_str().ok());
    if !ctx.key.is_empty() && given != Some(ctx.key.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(blocks) = ctx.blocks.clone() else {
        return (StatusCode::NOT_IMPLEMENTED, "DNS blocking is off; turn on dns_serve").into_response();
    };
    let domain = r.domain.trim().trim_end_matches('.').to_lowercase();
    if !valid_domain(&domain) {
        return (StatusCode::BAD_REQUEST, "bad domain").into_response();
    }
    let on = r.on.unwrap_or(1) != 0;
    let snapshot = {
        let mut set = blocks.write().await;
        if on {
            set.insert(domain.clone());
        } else {
            set.remove(&domain);
        }
        set.clone()
    };
    let _ = tokio::task::spawn_blocking(move || crate::dnsserver::save_user_block(&snapshot)).await;
    (StatusCode::OK, if on { "blocked" } else { "unblocked" }).into_response()
}

/// A conservative DNS-name check, so the block control never writes junk to the
/// file: a dotted name of label characters only, no spaces or schemes.
fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && !d.starts_with('.')
        && !d.ends_with('.')
        && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

#[derive(Deserialize)]
struct BlockReq {
    ip: String,
}

/// Runs the configured enforcement command for one device, on the homeowner's
/// click. Does nothing unless an [action] is set.
async fn block(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(q): Query<BlockReq>) -> Response {
    let given = headers.get("x-picket-key").and_then(|v| v.to_str().ok());
    if !ctx.key.is_empty() && given != Some(ctx.key.as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if q.ip.parse::<std::net::Ipv4Addr>().is_err() {
        return (StatusCode::BAD_REQUEST, "bad ip").into_response();
    }
    let Some(action) = ctx.action.clone() else {
        return (StatusCode::NOT_IMPLEMENTED, "no enforcement command configured").into_response();
    };
    let f = Finding::new(Level::Act, format!("Blocked {} by hand", q.ip), q.ip.clone(), vec![format!("You blocked {} from the dashboard.", q.ip)]);
    match tokio::task::spawn_blocking(move || crate::action::run(&action.command, &f)).await {
        Ok(Ok(())) => (StatusCode::OK, "blocked").into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "block failed").into_response(),
    }
}

/// Returns the key from the header, or None; the shared check for the agent
/// endpoints.
fn authed<'a>(ctx: &'a Ctx, headers: &'a HeaderMap) -> bool {
    let given = headers.get("x-picket-key").and_then(|v| v.to_str().ok());
    ctx.key.is_empty() || given == Some(ctx.key.as_str())
}

#[derive(Deserialize)]
struct AutonomyReq {
    mode: String,
}

/// Sets how much the defender agent may do on its own: observe, suggest, or auto.
async fn set_autonomy(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<AutonomyReq>) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mode = match r.mode.as_str() {
        "observe" => Autonomy::Observe,
        "suggest" => Autonomy::Suggest,
        "auto" => Autonomy::Auto,
        _ => return (StatusCode::BAD_REQUEST, "mode must be observe, suggest or auto").into_response(),
    };
    reconcile::set_autonomy(&ctx.board, mode).await;
    (StatusCode::OK, "ok").into_response()
}

#[derive(Deserialize)]
struct ActionReq {
    id: u64,
}

/// Approves a proposed action from the inbox and carries it out.
async fn approve(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<ActionReq>) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match reconcile::approve(&ctx.board, r.id, &ctx.blocks).await {
        Ok(()) => (StatusCode::OK, "approved").into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

/// Rejects a proposed action.
async fn deny(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<ActionReq>) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match reconcile::deny(&ctx.board, r.id).await {
        Ok(()) => (StatusCode::OK, "denied").into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

/// Reverses an action the agent already carried out.
async fn undo(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<ActionReq>) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match reconcile::undo(&ctx.board, r.id, &ctx.blocks).await {
        Ok(()) => (StatusCode::OK, "undone").into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

#[derive(Deserialize)]
struct ResolveReq {
    key: String,
}

/// Marks an incident resolved, so a handled problem leaves the active list.
async fn resolve(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<ResolveReq>) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match reconcile::resolve(&ctx.board, &r.key).await {
        Ok(()) => (StatusCode::OK, "resolved").into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

#[derive(Deserialize)]
struct IpReq {
    ip: String,
}

/// Cuts a device off the network with ARP isolation, on the user's click. Never
/// the agent's own doing; the autonomy dial does not reach it.
async fn contain_device(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<IpReq>) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(ip) = r.ip.parse::<std::net::Ipv4Addr>() else {
        return (StatusCode::BAD_REQUEST, "bad ip").into_response();
    };
    match contain::contain(&ctx.contain, ip).await {
        Ok(()) => {
            reconcile::record_contain(&ctx.board, &ip.to_string()).await;
            (StatusCode::OK, "contained").into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

/// Restores a contained device at once.
async fn release_device(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<IpReq>) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(ip) = r.ip.parse::<std::net::Ipv4Addr>() else {
        return (StatusCode::BAD_REQUEST, "bad ip").into_response();
    };
    let _ = contain::release(&ctx.contain, ip).await;
    reconcile::record_release(&ctx.board, &ip.to_string()).await;
    (StatusCode::OK, "released").into_response()
}

/// Runs the red-team exercise and stores the result. Pure and offline — it
/// replays attack patterns through the detector; no packet is sent.
async fn drill(AxState(ctx): AxState<Ctx>, headers: HeaderMap) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let ex = tokio::task::spawn_blocking(redteam::run).await;
    match ex {
        Ok(ex) => {
            *ctx.exercise.write().await = Some(ex);
            (StatusCode::OK, "ran").into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "drill failed").into_response(),
    }
}

#[derive(Deserialize)]
struct CountryReq {
    cc: String,
    /// 1 (default) blocks the country; 0 stops blocking it.
    on: Option<u8>,
}

/// Adds or removes a destination country from the block set. A lookup that
/// resolves into a blocked country is sinkholed, for devices using picket's DNS.
async fn country_block_toggle(AxState(ctx): AxState<Ctx>, headers: HeaderMap, Query(r): Query<CountryReq>) -> Response {
    if !authed(&ctx, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(set) = ctx.country_block.clone() else {
        return (StatusCode::NOT_IMPLEMENTED, "DNS blocking is off; turn on dns_serve").into_response();
    };
    let cc = r.cc.trim().to_uppercase();
    if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
        return (StatusCode::BAD_REQUEST, "cc must be a two-letter country code").into_response();
    }
    let on = r.on.unwrap_or(1) != 0;
    let snapshot = {
        let mut s = set.write().await;
        if on {
            s.insert(cc);
        } else {
            s.remove(&cc);
        }
        s.clone()
    };
    let _ = tokio::task::spawn_blocking(move || crate::dnsserver::save_country_block(&snapshot)).await;
    (StatusCode::OK, if on { "blocked" } else { "unblocked" }).into_response()
}

async fn index() -> Html<&'static str> {
    Html(PAGE)
}

async fn state(AxState(ctx): AxState<Ctx>, headers: HeaderMap) -> Response {
    let given = headers.get("x-picket-key").and_then(|v| v.to_str().ok());
    if !ctx.key.is_empty() && given != Some(ctx.key.as_str()) {
        return (StatusCode::UNAUTHORIZED, "bad or missing key").into_response();
    }
    // The device and traffic views come from the published snapshot, but the
    // agent's own state (incidents, approvals, autonomy) is read live from the
    // board, so a change the user just made shows at once, not on the next event.
    let mut st = ctx.shared.read().await.clone();
    {
        let b = ctx.board.read().await;
        st.findings = b.findings();
        st.incidents = b.incidents.clone();
        st.pending = b.pending();
        st.autonomy = b.autonomy;
    }
    {
        let c = ctx.contain.read().await;
        st.contained = c.view();
        st.contain_on = c.available();
    }
    st.exercise = ctx.exercise.read().await.clone();
    if let Some(cb) = &ctx.country_block {
        let mut v: Vec<String> = cb.read().await.iter().cloned().collect();
        v.sort();
        st.country_blocks = v;
    }
    Json(st).into_response()
}

const PAGE: &str = r##"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Picket</title>
<style>
:root{color-scheme:dark;
 --bg:#0a0d13;--panel:#121722;--panel2:#161c29;--line:#232b3b;--raise:#1b2230;
 --ink:#e8ecf4;--soft:#9aa4b8;--faint:#687185;--lit:#2a3346;
 --accent:#5b8cff;--look:#38bdf8;--fix:#f7a31e;--act:#fb5570;--ok:#2ee6a6;--w:40px}
*{box-sizing:border-box;min-width:0}
body{margin:0;min-height:100vh;background:
 radial-gradient(72rem 34rem at 82% -10%,#16213c 0%,transparent 58%),
 radial-gradient(60rem 30rem at -5% -5%,#101a2e 0%,transparent 52%),var(--bg);
 color:var(--ink);font:15px/1.55 -apple-system,"SF Pro Text","Segoe UI",system-ui,sans-serif;-webkit-font-smoothing:antialiased;overflow-x:clip}
h1,h2,h3,p{margin:0}
.wide{max-width:1200px;margin:0 auto;padding:clamp(20px,3vw,36px) clamp(16px,4vw,32px) 72px}
header{display:flex;flex-wrap:wrap;gap:.3rem 1.4rem;align-items:baseline;justify-content:space-between}
.pill{display:inline-flex;align-items:center;gap:.45rem;font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:var(--accent,var(--look));background:color-mix(in srgb,var(--accent,var(--look)) 14%,transparent);border:1px solid color-mix(in srgb,var(--accent,var(--look)) 34%,transparent);padding:.28rem .6rem;border-radius:999px}
.pill::before{content:"";width:.5rem;height:.5rem;border-radius:50%;background:currentColor;box-shadow:0 0 10px currentColor}
h1{font-size:clamp(1.6rem,3.4vw,2.3rem);line-height:1.1;letter-spacing:-.02em;font-weight:720}
.lead{color:var(--soft);margin-top:.25rem;width:100%}
.bar{display:flex;flex-wrap:wrap;gap:.7rem 1.1rem;align-items:center;margin:20px 0}
.tabs{display:flex;gap:.15rem;background:var(--panel);border:1px solid var(--line);border-radius:.7rem;padding:.25rem;overflow:auto}
.tabs button{padding:.45rem .85rem;border:0;background:none;color:var(--soft);font:inherit;font-weight:600;border-radius:.5rem;cursor:pointer;min-height:36px;white-space:nowrap}
.tabs button:hover{color:var(--ink)}
.tabs button[aria-selected=true]{background:var(--raise);color:#fff;box-shadow:inset 0 0 0 1px var(--line)}
.tabs .n{opacity:.6;font-size:.8rem;margin-left:.3rem;font-variant-numeric:tabular-nums}
.key{display:flex;flex-wrap:wrap;gap:.3rem .9rem;color:var(--soft);font-size:.82rem;margin-left:auto}
.key span{display:flex;align-items:center;gap:.4rem}.key i{width:.7rem;height:.7rem;border-radius:.2rem;box-shadow:inset 0 0 0 1px #ffffff1a}
button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
section[hidden]{display:none}
.street{display:flex;flex-wrap:wrap;gap:1rem}
.house{flex:1 1 20rem;max-width:100%;display:flex;flex-direction:column;background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden}
.roof{padding:.8rem 1rem;background:var(--panel2);border-bottom:1px solid var(--line);display:flex;align-items:baseline;justify-content:space-between;gap:.5rem}
.roof h2{font-size:.95rem;font-weight:650}.roof p{font-size:.82rem;color:var(--soft)}
.wall{padding:1rem;display:grid;gap:1rem}
.floor{display:grid;grid-template-columns:7rem minmax(0,1fr);gap:.8rem;align-items:start}
.floor h3{font-size:.72rem;font-weight:650;line-height:1.3;color:var(--soft);padding-top:.55rem;text-transform:uppercase;letter-spacing:.04em}
.panes{display:flex;flex-wrap:wrap;gap:.5rem}
.pane{position:relative;width:var(--w);height:var(--w);border-radius:.55rem;background:var(--raise);border:1px solid var(--line);color:var(--soft);display:grid;place-items:center;transition:transform .12s,border-color .12s}
.pane:hover{transform:translateY(-2px);border-color:#3a455c}
.pane svg{width:1.35rem;height:1.35rem}
.pane.look{color:var(--look);border-color:color-mix(in srgb,var(--look) 55%,var(--line))}
.pane.fix{color:var(--fix);border-color:color-mix(in srgb,var(--fix) 55%,var(--line))}
.pane.act{color:var(--act);border-color:color-mix(in srgb,var(--act) 60%,var(--line))}
.pane.act::after,.pane.fix::after{content:"";position:absolute;top:-.3rem;right:-.3rem;width:.7rem;height:.7rem;border-radius:50%;background:currentColor;box-shadow:0 0 0 2px var(--panel),0 0 8px currentColor}
.pane.new::before{content:"NEW";position:absolute;bottom:-.4rem;left:50%;translate:-50%;background:var(--accent);color:#fff;font-size:.56rem;font-weight:700;letter-spacing:.04em;line-height:1;padding:.12rem .3rem;border-radius:.3rem}
#tip{position:fixed;z-index:3;translate:-50% -100%;background:#000c;backdrop-filter:blur(6px);color:#fff;border:1px solid var(--line);font-size:.82rem;font-weight:550;line-height:1.3;padding:.35rem .6rem;border-radius:.5rem;pointer-events:none;max-width:17rem;text-align:center}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-top:16px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.tile b{font-size:1.65rem;font-weight:700;display:block;line-height:1.1;font-variant-numeric:tabular-nums;letter-spacing:-.01em}.tile span{color:var(--soft);font-size:.82rem}
.tile.act b{color:var(--act)}.tile.fix b{color:var(--fix)}.tile.ok b{color:var(--ok)}
.traps{display:flex;flex-wrap:wrap;gap:.45rem;margin-top:14px}
.trap{display:inline-flex;align-items:center;gap:.4rem;background:var(--panel);border:1px solid var(--line);border-radius:999px;padding:.3rem .7rem;font-size:.82rem;color:var(--soft)}
.trap i{width:.45rem;height:.45rem;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok)}
.devlist{display:grid;gap:.5rem;margin-top:1rem}
.morechip{display:inline-flex;align-items:center;justify-content:center;min-width:2.3rem;height:2.3rem;padding:0 .55rem;border-radius:1.2rem;border:2px dashed var(--line);color:var(--soft);font-size:.82rem;font-weight:650;background:var(--raise)}
.pager{display:flex;align-items:center;justify-content:center;gap:1rem;margin:1.1rem 0 .3rem}
.pgbtn{background:var(--panel);border:1px solid var(--line);color:var(--ink);border-radius:9px;padding:.42rem .95rem;cursor:pointer;font:inherit;transition:border-color .15s}
.pgbtn:disabled{opacity:.4;cursor:default}
.pgbtn:not(:disabled):hover{border-color:#5b8cff}
.pglabel{color:var(--soft);font-size:.85rem;font-variant-numeric:tabular-nums}
.dev{display:grid;grid-template-columns:var(--w) 1fr auto;gap:.8rem;align-items:center;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:.55rem .7rem}
.dev .pane{pointer-events:none}.dev b{overflow-wrap:anywhere;font-weight:600}
.sub{color:var(--soft);font-size:.85rem}
.flag{font-size:.68rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:.2rem .5rem;border-radius:999px;white-space:nowrap}
.flag.look{background:color-mix(in srgb,var(--look) 16%,transparent);color:var(--look)}
.flag.fix{background:color-mix(in srgb,var(--fix) 16%,transparent);color:var(--fix)}
.flag.act{background:color-mix(in srgb,var(--act) 18%,transparent);color:var(--act)}
h3.sec{margin:1.5rem 0 .7rem;font-size:.82rem;font-weight:650;text-transform:uppercase;letter-spacing:.04em;color:var(--soft)}
.dombar{display:grid;grid-template-columns:1fr auto auto;gap:10px;align-items:center;margin-bottom:7px}
.track{height:26px;border-radius:7px;background:var(--panel);border:1px solid var(--line);overflow:hidden}
.fill{height:100%;background:linear-gradient(90deg,color-mix(in srgb,var(--accent) 60%,transparent),color-mix(in srgb,var(--accent) 24%,transparent));border-radius:6px;min-width:3px}
.dom{position:relative;padding:0 11px;line-height:26px;overflow-wrap:anywhere;font-size:.88rem;color:var(--ink)}
.c{color:var(--soft);font-variant-numeric:tabular-nums;font-size:.86rem}
.cbar{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-bottom:7px;overflow:hidden}
.chead{display:grid;grid-template-columns:auto 1fr auto auto;gap:10px;align-items:center;padding:.55rem .7rem;cursor:pointer}
.chead:hover{background:var(--raise)}
.cflag{font-size:1.05rem;line-height:1}.cname{font-weight:600;overflow-wrap:anywhere}.cname small{color:var(--faint);font-weight:500;margin-left:.3rem}
.cchev{color:var(--faint);transition:transform .15s;font-size:.8rem}
.cbar.open .cchev{transform:rotate(90deg)}
.cdoms{display:none;border-top:1px solid var(--line);padding:.4rem .7rem .55rem;gap:.2rem}
.cbar.open .cdoms{display:grid}
.cdoms>div{display:grid;grid-template-columns:1fr auto;gap:10px;color:var(--soft);font-size:.85rem;padding:.13rem 0}
.cdoms .cd{color:var(--ink);overflow-wrap:anywhere}
.feed{display:grid;gap:2px;margin-top:10px}
.feed div{display:grid;grid-template-columns:auto 1fr auto;gap:10px;color:var(--soft);font-size:.86rem;padding:6px 0;border-top:1px solid var(--line)}
.feed .d{color:var(--ink);overflow-wrap:anywhere}.feed .ip{font-variant-numeric:tabular-nums}
.blk{color:var(--act);font-weight:650;font-size:.8rem}.feed .blocked .d{color:color-mix(in srgb,var(--act) 70%,var(--soft));text-decoration:line-through}
.card{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--look);border-radius:12px;padding:15px 17px;margin-bottom:12px}
.card.fix{border-left-color:var(--fix)}.card.act{border-left-color:var(--act)}
.card .lvl{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--look)}
.card.fix .lvl{color:var(--fix)}.card.act .lvl{color:var(--act)}
.card h3{font-size:1.02rem;margin:.25rem 0 .5rem;overflow-wrap:anywhere;font-weight:650}
.card .ex{margin-bottom:.5rem;color:var(--ink)}.card .ev{font-size:.9rem;display:grid;gap:.18rem;color:var(--soft)}
.card .advice{margin:.6rem 0 0;font-weight:600;color:var(--ok)}
.card.fix .advice{color:var(--fix)}.card.act .advice{color:#ff8a9a}
.card .advice::before{content:"\2192 ";font-weight:800}
.card .tinybtn{margin-top:.6rem}
.empty{background:var(--panel);border:1px dashed var(--line);border-radius:12px;padding:20px;color:var(--soft)}
.empty b{color:var(--ink)}
.note{color:var(--faint);font-size:.82rem;margin-top:26px;border-top:1px solid var(--line);padding-top:14px}
.note b{color:var(--soft)}
body[data-state=look]{--accent:var(--look)}body[data-state=fix]{--accent:var(--fix)}body[data-state=act]{--accent:var(--act)}
.geowrap{margin:.3rem 0 1.1rem;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:10px}
.geomap{width:100%;height:auto;display:block}
.geomap .land{fill:#1a2234;stroke:#2a3346;stroke-width:.15}
.geomap .grat{stroke:#ffffff0d;stroke-width:.3}
.geomap .arc{fill:none;stroke:var(--accent);opacity:.6;stroke-linecap:round;stroke-dasharray:4 4;animation:flow 1.1s linear infinite}
@keyframes flow{to{stroke-dashoffset:-8}}
.geomap .dot{fill:var(--accent);stroke:var(--bg);stroke-width:.4;cursor:pointer}
.geomap .dot:hover{fill:#fff}
.geomap .clab{fill:var(--soft);font-size:3px;opacity:.85}
.geomap .pulse{fill:none;stroke:var(--accent);opacity:.5;animation:ping 1.8s ease-out infinite}
@keyframes ping{from{r:2;opacity:.6}to{r:7;opacity:0}}
.geomap .home{fill:var(--ok);stroke:var(--bg);stroke-width:.5}
.search{width:100%;box-sizing:border-box;background:var(--panel);border:1px solid var(--line);color:var(--ink);border-radius:10px;padding:10px 12px;font:inherit}
.search::placeholder{color:var(--faint)}
.search:focus{outline:2px solid var(--accent);outline-offset:1px;border-color:transparent}
.tinybtn{background:var(--raise);color:var(--ink);border:1px solid var(--line);border-radius:.5rem;padding:.3rem .7rem;font:inherit;font-weight:600;font-size:.84rem;cursor:pointer;min-height:34px;white-space:nowrap}
.tinybtn:hover{border-color:#3a455c}
.tinybtn.on{background:color-mix(in srgb,var(--act) 18%,transparent);color:#ff8a9a;border-color:color-mix(in srgb,var(--act) 45%,transparent)}
.tinybtn:disabled{opacity:.5;cursor:default}
.dombar .tinybtn{align-self:center}
.blockbtn{margin-top:.6rem;background:var(--act);color:#fff;border:0;border-radius:.6rem;padding:.4rem .9rem;font:inherit;font-weight:600;cursor:pointer;min-height:38px}.blockbtn:disabled{opacity:.6}
.dial{display:flex;align-items:center;gap:.25rem;margin-left:1.1rem}
.dial .dlbl{color:var(--soft);font-size:.78rem;margin-right:.15rem}
.dial button{background:var(--raise);color:var(--soft);border:1px solid var(--line);padding:.28rem .6rem;font:inherit;font-size:.8rem;font-weight:600;cursor:pointer;min-height:30px}
.dial button:first-of-type{border-radius:.5rem 0 0 .5rem}
.dial button:last-of-type{border-radius:0 .5rem .5rem 0}
.dial button+button{border-left:0}
.dial button.on{background:#5b8cff;color:#fff;border-color:#5b8cff}
.chip{display:inline-block;font-size:.66rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:.12rem .45rem;border-radius:.4rem;vertical-align:middle;margin-left:.5rem;border:1px solid var(--line);color:var(--soft)}
.chip.open{color:var(--fix);border-color:color-mix(in srgb,var(--fix) 45%,transparent)}
.chip.contained{color:var(--ok);border-color:color-mix(in srgb,var(--ok) 45%,transparent)}
.chip.resolved{color:var(--soft)}
.chip.contained{color:#ff8a9a;border-color:color-mix(in srgb,var(--act) 45%,transparent)}
.dev .tinybtn{margin-left:.5rem}
.chead .tinybtn{margin:0 .35rem;flex:none}
.inbox{background:var(--panel);border:1px solid color-mix(in srgb,var(--accent) 45%,transparent);border-radius:12px;padding:14px 16px;margin-bottom:16px}
.inbox h2{margin:0 0 .5rem;font-size:.95rem;color:var(--accent)}
.ask{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap;padding:.55rem 0;border-top:1px solid var(--line)}
.ask:first-of-type{border-top:0}
.ask .why{flex:1;min-width:200px;font-size:.9rem;color:var(--ink)}
.approve{background:var(--ok);color:#06231a;border:0;border-radius:.5rem;padding:.35rem .85rem;font:inherit;font-weight:700;cursor:pointer;min-height:34px}
.deny{background:var(--raise);color:var(--soft);border:1px solid var(--line);border-radius:.5rem;padding:.35rem .8rem;font:inherit;font-weight:600;cursor:pointer;min-height:34px}
.approve:disabled,.deny:disabled{opacity:.5;cursor:default}
.log{margin:.6rem 0 0;padding:.55rem 0 0;border-top:1px solid var(--line);display:flex;flex-direction:column;gap:.35rem}
.logrow{display:flex;align-items:center;gap:.5rem;font-size:.84rem;color:var(--soft);flex-wrap:wrap}
.logrow .dot{width:.5rem;height:.5rem;border-radius:50%;background:var(--soft);flex:none}
.logrow.executed .dot{background:var(--ok)}.logrow.failed .dot{background:var(--act)}
.cardfoot{margin-top:.6rem;display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
/* --- motion & interactivity --- */
.pill::before{animation:breathe 2.4s ease-in-out infinite}
@keyframes breathe{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.4;transform:scale(.8)}}
.card{animation:cardin .26s ease both}
@keyframes cardin{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
section:not([hidden]){animation:fadein .22s ease both}
@keyframes fadein{from{opacity:0}to{opacity:1}}
.chip.contained{animation:pulsered 1.8s ease-in-out infinite}
@keyframes pulsered{0%,100%{box-shadow:inset 0 0 0 1px #ffffff1a}50%{box-shadow:0 0 9px 0 color-mix(in srgb,var(--act) 65%,transparent)}}
.inbox{border-color:color-mix(in srgb,#5b8cff 45%,transparent);animation:glow 3s ease-in-out infinite}
.inbox h2{color:#5b8cff}
@keyframes glow{0%,100%{box-shadow:0 0 0 0 transparent}50%{box-shadow:0 0 16px -3px color-mix(in srgb,#5b8cff 45%,transparent)}}
.tile b{transition:color .2s}
.tinybtn,.approve,.deny,.blockbtn,.dial button,.tabs button{transition:background .18s,color .18s,border-color .18s,transform .08s}
.tinybtn:active,.approve:active,.deny:active,.blockbtn:active,.dial button:active{transform:scale(.95)}
.dev{transition:background .15s}
.dev:hover{background:color-mix(in srgb,var(--panel) 55%,transparent)}
.ask{transition:opacity .2s}
@media(prefers-reduced-motion:reduce){*{animation:none!important}}
/* --- red-team drill --- */
@property --pct{syntax:"<number>";inherits:false;initial-value:0}
.drillhead{display:flex;align-items:center;justify-content:space-between;gap:1rem;flex-wrap:wrap;margin-top:8px}
.drillhead h2{margin:0;font-size:1.05rem}
.runbtn{background:#5b8cff;color:#fff;border:0;border-radius:.6rem;padding:.5rem 1.1rem;font:inherit;font-weight:700;cursor:pointer;min-height:38px;transition:transform .08s,filter .15s}
.runbtn:hover{filter:brightness(1.08)}.runbtn:active{transform:scale(.96)}.runbtn:disabled{opacity:.6;cursor:default}
.gauge{display:flex;align-items:center;gap:1.1rem;margin:14px 0;padding:16px;background:var(--panel);border:1px solid var(--line);border-radius:12px}
.ring{position:relative;width:88px;height:88px;border-radius:50%;background:conic-gradient(#5b8cff calc(var(--pct)*1%),var(--raise) 0);display:grid;place-items:center;flex:none;transition:--pct .9s ease}
.ring::after{content:"";position:absolute;inset:9px;border-radius:50%;background:var(--panel)}
.ring span{position:relative;z-index:1;font-weight:700;font-size:1.15rem;font-variant-numeric:tabular-nums}
.gmeta b{font-size:1.1rem}.gmeta .sub{color:var(--soft)}
.plays{display:flex;flex-direction:column;gap:8px;margin-top:4px}
.play{display:flex;gap:.7rem;align-items:flex-start;background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--ok);border-radius:10px;padding:11px 14px;animation:cardin .26s ease both}
.play.miss{border-left-color:var(--act)}
.pdot{width:.6rem;height:.6rem;border-radius:50%;background:var(--ok);margin-top:.35rem;flex:none;box-shadow:0 0 8px var(--ok)}
.play.miss .pdot{background:var(--act);box-shadow:0 0 8px var(--act)}
.play .mitre{margin-left:.5rem;font-size:.68rem;color:var(--soft);border:1px solid var(--line);border-radius:.3rem;padding:.05rem .35rem;vertical-align:middle;font-variant-numeric:tabular-nums}
.play .outcome{font-size:.82rem;color:var(--soft);margin-top:.3rem}
.ptag{margin-left:auto;font-size:.66rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--ok);align-self:center}
.play.miss .ptag{color:#ff8a9a}
/* --- topology map --- */
.topo{width:100%;background:radial-gradient(circle at 50% 45%,color-mix(in srgb,#5b8cff 8%,transparent),transparent 62%),var(--panel);border:1px solid var(--line);border-radius:14px;margin-top:12px;overflow:hidden}
.topo svg{width:100%;height:auto;display:block}
.topolegend{display:flex;gap:1rem;flex-wrap:wrap;color:var(--soft);font-size:.8rem;margin:.6rem .2rem 0}
.topolegend span{display:flex;align-items:center;gap:.35rem}
.topolegend i{width:.7rem;height:.7rem;border-radius:50%;border:2px solid currentColor}
.edge{stroke:color-mix(in srgb,var(--soft) 30%,transparent);stroke-width:1;fill:none}
.edge.look{stroke:color-mix(in srgb,var(--look) 55%,transparent)}
.edge.fix{stroke:color-mix(in srgb,var(--fix) 60%,transparent)}
.edge.act{stroke:color-mix(in srgb,var(--act) 65%,transparent)}
.edge.flow{stroke-dasharray:3 6;animation:flow 1.1s linear infinite}
.node{cursor:pointer;color:var(--ink)}
.node circle.bg{fill:var(--raise);stroke:var(--ok);stroke-width:2;transition:stroke-width .15s,filter .15s}
.node.look circle.bg{stroke:var(--look)}.node.fix circle.bg{stroke:var(--fix)}.node.act circle.bg{stroke:var(--act)}
.node.cut circle.bg{stroke-dasharray:3 3;stroke:var(--act)}
.node:hover circle.bg{filter:brightness(1.45);stroke-width:3}
.node.act circle.bg{animation:npulse 1.8s ease-in-out infinite}
@keyframes npulse{0%,100%{stroke-width:2}50%{stroke-width:4}}
.node text{fill:var(--soft);font-size:9.5px;text-anchor:middle}
.gw rect{fill:color-mix(in srgb,#5b8cff 22%,var(--raise));stroke:#5b8cff;stroke-width:2}
.gw text{fill:#eaf0ff;font-weight:700;text-anchor:middle}
.gw circle.halo{fill:none;stroke:#5b8cff;opacity:.5;animation:halo 2.8s ease-out infinite}
@keyframes halo{from{r:30;opacity:.45}to{r:58;opacity:0}}
.glabel{fill:var(--soft);font-size:10.5px;font-weight:600;text-anchor:middle;text-transform:uppercase;letter-spacing:.04em;opacity:.65}
.nlabel{fill:var(--soft);font-size:8px;font-weight:500;text-anchor:middle;opacity:.82;font-variant-numeric:tabular-nums}
.node.infra circle.bg{fill:color-mix(in srgb,#5b8cff 14%,var(--raise));stroke-width:2.6}
.edge.infra{stroke:color-mix(in srgb,var(--soft) 55%,transparent);stroke-width:1.6}
.chead2{display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}
.chead2 svg{width:18px;height:18px;color:var(--soft);flex:none}
.cat{font-size:.68rem;text-transform:uppercase;letter-spacing:.05em;color:var(--soft);background:var(--raise);border:1px solid var(--line);border-radius:.4rem;padding:.1rem .45rem}
.btag{display:inline-flex;align-items:center;gap:.25rem;font-size:.7rem;color:var(--look);margin-left:.4rem;white-space:nowrap}
.btag svg{width:13px;height:13px}
.newdevs{display:flex;align-items:center;gap:.55rem;margin:.7rem 0 0;padding:.5rem .75rem;background:var(--raise);border:1px solid var(--line);border-radius:.6rem;font-size:.9rem}
.newdevs svg{width:18px;height:18px;color:var(--accent);flex:none}
.newdevs .nn{color:var(--soft);font-size:.82rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* --- device drawer --- */
#scrim{position:fixed;inset:0;background:#0007;z-index:40;animation:fadein .2s;pointer-events:none}
#drawer{position:fixed;top:0;right:0;height:100%;width:min(430px,93vw);background:var(--bg);border-left:1px solid var(--line);z-index:41;padding:22px;overflow-y:auto;box-shadow:-24px 0 60px -24px #000;animation:slidein .26s cubic-bezier(.2,.7,.2,1)}
@keyframes slidein{from{transform:translateX(100%)}to{transform:none}}
#drawer .dx{position:absolute;top:14px;right:16px;background:var(--raise);border:1px solid var(--line);color:var(--soft);border-radius:8px;width:34px;height:34px;cursor:pointer;font-size:1.2rem;line-height:1}
#drawer .dhead{display:flex;align-items:center;gap:.7rem;padding-right:2.2rem}
#drawer .dhead .ic{width:40px;height:40px;border-radius:10px;background:var(--raise);border:1px solid var(--line);display:grid;place-items:center;flex:none;color:var(--ink)}
#drawer h2{margin:0;font-size:1.15rem}
#drawer .dsub{color:var(--soft);font-size:.85rem}
#drawer .kv{display:grid;grid-template-columns:auto 1fr;gap:.4rem .9rem;margin:1.1rem 0;font-size:.9rem}
#drawer .kv dt{color:var(--soft)}
#drawer .kv dd{margin:0;font-variant-numeric:tabular-nums;word-break:break-all}
#drawer h3{font-size:.72rem;text-transform:uppercase;letter-spacing:.06em;color:var(--soft);margin:1.3rem 0 .5rem}
.svc{display:flex;gap:.35rem;flex-wrap:wrap}
.svc span{background:var(--raise);border:1px solid var(--line);border-radius:.4rem;padding:.18rem .55rem;font-size:.8rem;font-variant-numeric:tabular-nums}
.ddest{display:flex;justify-content:space-between;gap:1rem;font-size:.86rem;padding:.3rem 0;border-top:1px solid var(--line);color:var(--soft)}
.ddest b{color:var(--ink);font-weight:600;word-break:break-all}
</style>
<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>
<g id="i-tv" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4.5" width="18" height="11.5" rx="1.6"/><path d="M12 16v2.6"/><path d="M8 20.6h8"/></g>
<g id="i-camera" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M5 15a7 7 0 0 1 14 0"/><path d="M4 15h16"/><circle cx="12" cy="12.4" r="1.7"/></g>
<g id="i-computer" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M6 5.6h12v8.4H6z"/><path d="M3.8 17.4h16.4l-1.4-3.4H5.2z"/></g>
<g id="i-plug" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4.3 11.2 12 4.5l7.7 6.7"/><path d="M6.5 9.9V19.5h11V9.9"/><circle cx="12" cy="14.6" r="1.8"/></g>
<g id="i-wifi" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="11" width="17" height="7" rx="1.8"/><path d="M7.6 11 6.1 7.2M11 11l1.5-3.8"/><circle cx="7" cy="14.6" r=".8"/><path d="M11.5 14.6h6"/></g>
<g id="i-phone" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="2.6" width="10" height="18.8" rx="2.4"/><path d="M10.3 5.2h3.4"/><path d="M10.6 18.6h2.8"/></g>
<g id="i-speaker" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="6.5" y="3" width="11" height="18" rx="3"/><circle cx="12" cy="14.3" r="3.1"/><circle cx="12" cy="6.9" r=".95"/></g>
<g id="i-printer" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M7 9V3.5h10V9M7 17H4V9h16v8h-3"/><path d="M7 14h10v6.5H7z"/></g>
<g id="i-unknown" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="3.2"/><circle cx="12" cy="12" r="2.4"/><path d="M12 4v2M12 18v2M4 12h2M18 12h2"/></g>
<g id="i-beacon" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="2"/><path d="M7.6 7.6a6.4 6.4 0 0 0 0 8.8M16.4 7.6a6.4 6.4 0 0 1 0 8.8M4.8 4.8a10.2 10.2 0 0 0 0 14.4M19.2 4.8a10.2 10.2 0 0 1 0 14.4"/></g>
<g id="i-globe" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.4 2.3 3.6 5.3 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.3-3.6-8.5S9.6 5.8 12 3.5z"/></g>
<g id="i-shield" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3.2 19 5.8V11c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V5.8z"/><path d="M12 8.2v4M12 15.3h.01"/></g>
<g id="i-newdev" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="5" width="12" height="9" rx="1.6"/><path d="M6.5 17.5h6"/><path d="M19 14.5v6M16 17.5h6"/></g>
</defs></svg>
<div class="wide">
  <header>
    <div>
      <div class="pill" id="pill">Watching</div>
      <h1 id="title">Starting…</h1>
    </div>
    <p class="lead" id="sub"></p>
  </header>
  <div class="bar">
    <div class="tabs" role="tablist">
      <button role="tab" data-tab="overview" aria-selected="true">Overview</button>
      <button role="tab" data-tab="devices">Devices<span class="n" id="n-dev"></span></button>
      <button role="tab" data-tab="topology">Topology</button>
      <button role="tab" data-tab="traffic">Traffic<span class="n" id="n-dns"></span></button>
      <button role="tab" data-tab="threats">Threats<span class="n" id="n-thr"></span></button>
      <button role="tab" data-tab="drill">Drill</button>
      <button role="tab" data-tab="history">History</button>
    </div>
    <div class="key">
      <span><i style="background:var(--lit)"></i>normal</span>
      <span><i style="background:var(--look)"></i>look</span>
      <span><i style="background:var(--fix)"></i>fix</span>
      <span><i style="background:var(--act)"></i>open to anyone</span>
    </div>
    <div class="dial" id="dial">
      <span class="dlbl">Agent</span>
      <button type="button" data-mode="observe">Observe</button>
      <button type="button" data-mode="suggest">Suggest</button>
      <button type="button" data-mode="auto">Auto</button>
    </div>
  </div>
  <section id="overview"></section>
  <section id="devices" hidden></section>
  <section id="topology" hidden></section>
  <section id="traffic" hidden></section>
  <section id="threats" hidden></section>
  <section id="drill" hidden></section>
  <section id="history" hidden></section>
  <div class="note">One view of your home network: the devices on it, where they reach out, and anyone touching a decoy. Picket changes nothing and reads no passwords.</div>
</div>
<svg id="tip-holder" style="display:none"></svg>
<div id="tip" hidden></div>
<div id="scrim" hidden></div>
<aside id="drawer" hidden aria-label="Device detail"></aside>
<script>
{
const key = new URLSearchParams(location.search).get('k') || '';
const words={look:"Take a look",fix:"Fix when you can",act:"Do this now"};
const rank={look:0,fix:1,act:2};
let lastState={findings:[],devices:[]};
let blockState={active:false,set:new Set()};
let openCC=new Set();
let curTab="overview";
let devPage=0;
let thrPage=0;
const sig={};
async function loadBlocks(){
  try{const r=await (await fetch("/blocks",{headers:{"X-Picket-Key":key}})).json();
    blockState={active:!!r.active,set:new Set((r.domains||[]).map(d=>d.toLowerCase()))};}
  catch(e){}
}
async function post(url){try{const r=await fetch(url,{method:"POST",headers:{"X-Picket-Key":key}});return r.ok;}catch(e){return false;}}
for(const b of document.querySelectorAll("#dial button"))b.addEventListener("click",async()=>{await post("/autonomy?mode="+b.dataset.mode);tick();});
// A Block / Unblock button for one domain, reflecting the live block set. Null
// when blocking is off or there is no domain to act on.
function blockCtl(domain){
  if(!blockState.active||!domain)return null;
  const d=domain.toLowerCase(),on=blockState.set.has(d);
  const b=el("button","tinybtn"+(on?" on":""));
  b.type="button";b.textContent=on?"Unblock":"Block";
  b.title=on?("Stop blocking "+domain):("Block "+domain+" for every device");
  b.addEventListener("click",async()=>{
    b.disabled=true;
    try{await fetch("/blockdomain?on="+(on?0:1)+"&domain="+encodeURIComponent(d),{method:"POST",headers:{"X-Picket-Key":key}});
      await loadBlocks();paint(lastState,true);}
    catch(e){b.disabled=false;}
  });
  return b;
}
const floors=[
 ["Phones and tablets",{"Phone or tablet":"phone"}],
 ["TVs and boxes",{"TV or box":"tv"}],
 ["Speakers",{"Speaker":"speaker"}],
 ["Cameras",{"Camera":"camera"}],
 ["Computers and printers",{"Computer":"computer","Printer":"printer"}],
 ["Routers and Wi-Fi",{"Router or Wi-Fi":"wifi"}],
 ["Smart home",{"Smart home":"plug"}],
 ["Other",{"Device":"unknown"}],
];
const floorOf=k=>floors.find(f=>f[1][k])||floors.at(-1);
const iconOf=k=>floorOf(k)[1][k]||"unknown";
let tab="overview";
const el=(t,c,txt)=>{const n=document.createElement(t);if(c)n.className=c;if(txt!=null)n.textContent=txt;return n;};
const ago=ts=>{if(!ts)return"";const s=Math.max(0,Math.floor(Date.now()/1000)-ts);if(s<60)return"just now";if(s<3600)return Math.floor(s/60)+"m ago";if(s<86400)return Math.floor(s/3600)+"h ago";return Math.floor(s/86400)+"d ago";};
let homeCC="US";
const LAND="M112.2 148.8L113.5 149.4L115.0 149.7L114.5 150.2L113.5 150.3L113.0 149.9L112.7 150.3L111.9 150.7L110.8 150.5L110.0 150.2L109.0 150.1L107.7 149.5L106.7 148.9L105.3 147.7L106.2 147.9L107.6 148.6L108.9 149.0L109.4 148.5L109.7 147.8L110.7 147.3L111.4 147.5L111.4 147.5L111.8 148.0L112.2 148.8ZM121.5 145.8L122.2 146.3L122.0 146.7L120.6 147.0L120.2 146.6L119.3 147.1L118.8 146.6L120 146.0L120.8 146.2L121.5 145.8ZM250.3 144.3L248.7 144.4L248.7 143.8L248.9 143.4L248.9 143.2L249.6 143.5L250.5 143.6L250.6 143.8L250.3 144.3ZM325.4 134.8L326.4 135.1L326.9 135.0L327.7 134.8L328.3 134.9L328.4 136.1L328.0 136.5L327.9 137.4L327.6 137.1L326.9 137.8L326.7 137.8L326.0 137.7L325.4 136.8L325.3 136.1L324.7 135.2L324.7 134.7L325.4 134.8ZM353.0 134.9L353.2 135.4L354.0 134.9L354.2 135.4L354.2 135.8L353.9 136.3L353.2 137.1L352.7 137.5L353.1 138.1L352.3 138.1L351.5 138.5L351.2 139.2L350.6 140.3L349.8 140.7L349.3 141.0L348.4 141.0L347.8 140.7L346.7 140.6L346.5 140.2L347.0 139.4L348.3 138.3L348.9 138.1L349.7 137.7L350.5 137.2L351.1 136.6L351.6 135.8L351.9 135.6L352.1 135.0L352.8 134.5L353.0 134.9ZM354.6 129.8L355.3 130.9L355.4 130.2L355.8 130.5L356.0 131.3L356.8 131.7L357.4 131.7L358.0 131.3L358.5 131.5L358.3 132.4L358.0 133.0L357.2 133.0L356.9 133.3L357.0 133.8L356.9 134.0L356.5 134.6L356.0 135.3L355.2 135.7L355.1 135.5L354.7 135.3L355.2 134.4L354.9 133.8L353.8 133.4L353.9 133.0L354.6 132.6L354.7 131.8L354.7 131.1L354.3 130.4L354.3 130.2L353.8 129.8L353.1 128.8L352.6 128.1L353.0 128.0L353.6 128.6L354.3 128.9L354.6 129.8ZM347.1 114.8L346.7 115.1L346.2 114.8L345.5 114.3L344.8 113.7L344.2 113.0L344.0 112.6L344.5 112.6L345.0 113.0L345.5 113.4L345.8 113.7L346.6 114.3L347.1 114.8ZM358.4 109.6L358.7 110.0L358.6 110.5L357.9 110.7L357.4 110.5L357.3 110.1L357.7 109.7L358.1 109.8L358.4 109.6ZM359.4 109.1L358.7 109.3L358.6 108.9L359.1 108.7L359.4 108.6L360 108.3L360 108.8L359.4 109.1ZM0.1 108.8L0 108.8L0 108.3L0.2 108.2L0.1 108.8ZM347.8 108.7L347.5 108.9L347.2 108.4L347.2 108.1L347.8 108.7ZM347.1 107.1L347.3 107.9L347.0 107.8L346.8 107.9L346.6 107.6L346.6 106.7L347.1 107.1ZM230.1 105.6L230.2 106.9L230.5 107.4L230.4 107.9L230.2 108.2L229.9 107.6L229.7 107.9L229.9 108.7L229.8 109.2L229.5 109.4L229.4 110.3L229.0 111.6L228.5 113.0L227.9 115.1L227.5 116.6L227.1 117.8L226.3 118.0L225.4 118.5L224.8 118.2L224.0 117.8L223.8 117.3L223.7 116.3L223.3 115.5L223.3 114.7L223.4 113.9L223.9 113.7L223.9 113.4L224.4 112.6L224.5 111.9L224.2 111.4L224.0 110.7L224.0 109.7L224.3 109.1L224.4 108.4L224.9 108.4L225.5 108.2L225.9 108.0L226.3 108.0L226.9 107.4L227.7 106.7L228.0 106.2L227.9 105.7L228.3 105.8L228.8 105.1L228.9 104.5L229.2 104.0L229.5 104.4L229.8 104.9L230.1 105.6ZM323.6 105.8L323.9 106.7L324.6 106.3L324.9 106.7L325.4 107.1L325.3 107.6L325.5 108.5L325.6 109.1L325.9 109.2L326.2 110.1L326.1 110.7L326.4 111.4L327.5 111.9L328.2 112.5L328.8 112.9L328.7 113.2L329.3 113.9L329.7 115.0L330.1 114.8L330.5 115.2L330.7 115.1L330.9 116.2L331.6 116.9L332.1 117.3L332.9 118.1L333.1 119.0L333.2 119.6L333.1 120.3L333.6 121.2L333.5 122.1L333.3 122.6L333.1 123.6L333.1 124.2L332.9 125.0L332.5 125.9L331.7 126.5L331.3 127.3L331.0 127.8L330.7 128.8L330.3 129.3L330.1 130.1L329.9 130.8L330.0 131.2L329.4 131.5L328.3 131.6L327.4 132.0L326.9 132.4L326.3 132.9L325.5 132.4L324.9 132.2L325.0 131.7L324.5 131.9L323.6 132.7L322.7 132.4L322.2 132.2L321.6 132.1L320.6 131.8L320.0 131.1L319.8 130.3L319.6 129.8L319.1 129.4L318.1 129.2L318.4 128.7L318.2 127.9L317.7 128.7L316.8 128.9L317.4 128.3L317.5 127.6L317.9 127.1L317.8 126.3L317.0 127.2L316.4 127.6L316.0 128.5L315.2 128.0L315.2 127.4L314.6 126.7L314.1 126.3L314.3 126.0L313.0 125.4L312.3 125.3L311.3 124.8L309.5 124.9L308.2 125.3L307.1 125.7L306.1 125.6L305.1 126.1L304.2 126.4L304.0 126.9L303.7 127.4L302.8 127.4L302.2 127.5L301.3 127.3L300.6 127.4L299.9 127.5L299.3 128.0L299.0 128.0L298.5 128.3L298.0 128.6L297.3 128.6L296.6 128.6L295.6 127.9L295.0 127.7L295.0 127.1L295.5 127.0L295.7 126.7L295.7 126.3L295.8 125.6L295.7 124.9L295.2 123.9L295.0 123.2L295.0 122.6L294.6 121.9L294.6 121.6L294.2 121.2L294.0 120.4L293.5 119.5L293.3 119.1L293.8 119.5L293.4 118.5L293.9 118.8L294.2 119.2L294.2 118.7L293.7 117.9L293.6 117.5L293.4 117.2L293.5 116.6L293.7 116.3L293.8 115.8L293.7 115.2L294.1 114.4L294.2 115.2L294.6 114.5L295.5 114.1L295.9 113.6L296.7 113.3L297.2 113.2L297.4 113.3L298.2 112.9L298.8 112.8L299.0 112.5L299.3 112.4L299.8 112.5L300.9 112.2L301.4 111.7L301.7 111.1L302.2 110.6L302.3 110.1L302.3 109.6L303.0 108.6L303.4 109.6L303.9 109.4L303.5 108.9L303.8 108.3L304.3 108.6L304.4 107.8L304.9 107.2L305.2 106.8L305.7 106.6L305.7 106.3L306.1 106.4L306.1 106.2L306.6 106.0L307.1 105.9L307.8 106.4L308.4 107.0L309.0 107.0L309.6 107.1L309.4 106.5L309.9 105.7L310.3 105.4L310.2 105.1L310.6 104.5L311.2 104.1L311.7 104.3L312.6 104.1L312.6 103.5L311.8 103.2L312.4 103.0L313.0 103.3L313.6 103.7L314.4 104.0L314.7 103.9L315.3 104.2L315.9 103.9L316.3 104.0L316.5 103.8L317.0 104.3L316.7 104.9L316.3 105.3L316.0 105.3L316.1 105.8L315.8 106.3L315.4 106.8L315.5 107.1L316.3 107.7L317.1 108.1L317.6 108.4L318.3 109.1L318.6 109.1L319.1 109.4L319.3 109.7L320.2 110.0L320.9 109.7L321.1 109.1L321.3 108.6L321.4 108.0L321.7 107.2L321.6 106.7L321.6 106.4L321.5 105.7L321.7 104.9L321.8 104.7L321.7 104.4L321.9 103.8L322.1 103.2L322.1 102.9L322.5 102.5L322.8 103.0L322.9 103.7L323.1 103.8L323.2 104.3L323.5 104.8L323.6 105.4L323.6 105.8ZM342.1 102.3L342.4 102.7L341.7 102.7L341.3 102.0L341.9 102.3L342.1 102.3ZM300.7 102.0L300.3 102.1L299.0 101.3L299.9 101.1L300.4 101.4L300.8 101.8L300.7 102.0ZM340.9 101.6L340.5 101.7L339.8 101.6L339.6 101.4L339.7 101.0L340.4 101.1L340.7 101.4L340.9 101.6ZM341.7 101.4L341.5 101.6L340.8 100.6L340.6 100.0L340.9 100.0L341.3 100.8L341.7 101.4ZM304.4 101.9L303.6 102.2L303.5 102.0L303.6 101.7L304.0 101.0L305.0 100.6L305.1 100.3L305.9 100.1L306.6 100.1L307.0 99.9L307.3 100.1L307.0 100.4L305.9 100.8L305.1 101.1L304.4 101.9ZM297.9 99.7L298.3 100.0L298.9 99.9L299.1 100.4L298.0 100.6L297.3 100.8L296.7 100.7L297.1 100.1L297.6 100.1L297.9 99.7ZM302.9 99.7L302.8 100.3L301.3 100.6L299.9 100.5L299.9 100.1L300.7 99.9L301.3 100.2L302.0 100.1L302.9 99.7ZM339.9 100.0L339.9 100.2L339.1 99.8L338.6 99.4L338.2 99.0L338.4 98.9L338.8 99.2L339.6 99.7L339.9 100.0ZM337.5 98.9L337.3 99.0L336.9 98.8L336.5 98.3L336.5 98.1L337.1 98.6L337.5 98.9ZM288.6 98.3L290.5 98.4L290.8 98.0L292.6 98.5L293.0 99.2L294.5 99.4L295.7 100.0L294.6 100.4L293.5 100.0L292.6 100.0L291.5 100.0L290.6 99.8L289.4 99.4L288.7 99.3L288.3 99.4L286.5 99.0L286.3 98.5L285.4 98.4L286.1 97.4L287.3 97.5L288.1 97.9L288.5 98.0L288.6 98.3ZM314.7 97.7L314.2 98.5L314.1 97.7L314.3 97.3L314.5 96.9L314.7 97.2L314.7 97.7ZM335.9 98.4L335.6 98.5L335.2 98.1L334.7 97.4L334.5 96.6L334.7 96.5L334.8 96.8L335.1 97.0L335.5 97.7L336.0 98.1L335.9 98.4ZM332.0 96.9L331.5 97.0L331.3 97.3L330.8 97.6L330.2 97.8L329.7 97.8L328.9 97.5L328.3 97.2L328.4 96.9L329.3 97.1L329.8 97.0L330.0 96.5L330.1 96.4L330.2 97.0L330.8 96.9L331.1 96.6L331.6 96.2L331.5 95.5L332.1 95.5L332.3 95.7L332.3 96.3L332.0 96.9ZM307.2 94.8L306.9 95.1L306.2 94.9L306.0 94.5L307.0 94.4L307.2 94.8ZM310.5 94.4L310.8 95.2L310.0 94.8L309.2 94.7L308.6 94.7L307.9 94.7L308.1 94.1L309.4 94.1L310.5 94.4ZM333.1 95.9L332.8 96.2L332.6 95.5L332.4 95.1L332.0 94.8L331.4 94.3L330.7 94.0L330.9 93.8L331.5 94.0L331.8 94.3L332.2 94.5L332.6 95.0L333.0 95.3L333.1 95.9ZM314.1 92.3L314.4 94.0L315.5 94.7L316.3 93.5L317.4 92.9L318.3 92.9L319.2 93.3L319.9 93.7L321.0 93.9L322.7 94.6L324.6 95.2L325.3 95.8L325.8 96.3L326.0 96.9L327.6 97.6L327.9 98.2L327.0 98.3L327.2 99.0L328.1 99.7L328.7 100.8L329.3 100.8L329.3 101.3L330.0 101.4L329.7 101.6L330.8 102.1L330.7 102.4L330.0 102.5L329.8 102.2L328.9 102.1L327.9 101.9L327.1 101.2L326.6 100.7L326.0 99.7L324.7 99.2L323.9 99.6L323.3 99.9L323.4 100.7L322.6 101.1L322.1 100.9L321.0 100.8L320.1 100.0L319.1 99.7L318.9 100.1L317.6 100.1L318.0 99.2L318.7 98.9L318.4 97.7L317.9 96.9L316.0 95.9L315.2 95.9L313.7 94.9L313.4 95.4L313.0 95.5L312.8 95.1L312.8 94.6L312.0 94.1L313.1 93.7L313.8 93.7L313.7 93.4L312.2 93.4L311.8 92.8L310.9 92.6L310.5 92.1L311.9 91.8L312.4 91.5L314.0 91.9L314.1 92.3ZM305.2 89.6L304.4 90.6L303.7 90.8L302.7 90.6L301.1 90.7L300.2 90.8L300.0 91.6L300.9 92.6L301.5 92.1L303.3 91.7L303.3 92.2L302.8 92.1L302.4 92.7L301.5 93.1L302.5 94.5L302.3 94.9L303.2 96.1L303.2 96.8L302.6 97.1L302.2 96.7L302.7 95.9L301.7 96.3L301.5 96.0L301.6 95.6L300.9 94.9L301.0 93.9L300.3 94.2L300.4 95.5L300.4 97.0L299.8 97.2L299.4 96.8L299.7 95.8L299.5 94.8L299.1 94.8L298.8 94.1L299.2 93.4L299.3 92.5L299.8 90.9L300.0 90.5L300.9 89.7L301.7 90.0L302.9 90.1L304.1 90.1L305.1 89.3L305.2 89.6ZM308.7 89.9L308.6 90.8L308.1 90.7L308.0 91.3L308.4 91.9L308.1 92.0L307.7 91.4L307.4 90.0L307.6 89.1L307.9 88.7L308.0 89.3L308.6 89.4L308.7 89.9ZM285.8 97.3L284.7 97.4L283.9 96.5L282.6 95.6L282.2 94.9L281.4 94.1L280.9 93.3L280.1 91.8L279.3 90.9L279.0 90.0L278.6 89.1L277.7 88.4L277.2 87.5L276.4 86.9L275.4 85.7L275.3 85.2L275.9 85.2L277.5 85.5L278.4 86.5L279.1 87.2L279.7 87.7L280.6 88.8L281.7 88.8L282.5 89.6L283.1 90.5L283.8 91.0L283.4 91.8L284.0 92.2L284.4 92.2L284.5 93.0L284.9 93.6L285.6 93.7L286.1 94.4L285.9 95.7L285.8 97.3ZM297.9 89.1L299.0 90.1L297.8 90.2L297.5 91.0L297.5 91.9L296.6 92.7L296.5 93.7L296.1 95.4L296.0 95.0L294.9 95.5L294.5 94.8L293.8 94.8L293.3 94.4L292.1 94.8L291.7 94.3L291.0 94.3L290.2 94.2L290.1 92.8L289.6 92.5L289.1 91.6L289.0 90.6L289.1 89.6L289.7 88.9L290.4 89.3L291.2 89.1L291.4 88.2L291.8 88.0L293.0 87.7L293.7 86.9L294.2 86.2L294.6 85.8L295.5 85.2L296.2 84.5L296.7 83.7L297.1 83.6L297.6 84.2L297.7 84.7L298.3 85.0L299.2 85.3L299.1 85.7L298.4 85.8L298.6 86.3L297.9 86.6L297.3 87.6L298.0 88.6L297.9 89.1ZM306.4 82.1L306.5 82.8L306.5 83.4L306.2 84.3L305.8 83.3L305.4 83.8L305.7 84.6L305.4 85.1L304.2 84.5L303.9 83.7L304.2 83.2L303.6 82.7L303.3 83.1L302.8 83.1L302.1 83.7L301.9 83.4L302.3 82.5L302.9 82.2L303.5 81.8L303.8 82.2L304.6 81.9L304.8 81.5L305.5 81.4L305.4 80.6L306.2 81.1L306.3 81.7L306.4 82.1ZM261.2 84.4L260.3 84.7L259.9 83.8L259.7 82.3L260.1 80.5L260.8 81.1L261.3 81.9L261.8 83.0L261.6 84.1L261.2 84.4ZM119.1 80.2L118.2 80.4L118.0 80.3L118.3 80.0L118.3 79.5L118.9 79.4L119.1 79.4L119.1 80.2ZM304.0 80.1L303.6 80.4L303.3 81.1L303.0 81.4L302.4 80.7L302.6 80.4L302.8 80.1L302.9 79.4L303.5 79.3L303.3 80.1L304.1 79.0L304.0 80.1ZM298.5 81.1L297.2 82.1L297.7 81.4L298.4 80.7L299.0 80.0L299.5 78.9L299.7 79.8L299.0 80.4L298.5 81.1ZM301.9 78.3L302.5 78.7L303.1 78.7L303.1 79.1L302.6 79.6L302.0 79.9L302.0 79.4L302.0 78.8L301.9 78.3ZM305.5 78.0L305.8 79.2L305.0 79.0L305.0 79.3L305.3 80.0L304.8 80.2L304.8 79.5L304.5 79.4L304.3 78.8L304.9 78.8L304.9 78.4L304.3 77.6L305.2 77.6L305.5 78.0ZM301.5 77.1L301.3 78.0L300.8 77.5L300.3 76.6L301.2 76.7L301.5 77.1ZM301.3 71.2L301.9 71.6L302.2 71.3L302.3 71.5L302.2 72.0L302.5 72.8L302.3 73.6L301.7 74.0L301.5 74.9L301.7 75.7L302.3 75.8L302.7 75.7L304.0 76.3L303.9 76.9L304.2 77.1L304.1 77.6L303.3 77.1L302.9 76.6L302.7 76.9L302.0 76.3L301.1 76.5L300.6 76.2L300.7 75.8L301.0 75.5L300.7 75.3L300.6 75.6L300.1 75.0L299.9 74.6L299.9 73.5L300.3 73.9L300.4 72.2L300.7 71.2L301.3 71.2ZM114.4 71.5L114.2 71.8L113.4 71.8L112.8 71.8L112.8 71.4L112.9 71.2L113.7 71.2L114.2 71.3L114.4 71.5ZM103.1 71.9L102.8 72.1L102.2 71.9L101.7 71.5L101.8 71.3L102.2 71.2L102.4 71.3L103.1 71.4L103.6 71.6L103.8 71.9L103.1 71.9ZM107.4 69.8L108.3 69.9L108.4 69.8L109.2 69.8L109.8 70.0L110.0 70.0L110.2 70.4L110.8 70.4L110.7 70.7L111.2 70.7L111.7 71.1L111.3 71.6L110.8 71.3L110.4 71.4L110.0 71.3L109.9 71.5L109.5 71.6L109.3 71.3L109.0 71.5L108.6 72.2L108.3 72.0L108.3 71.7L107.6 71.6L107.2 71.6L106.5 71.6L106.1 71.8L105.5 71.4L105.6 71.1L106.6 71.2L107.3 71.3L107.7 71.1L107.2 70.6L107.2 70.2L106.6 70.0L106.8 69.7L107.4 69.8ZM290.3 71.1L289.5 71.6L288.7 71.2L288.6 70.3L289.1 69.8L290.2 69.5L290.8 69.6L291.0 70.0L290.6 70.4L290.3 71.1ZM24.5 70.6L24.3 70.8L24.1 70.7L24.1 70.4L23.9 70.0L24.0 69.8L24.1 69.7L24.1 69.5L24.1 69.4L24.2 69.4L24.6 69.6L24.8 69.7L24.9 69.8L25.2 70.2L25.2 70.2L24.8 70.5L24.5 70.6ZM23.9 69.0L23.6 69.0L23.4 68.8L23.3 68.7L23.3 68.6L23.4 68.6L23.7 68.7L24.0 68.8L23.9 69.0ZM23.2 68.4L23.2 68.5L22.7 68.5L22.7 68.3L23.2 68.4ZM22.3 68.2L22.3 68.3L22.2 68.3L21.9 68.2L21.7 68.0L21.7 68.0L22.0 67.8L22.1 67.9L22.3 68.2ZM20.7 67.5L20.5 67.6L20.2 67.4L20.3 67.4L20.4 67.2L20.6 67.3L20.7 67.5ZM100.3 66.7L100.7 67.1L101.7 67.0L102.0 67.2L102.9 67.9L103.5 68.3L103.8 68.3L104.4 68.6L104.3 68.9L105.1 68.9L105.8 69.3L105.7 69.6L105.0 69.7L104.4 69.8L103.7 69.7L102.2 69.8L102.9 69.2L102.5 68.9L101.9 68.9L101.5 68.5L101.3 67.9L100.7 68.0L99.8 67.7L99.5 67.5L98.2 67.3L97.8 67.1L98.2 66.8L97.2 66.8L96.5 67.3L96.1 67.3L95.9 67.6L95.5 67.7L95.0 67.6L95.6 67.3L95.8 66.9L96.2 66.7L96.7 66.4L97.5 66.3L97.7 66.2L98.6 66.3L99.4 66.3L100.3 66.7ZM102.5 65.6L102.2 65.7L102.0 65.1L101.6 64.7L101.8 64.1L102.1 64.1L102.5 65.0L102.5 65.6ZM301.2 66.7L300.7 67.5L300.2 66.6L300.1 65.8L300.7 64.8L301.5 64.0L302.0 64.3L301.8 64.9L301.2 66.7ZM102.2 62.6L101.1 62.8L101.0 62.4L101.5 62.3L102.2 62.3L102.2 62.6ZM103 62.6L102.8 63.3L102.6 63.2L102.7 62.6L102.2 62.2L102.2 62.1L103 62.6ZM314.6 54.5L314.8 54.9L314.2 55.5L313.8 55.2L313.3 55.4L313.0 56.0L312.4 55.7L312.4 55.2L312.9 54.6L313.5 54.7L313.9 54.3L314.6 54.5ZM214.6 52.9L213.9 53.3L214.0 53.5L214.0 53.6L213.0 54.0L212.5 53.9L212.3 53.5L212.7 53.4L212.8 53.4L212.9 53.2L213.7 53.2L214.6 52.9ZM203.7 52.8L204.2 53.2L205.0 53.1L205.8 53.2L205.7 53.4L206.3 53.3L206.2 53.6L204.7 53.7L204.7 53.5L203.5 53.3L203.7 52.8ZM195.5 50.1L195.2 51.0L195.3 51.3L195.1 51.8L194.3 51.4L193.8 51.3L192.4 50.8L192.6 50.2L193.7 50.3L194.8 50.2L195.5 50.1ZM189.2 46.9L189.8 47.7L189.7 49.1L189.2 49.0L188.8 49.4L188.4 49.1L188.4 47.8L188.2 47.2L188.7 47.3L189.2 46.9ZM321.0 51.3L320.6 52.1L320.8 52.7L320.3 53.4L319.0 53.9L317.2 54.0L315.8 55.2L315.1 54.8L315.1 54.0L313.3 54.2L312.2 54.7L311.0 54.8L312.0 55.6L311.3 57.4L310.7 57.8L310.2 57.4L310.4 56.4L309.8 56.1L309.4 55.4L310.4 55.1L310.9 54.4L311.9 53.8L312.6 53.1L314.6 52.8L315.7 53.0L316.7 51.1L317.4 51.6L318.9 50.5L319.4 50.1L320.1 48.8L319.9 47.6L320.3 46.9L321.4 46.7L321.9 48.2L321.9 49.1L321.0 50.2L321.0 51.3ZM189.6 45.9L189.2 46.7L188.8 46.5L188.5 45.8L188.7 45.4L189.4 45.0L189.6 45.9ZM323.9 43.7L324.6 44.0L325.3 43.5L325.5 44.7L324.1 45.0L323.2 46.1L321.6 45.3L321.1 46.5L320.0 46.5L319.8 45.5L320.3 44.6L321.4 44.6L321.7 43.1L322.0 42.3L323.1 43.4L323.9 43.7ZM116.3 41.2L117.1 41.3L118.0 41.3L117.5 41.7L117.1 41.8L115.9 41.4L115.6 41.0L116.0 40.7L116.3 41.2ZM118.2 38.5L117.7 38.5L116.4 38.1L115.5 37.6L115.8 37.5L117.1 37.8L118.2 38.3L118.2 38.5ZM56.5 39.1L56.0 39.2L54.3 38.8L54.0 38.4L53.1 38.0L53.0 37.7L51.9 37.5L51.6 36.9L51.6 36.7L52.7 36.9L53.3 37.1L54.2 37.2L54.6 37.6L55.1 38.1L56.1 38.5L56.5 39.1ZM123.9 36.8L123.2 37.7L123.9 37.3L124.5 37.6L124.2 37.9L125.1 38.2L125.5 38.0L126.5 38.3L126.2 39.1L126.9 38.9L127.0 39.5L127.4 40.1L126.9 41.1L126.5 41.1L125.8 40.9L126.0 40.0L125.8 39.9L124.6 40.8L124.0 40.8L124.7 40.3L123.7 40.0L122.7 40.1L120.7 40.1L120.6 39.8L121.2 39.4L120.8 39.1L121.6 38.4L122.6 36.7L123.3 36.1L124.1 35.8L124.6 35.8L124.4 36.1L123.9 36.8ZM47.3 33.2L47.3 33.2L47.3 33.2L47.3 33.2L48.3 33.1L48.0 34.3L48.8 35.2L48.4 35.2L47.8 34.7L47.5 34.2L46.9 33.8L46.8 33.4L46.8 33.0L47.3 33.2ZM323.6 36.7L324.7 38.6L323.2 38.2L322.6 39.8L323.5 40.9L323.5 41.6L322.7 41.0L322.1 41.8L321.9 40.9L322.0 39.9L321.9 38.7L322.1 37.9L322.2 36.5L321.6 35.4L321.7 34.0L322.6 33.5L322.2 33.0L322.7 32.8L322.9 33.5L323.3 34.6L323.2 35.6L323.6 36.7ZM173.2 35.1L171.4 35.7L170.0 35.5L170.8 34.4L170.3 33.3L171.7 32.5L172.4 32.0L173.3 32.0L174.3 32.6L173.8 33.4L174.0 34.1L173.2 35.1ZM192.7 31.5L192.1 32.4L191.0 31.8L190.9 31.3L192.4 31.0L192.7 31.5ZM27.0 29.9L26.0 30.3L25.5 30.0L25.3 29.5L26.2 29.1L26.8 29.0L27.4 29.0L27.9 29.4L27.0 29.9ZM177.0 28.2L175.9 29.4L176.9 29.3L178.0 29.3L177.8 30.1L176.9 31.1L177.9 31.2L178.9 32.5L179.6 32.7L180.2 33.9L180.5 34.4L181.7 34.6L181.6 35.3L181.1 35.6L181.4 36.1L180.6 36.7L179.2 36.7L177.5 37.0L177.0 36.8L176.4 37.3L175.5 37.1L174.8 37.5L174.2 37.3L175.7 36.2L176.6 36.0L175.0 35.8L174.7 35.4L175.8 35.0L175.2 34.5L175.4 33.8L176.9 33.9L177.1 33.2L176.4 32.6L175.2 32.4L174.9 32.1L175.3 31.6L175.0 31.3L174.4 31.8L174.4 30.8L173.9 30.2L174.2 29.1L175.0 28.3L175.8 28.3L177.0 28.2ZM14.4 26.9L13.8 27.0L13.2 26.8L12.5 26.6L13.5 26.4L14.3 26.5L14.4 26.9ZM100.7 24.5L100.3 25.0L99.9 24.9L99.6 24.6L99.7 24.6L100.1 24.2L100.5 24.3L100.7 24.5ZM98.1 23.9L96.9 24.5L96.2 24.4L96.0 24.2L96.7 23.7L98.1 23.7L98.1 23.9ZM8.3 22.7L8.9 22.9L9.5 22.8L10.3 23.1L11.3 23.3L11.2 23.4L10.5 23.6L9.7 23.4L9.3 23.2L8.4 23.2L8.2 23.1L8.3 22.7ZM94.8 20.7L95.0 21.2L95.5 21.0L96.1 21.3L97.2 21.7L98.4 22.0L98.4 22.5L99.2 22.4L99.9 22.8L99.0 23.1L97.5 22.9L96.9 22.4L95.9 23.0L94.5 23.5L94.1 22.9L92.8 23.0L93.6 22.5L93.8 21.6L94.1 20.6L94.8 20.7ZM165.5 19.9L165.3 20.6L166.4 21.3L165.1 22.1L162.2 22.8L161.3 23.0L160.0 22.9L157.2 22.5L158.2 22.1L156.0 21.5L157.8 21.3L157.8 21.0L155.7 20.8L156.3 20.1L157.9 19.9L159.4 20.6L160.9 20.1L162.2 20.4L163.8 19.8L165.5 19.9ZM104.1 19.1L103.0 19.2L102.8 18.7L103.2 18.1L104.1 17.9L104.9 18.2L104.9 18.7L104.8 18.8L104.1 19.1ZM5.0 19.7L5.7 20.0L5.4 19.2L8.1 19.4L10.1 20.4L9.1 20.8L7.5 21.0L7.4 22.0L7.0 22.2L6.1 22.2L5.3 21.8L4.0 21.5L3.8 21.0L2.8 20.9L1.6 21.0L1.1 20.6L1.3 20.2L0.1 20.5L0.6 21.0L0 21.5L0 17.2L2.4 18.0L5.1 19.1L5.0 19.7ZM84.4 17.0L83.7 17.4L82.4 17.1L81.6 17.2L80.2 16.7L81.1 16.4L81.8 15.9L82.8 16.2L83.4 16.4L83.7 16.6L84.4 17.0ZM360 15.2L358.9 15.2L358.7 14.9L360 14.4L360 15.2ZM1.3 15.1L0 15.2L0 14.4L0.1 14.4L1.0 14.4L2.4 14.7L2.3 14.9L1.3 15.1ZM89.5 16.6L89.4 17.7L90.8 16.9L92.0 17.6L91.7 18.3L92.6 19.1L93.7 18.3L94.4 17.4L94.5 16.2L95.9 16.3L97.4 16.4L98.7 17.0L98.8 17.5L98.0 18.1L98.7 18.6L98.6 19.2L96.7 19.9L95.3 20.1L94.2 19.8L93.9 20.3L93.0 21.2L92.7 21.7L91.5 22.4L90.1 22.5L89.3 22.9L89.2 23.6L88.1 23.7L86.8 24.6L85.8 25.8L85.4 26.7L85.3 27.9L86.8 28.1L87.2 29.1L87.7 29.9L89.1 29.7L91.0 30.2L92.0 30.6L92.7 31.1L93.9 31.4L95.0 31.8L96.6 31.9L97.7 32.0L97.6 32.9L97.9 34.0L98.6 35.2L100.1 36.2L100.9 35.9L101.4 34.8L100.9 33.1L100.2 32.5L101.8 32.0L102.9 31.2L103.5 30.5L103.4 29.8L102.7 28.9L101.5 28.1L102.7 26.9L102.2 26.0L101.9 24.3L102.6 24.1L104.3 24.3L105.3 24.4L106.2 24.2L107.1 24.5L108.3 25.2L108.6 25.6L110.4 25.6L110.4 26.5L110.7 27.9L111.6 28.1L112.4 28.7L113.8 28.1L114.8 26.9L115.4 26.4L116.2 27.4L117.5 28.7L118.6 30.0L118.2 30.7L119.5 31.3L120.4 31.9L122.0 32.2L122.7 32.5L123.1 33.4L123.8 33.6L124.2 34.0L124.3 35.2L123.6 35.6L122.9 36.0L121.2 36.4L120.0 37.2L118.3 37.4L116.1 37.2L114.6 37.2L113.6 37.3L112.8 38.0L111.5 38.5L110.0 39.9L108.9 40.9L109.7 40.7L111.3 39.3L113.4 38.4L114.9 38.3L115.8 38.8L114.9 39.6L115.2 40.7L115.5 41.5L116.8 42.1L118.5 41.9L119.5 40.7L119.6 41.5L120.2 41.9L119.0 42.6L116.7 43.2L115.8 43.6L114.6 44.4L113.9 44.3L113.8 43.4L115.6 42.5L114.0 42.6L112.9 42.7L113.0 43.1L112.0 43.6L110.9 43.9L109.9 44.3L109.3 45.0L109.2 45.1L109.2 45.7L109.5 46.3L109.9 46.3L109.8 45.9L110.1 46.2L110.0 46.5L109.4 46.6L108.9 46.6L108.1 46.8L107.7 46.9L107.1 46.9L106.3 47.2L107.8 47.0L108.1 47.2L106.7 47.5L106.0 47.5L106.0 47.4L105.7 47.7L106.0 47.8L105.8 48.5L105.1 49.4L105.0 49.1L104.8 49.0L104.5 48.8L104.7 49.3L104.9 49.5L104.9 49.9L104.6 50.3L104.1 51.2L104.0 51.2L104.3 50.4L103.8 50.0L103.7 49.1L103.5 49.6L103.7 50.3L103.0 50.1L103.7 50.4L103.7 51.5L104.0 51.5L104.1 51.9L104.3 53.0L103.6 53.8L102.6 54.1L101.9 54.7L101.4 54.8L100.9 55.2L100.8 55.5L99.7 56.2L99.1 56.8L98.7 57.4L98.5 58.1L98.7 58.9L99.0 59.8L99.5 60.6L99.5 61.0L99.9 62.3L99.9 63.0L99.9 63.4L99.6 64.1L99.3 64.2L98.8 64.1L98.7 63.6L98.3 63.4L97.8 62.4L97.3 61.6L97.1 61.2L97.3 60.5L97.1 59.9L96.3 59.0L95.9 58.8L94.9 59.3L94.7 59.3L94.2 58.8L93.6 58.5L92.5 58.6L91.6 58.5L90.8 58.6L90.4 58.7L90.6 59.0L90.6 59.5L90.8 59.7L90.6 59.8L90.2 59.7L89.8 59.9L89.1 59.8L88.4 59.3L87.5 59.4L86.8 59.2L86.2 59.2L85.3 59.5L84.4 60.3L83.4 60.7L82.9 61.3L82.6 61.7L82.6 62.5L82.7 63.0L82.9 63.4L82.9 63.4L82.9 63.4L82.5 64.3L82.3 65.1L82.2 66.5L82.1 67.0L82.3 67.6L82.6 68.1L82.8 69.0L83.5 69.8L83.7 70.4L84.1 70.9L85.2 71.2L85.6 71.6L86.5 71.3L87.2 71.2L88.0 71.0L88.6 70.8L89.2 70.4L89.5 69.8L89.5 68.9L89.7 68.6L90.4 68.3L91.5 68.0L92.3 68.1L92.9 68.0L93.2 68.2L93.2 68.7L92.6 69.4L92.4 70.0L92.6 70.2L92.4 70.7L92.2 71.5L91.9 71.2L91.7 71.2L91.7 71.4L91.9 71.4L91.9 71.7L91.7 72.2L91.8 72.3L91.7 72.7L91.8 72.8L91.6 73.4L91.4 73.6L91.3 73.7L91.1 74.0L91.4 74.2L91.5 74.1L91.8 74.2L91.9 74.3L92.1 74.1L92.4 74.1L92.5 74.1L92.6 74.1L93.1 74.2L93.6 74.2L93.9 74.0L94.0 73.9L94.3 74.0L94.6 74.1L94.8 74.0L95.0 73.9L95.5 74.1L95.6 74.1L95.9 74.3L96.2 74.5L96.6 74.7L96.9 75.0L96.8 75.1L96.7 75.3L96.8 75.7L96.6 76.1L96.5 76.5L96.4 77.0L96.5 77.3L96.5 77.8L96.4 77.9L96.3 78.3L96.3 78.6L96.1 78.9L96.2 79.2L96.3 79.4L96.6 79.9L97.0 80.4L97.5 80.8L97.8 81.2L97.8 81.4L98.2 81.5L98.3 81.4L98.6 81.7L99.1 81.6L99.5 81.3L100.1 81.1L100.4 80.8L101.0 80.8L100.9 80.9L101.5 81.0L101.9 81.2L102.3 81.5L102.6 81.8L103.2 81.8L103.9 81.1L104.3 81.0L104.3 80.6L104.5 79.7L105.1 79.2L105.7 79.2L105.8 79.0L106.6 79.0L107.4 78.5L107.8 78.3L108.2 77.7L108.6 77.8L108.9 78.1L108.7 78.5L108.6 78.7L108.1 78.8L108.4 79.3L108.4 79.9L107.9 80.5L108.3 81.4L108.7 81.3L109.0 80.5L108.6 80.1L108.6 79.3L109.8 78.9L109.7 78.4L110.1 78.0L110.4 78.8L111.1 78.8L111.8 79.4L111.8 79.8L112.7 79.8L113.8 79.7L114.3 80.1L115.1 80.3L115.7 79.9L115.7 79.7L116.9 79.6L118.1 79.6L117.3 79.9L117.6 80.4L118.4 80.5L119.2 81.0L119.3 81.9L119.8 81.9L120.2 82.1L120.9 82.5L121.5 83.2L121.5 83.8L121.9 83.8L122.5 84.3L122.9 84.7L124.1 84.9L124.2 84.7L125.0 84.6L126.0 84.9L126.4 85.0L127.1 85.3L128.2 86.2L128.3 86.6L128.7 86.6L128.9 87.2L129.5 89.0L130.0 89.2L130.1 90.0L129.3 90.8L129.6 91.2L131.4 91.3L131.4 92.4L132.2 91.7L133.4 92.1L135.1 92.7L135.6 93.4L135.4 94.0L136.6 93.6L138.5 94.2L140.0 94.1L141.5 95.0L142.8 96.2L143.5 96.5L144.4 96.6L144.8 96.9L145.1 98.3L145.3 98.9L144.9 100.7L144.4 101.4L143.0 102.9L142.3 104.1L141.6 105.0L141.3 105.1L141.0 105.9L141.1 107.9L140.8 109.5L140.7 110.2L140.4 110.6L140.2 112.1L139.2 113.5L139.1 114.6L138.2 115.0L138.0 115.7L136.9 115.7L135.4 116.1L134.6 116.6L133.5 116.9L132.4 117.7L131.5 118.8L131.4 119.6L131.5 120.2L131.3 121.3L131.1 121.8L130.4 122.4L129.3 124.3L128.4 125.1L127.7 125.6L127.3 126.6L126.6 127.3L126.2 127.9L125.1 128.5L124.3 128.3L123.8 128.4L122.9 128.0L122.2 128.0L121.6 127.4L121.5 128.0L122.8 128.9L122.6 129.6L123.3 130.1L123.2 130.6L122.3 132.0L120.8 132.6L118.8 132.8L117.7 132.7L117.9 133.3L117.7 134.1L117.9 134.7L117.3 135.0L116.2 135.2L115.3 134.8L114.9 135.1L115.0 136.1L115.7 136.5L116.2 136.1L116.5 136.7L115.6 137.0L114.8 137.7L114.7 138.8L114.4 139.3L113.5 139.3L112.7 139.9L112.4 140.7L113.4 141.5L114.4 141.7L114.0 142.6L112.8 143.2L112.2 144.5L111.3 144.9L110.9 145.4L111.2 146.5L111.8 147.2L111.4 147.1L110.5 147.1L110.1 147.4L109.2 147.7L109.0 148.7L108.6 148.8L107.4 148.4L106.3 147.7L105.1 147.1L104.7 146.4L105.0 145.8L104.5 145.0L104.4 143.2L104.8 142.2L105.9 141.4L104.4 141.1L105.3 140.1L105.6 138.3L106.8 138.7L107.3 136.5L106.6 136.2L106.3 137.5L105.7 137.4L106.0 135.9L106.3 133.9L106.8 133.1L106.5 132.1L106.4 130.9L106.8 130.8L107.4 129.1L108.1 127.4L108.6 125.8L108.3 124.2L108.6 123.3L108.5 122.0L109.1 120.7L109.3 118.6L109.6 116.4L109.9 114.0L109.8 112.2L109.6 110.7L108.6 110.1L108.5 109.7L106.6 108.6L104.8 107.4L104.0 106.8L103.6 105.9L103.7 105.6L102.9 104.2L101.9 102.2L101.0 100.1L100.6 99.6L100.2 98.8L99.5 98.1L98.8 97.6L99.1 97.2L98.6 96.1L98.9 95.4L99.7 94.7L100.2 93.9L100.0 93.5L99.6 93.9L99.0 93.5L99.2 93.2L99.1 92.2L99.4 92.0L99.6 91.4L100.0 90.7L99.9 90.2L100.5 90.0L101.1 89.6L101.0 89.3L101.4 89.2L101.3 88.6L101.6 88.3L102.1 88.2L102.5 87.5L102.9 86.9L102.5 86.7L102.7 86.1L102.5 85.1L102.7 84.8L102.5 83.9L102.1 83.3L101.8 83.0L101.6 82.4L101.8 82.2L101.6 82.1L101.4 81.7L100.9 81.4L100.4 81.5L100.2 81.9L99.8 82.1L99.6 82.2L99.5 82.4L100.0 83.0L99.7 83.1L99.6 83.3L99.1 83.3L98.9 82.7L98.8 82.9L98.5 82.8L98.3 82.4L97.9 82.3L97.6 82.2L97.2 82.2L97.1 82.4L97.0 82.3L96.5 82.0L96.3 81.8L96.4 81.6L96.4 81.4L96.1 81.1L95.7 80.9L95.4 80.8L95.3 80.5L95.0 80.3L95.1 80.6L94.9 80.8L94.7 80.5L94.3 80.4L94.2 80.2L94.2 79.9L94.3 79.5L94.1 79.4L94.3 79.2L93.9 78.9L93.5 78.4L93.3 78.1L92.8 77.7L92.3 77.2L92.4 77.1L92.6 77.2L92.7 77.2L92.5 76.8L92.2 76.7L92.1 77.0L91.5 77.0L91.2 76.9L90.7 76.7L90.2 76.6L89.9 76.4L89.4 76.2L88.8 76.1L88.3 75.9L87.8 75.5L86.6 74.3L86.1 74.0L85.3 73.7L84.7 73.8L83.9 74.2L83.4 74.3L82.7 74.0L82.0 73.8L81.1 73.3L80.3 73.2L79.2 72.7L78.3 72.2L78.1 71.9L77.5 71.8L76.5 71.5L76.1 71.0L75.0 70.4L74.5 69.7L74.3 69.2L74.6 69.1L74.5 68.8L74.7 68.5L74.7 68.1L74.4 67.6L74.3 67.2L74.0 66.7L73.1 65.6L72.1 64.8L71.6 64.1L70.7 63.7L70.6 63.4L70.7 62.7L70.2 62.5L69.6 62.0L69.4 61.2L68.8 61.1L68.2 60.6L67.8 60.0L67.7 59.7L67.2 58.9L66.8 58.1L66.9 57.7L66.1 57.2L65.8 57.3L65.2 57.0L65.1 57.4L65.2 57.9L65.3 58.8L65.7 59.2L66.4 59.9L66.6 60.2L66.7 60.3L66.9 60.6L67.0 60.6L67.2 61.3L67.5 61.6L67.8 62.0L68.4 62.5L68.7 63.5L69.0 64.0L69.3 64.5L69.3 65.0L69.8 65.1L70.2 65.6L70.6 66.0L70.6 66.2L70.1 66.6L70.0 66.6L69.7 66.0L69.1 65.4L68.3 64.8L67.8 64.6L67.9 63.8L67.7 63.2L67.2 62.9L66.5 62.4L66.4 62.5L66.2 62.2L65.5 62.0L64.9 61.4L65.0 61.3L65.4 61.3L65.8 60.9L65.8 60.5L65.1 59.7L64.5 59.4L64.1 58.7L63.7 58.0L63.3 57.2L62.9 56.2L62.7 55.7L62.1 55.0L61.6 54.9L61.5 54.6L60.9 54.6L60.6 54.3L59.6 54.2L59.4 54.0L59.3 53.4L58.3 52.3L57.5 50.8L57.5 50.6L57.0 50.2L56.3 49.3L56.1 48.5L55.6 47.9L55.8 47.0L55.8 46.1L55.5 45.3L55.9 44.2L56.1 42.3L55.9 40.9L55.6 39.9L55.3 39.4L55.4 39.2L56.9 39.6L57.4 40.6L57.7 40.3L57.5 39.4L57.2 38.6L57.0 38.6L55.1 37.5L54.4 37.1L52.6 36.6L52.0 35.7L52.1 35.0L50.9 34.5L50.7 33.7L49.5 32.9L49.5 32.4L48.9 32.0L48.0 31.6L47.8 30.7L46.5 29.8L45.9 28.8L45.0 28.7L43.4 28.7L42.2 28.4L40.1 27.3L39.2 27.1L37.4 26.7L36.0 26.8L34.1 26.3L32.9 25.8L31.8 26.1L32.0 26.8L31.4 26.9L30.3 27.1L29.4 27.5L28.3 27.7L28.1 27.1L28.6 26.0L29.7 25.7L29.4 25.4L28.1 26.0L27.4 26.7L26.0 27.5L26.7 28.0L25.8 28.8L24.7 29.2L23.7 29.5L23.4 30.0L21.9 30.6L21.6 31.1L20.4 31.5L19.7 31.5L18.8 31.8L17.8 32.1L16.9 32.5L15.2 32.8L15.1 32.6L16.2 32.1L17.1 31.8L18.2 31.2L19.4 31.1L19.9 30.6L21.3 30.0L21.5 29.8L22.3 29.4L22.4 28.6L23.0 27.9L21.8 28.3L21.5 28.1L20.9 28.5L20.3 27.9L20.0 28.3L19.6 27.8L18.6 28.2L18.0 28.2L17.9 27.6L18.1 27.2L17.5 26.8L16.2 27.0L15.3 26.5L14.7 26.2L14.6 25.6L13.9 25.2L14.3 24.6L15.1 24.0L15.4 23.4L16.2 23.3L16.9 23.5L17.7 23.0L18.5 23.1L19.2 22.8L19.0 22.3L18.5 22.1L19.2 21.7L18.6 21.7L17.5 21.9L17.2 22.1L16.5 21.9L15.0 22.0L13.6 21.8L13.2 21.3L11.9 20.7L13.3 20.3L15.5 19.7L16.3 19.7L16.2 20.3L18.3 20.2L17.5 19.6L16.3 19.2L15.6 18.6L14.6 18.2L13.2 17.8L13.8 17.3L15.6 17.2L16.8 16.7L17.1 16.2L18.1 15.7L19.1 15.6L21.0 15.1L21.9 15.2L23.4 14.6L24.9 14.8L25.7 15.3L26.1 15.1L27.8 15.2L27.7 15.4L29.3 15.6L30.3 15.5L32.4 15.8L34.3 15.9L35.1 16.1L36.4 15.9L37.9 16.2L39.0 16.4L40.9 16.6L42.5 17.2L43.5 17.3L44.4 16.8L45.6 16.5L47.1 16.6L48.6 16.1L50.2 15.9L50.9 16.3L51.6 16.1L51.9 15.6L52.6 15.7L54.2 16.6L55.6 15.9L55.7 16.7L56.9 16.5L57.3 16.2L58.5 16.3L60.1 16.7L62.4 17.1L63.8 17.3L64.8 17.2L66.1 17.8L64.7 18.3L66.5 18.5L69.2 18.4L70.1 18.2L71.1 18.9L72.2 18.3L71.2 17.9L71.8 17.5L73.0 17.5L73.8 17.4L74.7 17.6L75.7 18.2L76.8 18.1L78.5 18.6L80.1 18.4L81.6 18.4L81.4 17.8L82.3 17.6L83.9 18.0L83.9 19.0L84.5 18.1L85.3 18.1L85.8 17.1L84.7 16.4L83.5 16.0L83.6 14.8L84.8 14.0L86.1 14.2L87.1 14.7L88.5 15.9L87.6 16.4L89.5 16.6ZM65.8 12.7L65.3 13.2L67.6 12.9L68.9 13.4L70.1 12.9L71.0 13.2L71.8 14.3L72.3 13.9L71.6 12.8L72.5 12.6L73.5 12.8L74.6 13.2L75.2 14.3L75.5 15.0L77.2 15.5L79.0 16.0L78.9 16.5L77.3 16.6L77.9 17.0L77.6 17.4L75.8 17.2L74.0 16.9L72.9 17.0L71 17.4L68.0 17.6L66.7 17.6L66.1 17.1L64.8 16.8L63.9 17.0L62.7 16.1L63.3 16.0L64.9 15.8L66.3 15.9L67.6 15.7L65.7 15.4L63.5 15.5L62.1 15.5L61.6 15.1L63.9 14.7L62.3 14.7L60.6 14.4L61.4 13.6L62.1 13.2L64.8 12.5L65.8 12.7ZM75.5 12.4L74.6 13.1L73.1 12.4L73.4 12.2L74.7 12.2L75.5 12.4ZM103.7 12.7L103.7 13.0L102.7 13.0L101.6 13.0L100.5 13.1L100.2 13.1L99.1 12.5L99.2 12.1L99.6 12.0L101.9 12.2L103.7 12.7ZM93.4 12.7L94.2 13.4L95.1 12.5L97.7 12.1L99.4 13.2L99.3 13.9L101.2 13.6L102.2 13.1L104.4 13.7L105.8 14.2L105.9 14.6L107.8 14.4L108.8 15.1L111.2 15.5L112.1 15.9L113.0 16.9L111.2 17.4L113.6 18.1L115.1 18.4L116.6 19.4L118.1 19.4L117.8 20.2L116.1 21.4L114.9 21.0L113.3 19.9L112.0 20.1L111.9 20.7L112.9 21.3L114.3 21.8L114.7 22.1L115.3 23.2L115.0 23.9L113.7 23.6L111.2 22.8L112.6 23.7L113.7 24.3L113.8 24.7L111.1 24.3L109.0 23.7L107.8 23.1L108.1 22.8L106.6 22.3L105.2 21.8L105.2 22.1L102.3 22.3L101.4 21.9L102.1 21.1L104.0 21.1L106.0 20.9L105.7 20.6L106.1 20.0L107.3 19.0L107.1 18.5L106.7 18.1L105.2 17.6L103.1 17.3L103.8 17.0L102.7 16.3L101.8 16.3L101.0 15.9L100.5 16.2L98.7 16.3L95.1 16.1L92.9 15.8L91.3 15.6L90.5 15.3L91.5 14.8L90.1 14.8L89.8 13.7L90.6 12.7L91.6 12.3L94.2 12.0L93.4 12.7ZM79.6 12.0L80.8 12.2L82.6 12.0L82.9 12.4L81.9 12.9L83.5 13.3L83.3 14.3L81.6 14.7L80.7 14.6L80.0 14.2L77.5 13.4L77.5 13.0L79.6 13.2L78.5 12.5L79.6 12.0ZM323.6 12.6L322.1 12.6L320.0 12.5L319.9 12.5L320.8 12.0L322.1 11.9L323.5 12.3L323.6 12.6ZM86.8 13.1L85.7 13.9L84.6 13.9L84.0 12.9L84.0 12.4L84.5 11.9L85.5 11.6L87.6 11.7L89.5 11.9L88.0 12.9L86.8 13.1ZM59.5 14.6L56.9 15.1L56.4 14.6L54.1 14.1L54.4 13.7L55.2 12.8L56.1 12.1L55.1 11.5L58.5 11.3L59.9 11.5L62.4 11.6L63.4 11.9L64.5 12.3L63.2 12.6L60.8 13.4L59.5 14.1L59.5 14.6ZM330.7 10.6L329.6 11.0L328.0 11.0L326.1 10.5L326.4 10.2L328.2 10.3L330.7 10.6ZM86.4 10.7L85.8 11.2L84.4 11.1L83.2 10.8L83.7 10.3L85.1 10.0L86.0 10.4L86.4 10.7ZM325.1 10.1L324.3 10.9L320.6 10.9L319.0 11.1L317.0 10.4L317.5 9.7L318.8 9.5L321.5 9.5L325.1 10.1ZM81.5 8.9L82.3 9.4L82.3 9.9L81.8 10.7L80.2 10.8L79.1 10.7L79.1 10.0L77.5 10.1L77.4 9.3L78.5 9.3L80.0 9.0L81.4 9.0L81.5 8.9ZM71.8 9.4L72.2 9.8L73.1 9.6L74.1 9.7L74.3 10.2L73.7 10.7L70.3 10.9L67.8 11.3L66.3 11.4L66.1 11.0L68.2 10.5L63.7 10.7L62.3 10.5L63.7 9.4L64.6 9.1L67.4 9.5L69.2 10.1L70.9 10.2L69.5 9.2L70.4 8.8L71.5 8.9L71.8 9.4ZM237.5 15.3L236.9 15.4L233.7 15.3L233.4 14.8L231.6 14.5L231.5 13.9L232.5 13.7L232.4 13.1L234.4 12.2L233.5 12.1L235.9 11.1L235.6 10.6L237.9 10.1L241.2 9.4L244.5 9.2L246.2 8.8L248.2 8.6L248.9 9.1L248.2 9.4L244.6 9.9L241.6 10.4L238.5 11.5L237.0 12.5L235.4 13.5L235.6 14.4L237.5 15.3ZM85.3 8.5L86.4 8.8L88.4 8.8L89.3 9.2L89.0 9.6L90.2 9.8L90.8 10.1L92.2 10.1L93.6 10.2L95.2 10.0L97.2 9.9L98.9 9.9L99.9 10.4L100.2 10.8L99.5 11.1L98.1 11.3L96.8 11.2L93.9 11.3L91.8 11.4L90.2 11.2L87.6 10.9L87.2 10.3L87.1 9.8L86.1 9.3L84.0 9.2L82.9 8.8L83.3 8.4L85.3 8.5ZM63.8 7.9L63.7 8.7L62.9 9.1L62.0 9.1L60.1 9.6L58.5 9.7L57.1 9.5L57.1 9.5L58.8 8.7L60.9 8.0L62.4 8.0L63.8 7.9ZM287.0 8.6L287.2 9.1L288.2 8.9L291.1 8.9L293.3 9.4L294.1 9.8L293.9 10.4L292.8 10.7L290.2 11.3L289.4 11.6L290.6 11.7L292.1 12.0L293.0 11.8L293.5 12.5L294.0 12.2L295.6 12.1L298.8 12.2L299.0 12.7L303.2 12.9L303.3 12.1L305.4 12.3L307.0 12.3L308.6 12.8L309.1 13.5L308.5 13.9L309.7 14.8L311.3 15.2L312.3 14.1L313.9 14.6L315.6 14.3L317.5 14.6L318.2 14.3L319.9 14.5L319.1 13.5L320.5 13.0L329.5 13.7L330.4 14.4L333.0 15.2L337.0 15.0L339.0 15.1L339.8 15.6L339.7 16.4L340.9 16.7L342.3 16.5L344.1 16.4L345.9 16.6L347.8 16.5L349.6 17.5L350.8 17.1L350.0 16.4L350.5 16.0L353.6 16.3L355.7 16.2L358.6 16.7L360 17.2L360 21.5L360.0 21.5L358.7 21.9L357.4 21.8L358.3 22.4L358.9 23.3L359.4 23.6L359.5 24.0L359.2 24.3L357.4 24.1L354.6 24.9L353.7 25.0L352.2 25.8L350.7 26.4L350.3 26.9L348.9 26.2L346.3 27.0L345.8 26.6L344.9 27.1L343.5 26.9L343.2 27.6L342.0 28.7L342.1 29.1L343.2 29.3L343.1 30.9L342.1 30.9L341.7 31.8L342.1 32.3L340.4 32.8L340.0 34.1L338.5 34.3L338.2 35.4L336.8 36.4L336.4 35.7L336.0 34.1L335.4 31.7L335.9 30.2L336.8 29.6L336.8 29.1L338.4 28.9L340.2 27.5L341.9 26.4L343.7 25.6L344.5 24.1L343.3 24.1L342.7 25.0L340.1 26.2L339.3 24.9L336.7 25.2L334.2 27.0L335.0 27.7L332.8 28.0L331.3 28.1L331.3 27.3L329.8 27.2L328.5 27.7L325.5 27.5L322.2 27.8L319.0 29.9L315.1 32.4L316.7 32.6L317.2 33.2L318.2 33.5L318.8 32.9L319.9 33.0L321.3 34.2L321.4 35.1L320.6 36.2L320.5 37.5L320.1 39.2L318.6 40.7L318.2 41.5L316.9 42.7L315.5 43.9L314.9 44.6L313.5 45.2L312.9 45.2L312.3 44.7L310.9 45.5L310.8 45.8L310.4 45.8L310.0 46.1L309.7 46.5L309.7 47.3L309.2 47.5L309.0 47.7L308.6 48.0L308.0 48.2L307.5 48.5L307.5 48.9L307.4 49.1L307.8 49.2L308.3 49.7L309.2 51.0L309.5 51.7L309.5 52.9L309.1 53.5L308.2 53.7L307.4 54.1L306.5 54.2L306.4 53.6L306.6 52.8L306.1 51.7L306.9 51.5L306.2 50.6L305.7 50.4L305.6 50.6L305.3 50.7L305.2 50.5L305.0 50.4L304.7 50.2L305.0 49.8L305.2 49.6L305.1 49.4L305.4 48.9L305.3 48.7L304.7 48.6L304.3 48.3L302.9 48.6L302.1 49.1L301.1 49.4L301.6 48.9L301.4 48.5L302.2 47.8L301.6 47.2L300.8 47.6L299.6 48.3L299.0 49.0L298.0 49.1L297.5 49.6L298.1 50.3L298.9 50.5L298.9 50.9L299.7 51.3L300.8 50.5L301.7 50.9L302.4 50.9L302.5 51.5L301.1 51.8L300.6 52.4L299.7 52.9L299.2 53.7L300.2 54.3L300.6 55.3L301.2 56.3L301.9 57.1L301.9 57.9L301.3 58.2L301.5 58.8L302.1 59.1L301.9 60.0L301.7 60.8L301.1 60.9L300.4 62.1L299.6 63.5L298.7 64.8L297.3 65.8L295.9 66.7L294.8 66.8L294.2 67.3L293.8 66.9L293.2 67.4L291.8 68.0L290.8 68.1L290.4 69.3L289.9 69.3L289.6 68.6L289.9 68.1L288.5 67.8L288.1 68.0L286.7 68.9L285.9 69.9L285.7 70.7L286.4 71.8L287.4 73.2L288.3 73.8L288.9 74.7L289.3 76.7L289.2 78.6L288.4 79.3L287.2 80.0L286.4 80.9L285.2 81.9L284.8 81.2L285.1 80.4L284.3 79.8L283.5 79.7L283.1 79.1L282.6 78.0L281.7 77.5L280.8 77.5L281.0 76.7L280.1 76.7L280.0 77.9L279.5 79.5L279.2 80.4L279.2 81.2L279.9 81.2L280.3 82.2L280.5 83.1L281.0 83.7L281.6 83.8L282.1 84.4L282.4 84.5L283.0 85.2L283.4 85.9L283.4 86.6L283.3 87.1L283.4 87.4L283.5 88.1L283.9 88.4L284.2 89.3L284.2 89.7L283.5 89.8L282.6 89.0L281.4 88.1L281.3 87.6L280.7 86.9L280.6 86.0L280.2 85.4L280.3 84.6L280.1 84.1L279.7 83.7L279.5 83.2L279.0 82.6L278.5 82.1L278.3 82.7L278.2 82.1L278.3 81.5L278.6 80.4L278.5 79.6L278.8 78.8L278.4 78.2L278.5 77.0L278.1 76.5L277.8 75.2L277.6 73.8L277.2 72.9L276.5 73.5L275.4 74.2L274.8 74.1L274.2 73.9L274.5 72.6L274.3 71.6L273.5 70.3L273.7 69.9L273.1 69.8L272.4 68.9L272.1 68.4L272.0 67.8L271.8 67.3L271.4 66.7L270.5 66.6L270.6 67.1L270.3 67.7L269.8 67.5L269.7 67.7L269.4 67.5L269.0 67.4L268.9 67.8L268.2 67.8L267.0 68.0L267.0 68.8L266.5 69.5L265.1 70.2L263.9 71.5L263.2 72.1L262.2 72.8L262.2 73.3L261.7 73.6L260.8 74.0L260.3 74.0L260.0 74.9L260.2 76.2L260.3 77.1L259.9 78.2L259.9 80.0L259.3 80.0L258.9 80.8L259.2 81.2L258.3 81.5L257.9 82.2L257.5 82.5L256.6 81.5L256.1 80.0L255.7 79.0L255.4 78.4L254.9 77.4L254.6 76.1L254.4 75.4L253.5 73.9L253.1 71.9L252.8 70.5L252.8 69.2L252.6 68.2L251.2 68.8L250.5 68.7L249.2 67.4L249.6 67.0L249.3 66.6L248.2 65.7L247.4 65.4L247.1 64.6L246.4 63.8L244.5 64.0L242.9 64.1L241.5 64.2L239.6 63.9L238.5 63.6L237.4 63.5L237.0 62.2L236.5 62.0L235.7 62.2L234.7 62.7L233.5 62.3L232.5 61.5L231.5 61.2L230.9 60.2L230.1 58.8L229.6 58.9L228.9 58.6L228.6 59.0L228.0 59.0L228.2 59.4L228.1 59.7L228.4 60.5L228.8 61.4L229.3 61.6L229.5 62.0L230.2 62.5L230.2 62.9L230.1 63.3L230.2 63.6L230.5 63.9L230.7 64.3L230.8 64.5L230.7 63.8L231.0 63.2L231.3 63.1L231.6 63.4L231.6 64.1L231.4 64.7L231.6 65.1L231.8 65.0L231.8 65.3L232.6 65.2L233.4 65.2L234.0 65.2L234.7 64.5L235.4 63.8L236.1 63.2L236.4 62.8L236.5 62.9L236.4 63.3L236.3 63.5L236.4 64.4L236.8 65.1L237.4 65.5L238.1 65.6L238.7 65.8L239.2 66.4L239.5 66.8L239.8 66.9L239.8 67.2L239.4 67.8L239.3 68.1L238.9 68.4L238.5 69.2L238.0 69.1L237.8 69.4L237.7 69.9L237.8 70.6L237.7 70.8L237.2 70.8L236.6 71.2L236.5 71.7L236.3 71.9L235.7 71.9L235.3 72.2L235.3 72.6L234.8 72.9L234.2 72.8L233.6 73.2L233.1 73.2L232.4 73.5L232.2 74.0L232.2 74.4L231.2 74.8L229.6 75.3L228.7 76.1L228.2 76.1L227.9 76.1L227.4 76.5L226.7 76.7L225.9 76.8L225.6 76.8L225.4 77.1L225.1 77.2L225.0 77.5L224.5 77.4L224.2 77.6L223.5 77.5L223.2 76.9L223.3 76.3L223.1 76.0L222.9 75.2L222.6 74.8L222.8 74.7L222.7 74.2L222.8 74.0L222.8 73.6L222.6 73.1L222.3 72.8L222.3 72.3L221.8 72.0L221.2 71.1L220.9 70.2L220.2 69.5L219.8 69.3L219.1 68.3L219.0 67.5L219.1 66.9L218.5 65.7L218.0 65.3L217.5 65.1L217.2 64.4L217.2 64.2L216.9 63.6L216.6 63.4L216.2 62.6L215.6 61.7L215.1 61.0L214.6 61.0L214.8 60.4L214.8 60.0L215.0 59.6L214.9 59.5L214.6 59.9L214.4 60.7L214.2 61.3L213.9 61.4L213.6 61.1L213.1 60.6L212.4 59.1L212.3 59.2L212.7 60.3L213.3 61.4L214.1 63.1L214.5 63.6L214.8 64.2L215.7 65.4L215.5 65.6L215.5 66.3L216.7 67.3L216.9 67.5L217.2 68.6L217.0 68.7L217.1 69.8L217.5 71.1L217.9 71.4L218.4 71.8L219.0 73.0L219.3 74.0L219.8 74.5L221.2 75.5L221.7 76.2L222.3 76.8L222.6 77.1L223.1 77.5L223.3 77.8L223.3 78.2L222.7 78.5L223.1 78.8L223.5 79.0L223.7 79.4L224.1 79.9L224.6 79.9L225.6 79.6L226.6 79.5L227.5 79.1L228.0 79.1L228.4 78.9L228.9 78.8L229.3 78.8L229.7 78.7L230.3 78.6L230.7 78.2L231.1 78.2L231.1 78.5L231.0 79.1L231.0 79.7L230.8 80.1L230.6 81.2L230.1 82.4L229.5 83.8L228.6 85.4L227.7 86.6L226.6 88.0L225.6 88.9L224.1 89.9L223.1 90.8L222.0 92.1L221.8 92.6L221.6 92.9L220.9 93.3L220.6 93.7L220.3 93.8L220.1 94.6L219.8 95.0L219.6 95.7L219.2 96.1L218.7 97.4L218.8 98.0L219.4 98.4L219.5 98.7L219.2 99.3L219.3 99.7L219.2 100.2L219.5 100.8L219.9 101.9L220.3 102.1L220.5 102.6L220.4 103.7L220.6 104.6L220.6 106.3L220.8 106.8L220.5 107.6L220.1 108.3L219.5 109.0L218.5 109.4L217.4 109.9L216.3 111.1L215.9 111.3L215.2 112.0L214.8 112.3L214.7 113.0L215.2 113.8L215.4 114.5L215.4 114.8L215.6 114.7L215.5 115.8L215.4 116.3L215.6 116.5L215.5 116.9L215.0 117.3L214.2 117.7L213.0 118.2L212.6 118.6L212.7 119.1L212.9 119.2L212.8 119.7L212.6 120.5L212.5 121.4L212.2 121.9L211.5 122.4L211.3 122.6L210.9 123.1L210.6 123.7L210.1 124.4L208.9 125.5L208.2 126.2L207.5 126.7L206.4 127.1L205.9 127.1L205.8 127.4L205.2 127.3L204.7 127.5L203.6 127.3L203.0 127.4L202.6 127.4L201.5 127.8L200.7 127.9L200.1 128.4L199.6 128.4L199.2 128.0L198.9 128.0L198.4 127.5L198.4 127.6L198.2 127.4L198.3 126.7L197.9 126.0L198.2 125.8L198.2 125.0L197.6 124.0L197.1 123.1L197.1 123.1L196.3 121.7L195.6 120.9L195.2 120.1L195.0 119.1L194.7 118.3L194.4 116.6L194.4 115.3L194.3 114.8L193.9 114.3L193.4 113.4L192.8 112.1L192.6 111.5L191.8 110.4L191.7 109.6L191.6 108.9L191.8 108.0L192.1 107.0L192.2 106.6L192.5 105.6L192.7 105.1L193.3 104.4L193.6 104.0L193.7 103.2L193.7 102.6L193.4 102.2L193.1 101.5L192.9 100.9L192.9 100.7L193.2 100.2L192.9 99.2L192.7 98.5L192.2 97.8L192.3 97.6L192.2 97.3L191.9 96.5L191.1 95.3L190.1 94.3L189.4 93.4L188.8 92.3L188.8 91.9L189.0 91.6L189.3 90.8L189.5 90.0L189.3 89.8L189.6 88.6L189.8 87.8L189.4 87.1L188.9 86.9L188.7 86.4L188.5 86.3L188.5 86.0L187.5 86.3L187.1 86.3L186.7 86.5L185.9 86.5L185.4 85.8L185.0 85.1L184.3 84.4L183.6 84.4L182.7 84.4L181.9 84.5L181.1 84.7L179.5 85.3L178.9 85.7L178.0 86.0L177.1 85.7L176.7 85.7L176.0 85.5L175.4 85.5L174.2 85.7L173.5 86.0L172.5 86.4L172.3 86.4L172.0 86.4L171.0 85.9L170.1 85.1L169.2 84.5L168.6 83.8L168.3 83.7L167.6 83.3L167.1 82.7L166.9 82.3L166.8 81.5L166.3 80.9L165.9 80.5L165.7 80.3L165.4 80.1L165.3 79.7L165.2 79.4L164.9 79.2L164.3 78.8L163.9 78.7L163.7 78.4L163.7 78.3L163.4 78.0L163.3 77.8L163.2 77.0L163.3 76.5L162.9 75.7L162.4 75.3L162.8 75.1L163.3 74.3L163.5 73.8L163.5 73.2L163.7 72.7L163.9 71.7L163.7 70.6L163.6 70.1L163.7 69.5L163.5 69.0L162.9 68.6L163.0 68.1L163.0 67.6L163.4 67.3L163.7 66.8L163.7 66.4L164.0 65.7L164.6 65.0L164.9 64.8L165.2 64.2L165.2 63.6L165.6 62.9L166.2 62.6L166.9 61.5L167.4 61.0L168.3 60.9L169.1 60.2L169.6 59.9L170.4 59.0L170.2 57.7L170.6 56.7L170.7 56.2L171.3 55.5L172.3 55.0L173.1 54.5L173.8 53.4L174.1 52.8L174.8 52.8L175.4 53.2L176.4 53.1L177.4 53.4L177.8 53.4L178.8 52.8L179.9 52.6L180.5 52.2L181.5 51.9L183.2 51.7L184.8 51.6L185.3 51.7L186.3 51.3L187.3 51.3L187.7 51.6L188.4 51.5L189.5 51.1L190.2 51.2L190.2 51.7L191.0 51.3L191.1 51.5L190.6 52.1L190.6 52.6L190.9 52.8L190.8 53.7L190.1 54.3L190.3 54.9L190.9 54.9L191.1 55.4L191.5 55.6L192.7 55.9L193.1 55.8L193.9 56.0L195.2 56.5L195.7 57.5L196.6 57.7L198.0 58.1L199.1 58.6L199.6 58.4L200.1 57.9L199.8 57.1L200.1 56.5L200.9 56.0L201.5 55.9L202.9 56.1L203.2 56.6L203.6 56.6L203.9 56.8L204.9 56.9L205.2 57.2L206.5 57.2L207.5 57.5L208.5 57.8L208.9 58.0L209.7 57.7L210.1 57.3L211.0 57.3L211.7 57.4L212.0 57.9L212.2 57.6L213.0 57.8L213.8 57.9L214.3 57.6L214.6 57.3L214.5 57.2L214.8 56.7L215.0 55.9L215.1 55.6L215.1 55.6L215.5 54.7L216.0 54.0L216.0 54.0L215.9 53.1L216.1 52.7L215.8 52.2L216.2 51.8L215.6 51.9L214.7 51.6L214.0 52.3L212.5 52.4L211.7 51.8L210.6 51.8L210.4 52.2L209.7 52.3L208.7 51.8L207.6 51.8L207.0 50.7L206.3 50.1L206.8 49.3L206.2 48.8L207.3 47.8L208.8 47.7L209.2 46.9L211.1 47.0L212.3 46.4L213.5 46.1L215.2 46.0L216.9 46.8L218.3 47.2L219.5 47.0L220.4 47.1L221.6 46.6L221.7 46.1L221.5 45.4L220.9 45.0L220.3 44.9L220.0 44.5L218.7 43.6L217.5 43.2L216.7 42.6L217.4 42.4L218.2 41.5L217.7 41.1L219.1 40.7L219.1 40.4L218.2 40.6L217.4 40.7L216.8 41.0L215.8 41.1L215.0 41.5L215.0 42.2L215.5 42.4L216.5 42.4L216.3 42.7L215.2 42.9L213.9 43.5L213.3 43.3L213.5 42.8L212.5 42.5L212.6 42.3L213.6 41.9L213.3 41.7L211.7 41.4L211.7 41.0L210.7 41.2L210.4 41.8L209.6 42.5L209.6 42.8L209.1 43.0L208.8 42.9L208.6 44.2L208.0 44.7L207.7 45.5L208.0 46.1L208.1 46.5L209.0 46.8L208.8 47.1L207.6 47.1L207.2 47.5L206.4 48.1L206.0 47.6L206.1 47.3L205.4 47.3L204.9 47.2L203.7 47.5L204.4 48.1L203.9 48.3L203.3 48.3L202.8 47.7L202.6 47.9L202.8 48.6L203.4 49.1L203.0 49.3L203.5 49.8L204.0 50.1L204.0 50.7L203.1 50.4L203.4 51.0L202.8 51.1L203.2 52.0L202.5 52.1L201.7 51.6L201.3 50.7L201.1 50.0L200.7 49.5L200.2 48.9L200.2 48.6L200.0 48.5L200.0 48.3L199.4 47.9L199.3 47.4L199.4 46.7L199.5 46.4L199.4 46.2L199.2 46.1L198.9 45.8L198.5 45.6L197.5 45.2L196.9 44.8L196.0 44.5L195.2 43.7L195.4 43.6L194.9 43.1L194.9 42.8L194.3 42.6L194.0 43.1L193.7 42.7L193.7 42.3L193.7 42.3L193.9 42.2L193.1 42.1L192.3 42.4L192.4 43.0L192.3 43.3L192.6 43.8L193.5 44.4L194.0 45.3L195.1 46.1L195.9 46.1L196.2 46.3L195.9 46.6L196.8 47.0L197.5 47.3L198.4 47.8L198.5 48.0L198.3 48.4L197.7 47.9L196.9 47.7L196.4 48.4L197.2 48.8L197.1 49.4L196.6 49.5L196.1 50.4L195.7 50.5L195.7 50.1L195.9 49.6L196.1 49.3L195.7 48.7L195.4 48.2L195.0 48.0L194.7 47.6L194.1 47.4L193.6 46.9L192.9 46.9L192.1 46.4L191.2 45.7L190.5 45.1L190.2 44.0L189.7 43.9L188.9 43.5L188.4 43.7L187.9 44.2L187.4 44.3L186.5 44.9L184.6 44.6L183.1 44.9L183.0 45.6L183.0 46.2L182.1 46.9L180.8 47.1L180.7 47.5L180.1 48.1L179.7 49.0L180.1 49.6L179.5 50.0L179.3 50.7L178.6 51.0L177.9 51.8L176.6 51.8L175.6 51.8L175.0 52.2L174.6 52.6L174.1 52.5L173.8 52.1L173.5 51.5L172.5 51.3L172.1 51.6L171.6 51.5L171.1 51.6L171.3 50.7L171.2 50.1L170.7 50.0L170.5 49.6L170.6 48.9L171.0 48.5L171.0 48.0L171.2 47.4L171.2 46.9L171.0 46.6L171.0 46.2L171.0 45.4L170.6 45.0L172.0 44.2L173.2 44.4L174.6 44.4L175.7 44.6L176.5 44.5L178.1 44.5L178.6 43.9L178.8 41.8L177.8 40.6L177.0 40.1L175.5 39.7L175.4 38.9L176.7 38.7L178.4 39.0L178.1 37.7L179.0 38.2L181.3 37.4L181.6 36.5L182.5 36.3L183.3 36.1L183.8 35.8L184.7 34.2L186.1 33.7L186.9 33.8L187.1 33.5L187.9 33.5L188.1 33.7L188.8 33.2L188.6 32.8L188.5 32.2L188.1 31.6L188.1 30.5L188.3 30.2L188.5 29.9L189.4 29.8L189.8 29.5L190.6 29.2L190.5 29.8L190.3 30.1L190.4 30.4L190.9 30.6L190.7 31.0L190.4 30.9L189.7 31.6L189.9 32.2L189.9 32.6L191.0 32.8L190.9 33.2L192.0 33.0L192.5 32.7L193.6 33.1L194.1 33.5L194.8 33.2L196.4 32.7L197.6 32.3L198.6 32.5L198.7 32.7L199.7 32.8L199.9 32.3L201.3 31.9L201.1 31.0L201.1 30.2L201.6 29.6L202.5 29.2L203.3 30.0L204.1 30.0L204.3 29.1L204.4 28.5L204.1 28.7L203.4 28.3L203.3 27.7L204.6 27.4L205.9 27.2L206.9 27.4L208.0 27.3L209.1 26.8L208.1 26.2L206.3 26.3L204.5 26.7L202.9 27.0L202.3 26.4L201.3 26.0L201.5 25.0L201.1 24.0L201.5 23.4L202.4 22.7L204.7 21.5L205.4 21.3L205.3 20.9L203.9 20.3L202.2 20.7L201.2 21.4L201.4 22.1L199.8 22.9L197.8 23.8L197.1 25.3L197.8 26.1L198.8 26.7L197.9 27.9L196.8 28.2L196.4 30.0L195.9 31.0L194.7 30.9L194.1 31.7L192.9 31.8L192.6 30.7L191.8 29.5L191.0 28.0L190.4 27.4L188.4 28.6L187.0 28.8L185.7 28.3L185.3 27.1L185.0 24.7L185.9 24.0L188.6 23.1L190.5 22.0L192.4 20.5L194.8 18.4L196.4 17.6L199.2 16.3L201.4 15.8L203.0 15.9L204.5 15.0L206.4 15.0L208.2 14.8L211.3 15.6L210.0 15.9L211.1 16.5L212.1 16.2L213.8 16.8L216.5 17.1L220.3 18.3L221.1 18.8L221.1 19.5L220.0 20.1L218.4 20.4L213.9 19.5L213.2 19.7L214.8 20.5L214.9 22.1L216.2 22.4L217.0 22.7L217.1 22.1L216.5 21.7L217.2 21.3L219.6 21.9L220.4 21.7L219.8 20.9L222.1 19.8L223.0 19.9L223.9 20.3L224.5 19.5L223.7 18.9L224.2 18.3L223.5 17.6L226.3 17.9L226.8 18.5L225.6 18.7L225.6 19.3L226.3 19.6L227.9 19.4L228.1 18.7L230.2 18.2L233.7 17.3L234.5 17.3L233.5 18.0L234.7 18.1L235.4 17.7L237.3 17.7L238.8 17.3L239.9 17.9L241.1 17.2L240.0 16.6L240.6 16.2L243.5 16.6L244.9 16.9L248.5 18.1L249.2 17.6L248.2 17.0L248.1 16.8L246.9 16.7L247.3 16.1L246.7 15.3L246.7 15.0L248.5 14.0L249.2 13.0L249.9 12.8L252.6 13.1L252.8 13.7L251.8 14.6L252.5 14.9L252.8 15.7L252.6 17.1L253.7 17.8L253.2 18.5L251.3 20.0L252.4 20.2L252.8 19.8L253.9 19.5L254.2 19.0L255.1 18.5L254.5 17.9L254.9 17.2L253.8 17.1L253.6 16.5L254.4 15.4L253.1 14.5L254.9 13.8L254.7 13.0L255.2 13.0L255.7 13.6L255.3 14.6L256.4 14.8L255.9 14.1L257.6 13.6L259.7 13.6L261.5 14.2L260.6 13.3L260.5 12.2L262.3 11.9L264.7 12.0L266.8 11.9L266.0 11.3L267.2 10.6L268.3 10.6L270.3 10.0L272.9 9.9L273.2 9.6L275.9 9.5L276.7 9.7L278.9 9.2L280.8 9.2L281.0 8.7L282.0 8.3L284.4 7.8L286.1 8.2L284.7 8.4L287.0 8.6ZM229.1 46.8L229.6 47.6L230.1 47.7L230.4 47.9L229.6 48.0L229.4 48.9L229.2 49.2L228.9 49.5L228.9 50.0L229.2 50.8L230.1 51.0L230.8 51.6L232.3 51.7L233.8 51.5L233.9 51.2L233.7 50.5L233.9 49.3L233.1 49.0L233.4 48.2L232.7 48.2L232.9 47.3L233.9 47.5L234.7 47.2L234.0 46.6L233.7 45.9L232.9 46.2L232.8 47.0L232.5 46.3L232.4 46.0L232.7 45.6L232.5 45.2L231.3 44.9L230.9 43.9L230.3 43.6L230.3 43.3L231.3 43.4L231.3 42.6L232.2 42.4L233.0 42.6L233.2 41.5L233.0 40.9L232.0 40.9L231.2 40.7L230.0 41.1L229.1 41.4L228.6 42.0L227.7 42.2L226.7 43.3L227.6 44.3L227.5 45.0L228.6 46.3L229.1 46.8ZM86.2 8.0L85.7 8.0L83.8 8.0L83.6 7.7L85.6 7.7L86.3 7.9L86.2 8.0ZM69.8 7.8L67.9 8.1L66.5 7.8L67.3 7.4L68.7 7.3L70.1 7.5L69.8 7.8ZM204.7 7.7L202.5 8.1L200.7 7.8L201.4 7.6L200.8 7.2L202.9 7.0L203.3 7.4L204.7 7.7ZM70.3 6.9L69.1 7.1L67.5 7.1L67.5 6.9L68.5 6.6L69.0 6.6L70.3 6.9ZM84.2 7.4L82.7 7.7L81.9 7.4L81.4 7.0L81.4 6.6L82.7 6.6L83.2 6.7L84.4 7.1L84.2 7.4ZM79.9 7.2L80.3 7.6L78.7 7.5L77.1 7.1L74.8 7.1L75.8 6.8L74.6 6.5L74.5 6.1L76.5 6.3L79.2 6.6L79.9 7.2ZM285.1 7.2L279.4 7.6L281.3 6.2L282.1 6.1L282.8 6.1L285.4 6.7L285.1 7.2ZM198.3 5.7L201.5 6.5L199.0 6.9L198.5 7.7L197.6 7.9L197.1 8.8L195.9 8.8L193.8 8.2L194.7 7.8L193.2 7.5L191.2 6.6L190.4 5.7L193.2 5.3L193.7 5.7L195.1 5.7L195.5 5.3L197.0 5.3L198.3 5.7ZM205.4 4.9L207.4 5.3L205.9 5.9L203.0 6.0L200.1 5.8L199.9 5.5L198.5 5.5L197.4 5.0L200.5 4.7L201.9 5.0L202.9 4.7L205.4 4.9ZM231.1 4.8L229.8 4.9L228.9 5.0L228.8 5.2L227.6 5.3L226.5 5.1L227.1 4.8L224.8 4.7L226.8 4.5L228.3 4.5L228.5 4.8L229.1 4.5L230.0 4.4L231.5 4.6L231.1 4.8ZM279.9 6.6L277.8 6.7L275.0 6.4L273.3 6.0L272.5 5.2L271.2 5.0L273.8 4.3L275.9 4.0L277.9 4.6L280.2 5.6L279.9 6.6ZM93.0 5.7L94.2 6.1L92.8 6.4L91.0 7.2L89.2 7.3L87.1 7.1L86.0 6.7L86.1 6.3L86.9 6.0L85.0 6.0L83.9 5.7L83.3 5.2L84.0 4.7L84.7 4.4L85.7 4.3L85.3 4.1L87.6 4.0L88.9 4.6L90.5 4.8L92.2 5.0L93.0 5.7ZM111.5 2.0L114.2 2.1L116.3 2.2L118.2 2.5L118.1 2.8L115.7 3.3L113.2 3.5L112.3 3.7L114.5 3.7L112.2 4.4L110.5 4.7L108.8 5.6L106.8 5.7L106.1 6.0L103.1 6.1L104.5 6.2L103.8 6.4L104.6 6.9L103.7 7.3L102.1 7.6L101.6 8.0L100.2 8.3L100.4 8.6L102.1 8.5L102.1 8.8L99.4 9.5L96.8 9.2L93.9 9.3L92.4 9.2L90.5 9.1L90.4 8.6L92.2 8.4L91.7 7.6L92.3 7.5L95.0 8.0L93.7 7.3L92.0 7.1L92.8 6.7L94.6 6.4L94.9 6.1L93.5 5.6L93.1 5.1L95.8 5.1L96.6 5.3L98.2 4.9L95.9 4.7L92.4 4.8L90.6 4.4L89.8 4.0L88.6 3.7L88.4 3.3L89.9 3.1L91.1 3.1L93.0 2.9L94.5 2.5L95.7 2.6L96.8 2.9L97.6 2.3L98.9 2.1L100.7 2.0L103.8 2.0L104.3 2.1L107.2 1.9L109.3 2.0L111.5 2.0ZM152.9 1.6L159.2 2.4L157.3 2.8L153.5 2.9L148.1 3.0L148.6 3.2L152.1 3.1L155.2 3.4L157.1 3.1L157.9 3.5L156.8 4.1L159.4 3.7L164.2 3.3L167.2 3.5L167.8 4.0L163.7 4.7L163.2 5.0L160.0 5.2L162.3 5.2L161.1 6.0L160.3 6.7L160.3 7.9L161.5 8.6L160.0 8.6L158.3 9.0L160.2 9.5L160.4 10.4L159.3 10.5L160.6 11.5L158.4 11.5L159.6 12.0L159.2 12.4L157.8 12.5L156.4 12.5L157.7 13.3L157.7 13.7L155.7 13.3L155.2 13.6L156.6 13.8L157.9 14.5L158.2 15.4L156.5 15.6L155.7 15.2L154.5 14.5L154.8 15.3L153.6 15.8L156.3 15.9L157.7 15.9L155.0 16.9L152.3 17.7L149.3 18.1L148.2 18.1L147.2 18.5L145.8 19.6L143.6 20.4L143.0 20.4L141.6 20.7L140.2 20.9L139.3 21.6L139.3 22.4L138.8 23.1L137.2 23.9L137.6 24.7L137.1 25.6L136.6 26.7L135.2 26.7L133.7 25.9L131.7 25.9L130.8 25.3L130.1 24.2L128.4 22.9L127.9 22.2L127.7 21.2L126.3 20.3L126.7 19.5L126.0 19.1L127.0 17.8L128.5 17.4L128.9 17.0L129.1 16.1L128.0 16.5L127.4 16.7L126.5 16.8L125.3 16.5L125.2 15.8L125.6 15.2L126.6 15.2L128.6 15.5L126.9 14.8L126.0 14.4L125 14.6L124.2 14.3L125.3 13.3L124.7 12.9L123.9 12.2L122.7 11.0L121.4 10.6L121.4 10.2L118.7 9.5L116.6 9.5L113.9 9.5L111.5 9.6L110.3 9.2L108.6 8.6L111.2 8.2L113.2 8.2L109.0 7.9L106.7 7.5L106.8 7.0L110.6 6.5L114.3 6.0L114.7 5.6L112.0 5.2L112.8 4.8L116.3 4.1L117.8 3.9L117.3 3.5L119.7 3.2L122.8 3.0L125.9 3.0L127.0 3.3L129.6 2.7L132.0 3.1L133.4 3.2L135.5 3.6L133.1 3.0L133.2 2.5L136.6 1.9L140.1 1.9L141.4 1.6L144.9 1.5L152.9 1.6Z";
const CENT={US:[39,-98],CA:[56,-106],MX:[23,-102],BR:[-10,-55],AR:[-34,-64],CL:[-30,-71],CO:[4,-73],PE:[-10,-76],GB:[54,-2],IE:[53,-8],FR:[46,2],DE:[51,10],NL:[52,5],BE:[50,4],LU:[49.8,6],CH:[47,8],AT:[47,14],IT:[42,13],ES:[40,-4],PT:[39,-8],SE:[62,15],NO:[62,10],FI:[64,26],DK:[56,10],PL:[52,19],CZ:[49.8,15],SK:[48.7,19],HU:[47,20],RO:[46,25],BG:[43,25],GR:[39,22],UA:[49,32],RU:[61,100],TR:[39,35],IL:[31,35],AE:[24,54],SA:[24,45],QA:[25,51],IN:[22,79],PK:[30,70],BD:[24,90],LK:[7,81],CN:[35,105],HK:[22.3,114],TW:[24,121],JP:[36,138],KR:[37,128],SG:[1.3,104],MY:[4,102],TH:[15,101],VN:[16,106],ID:[-2,118],PH:[13,122],AU:[-25,134],NZ:[-42,172],ZA:[-29,24],NG:[10,8],EG:[27,30],KE:[0,38],MA:[32,-6],IS:[65,-18],EE:[59,26],LV:[57,25],LT:[55,24],HR:[45,16],RS:[44,21],SI:[46,15]};
const gtip=el("div","tip");document.body.appendChild(gtip);
const moveTip=e=>{gtip.style.left=(e.clientX+12)+"px";gtip.style.top=(e.clientY+14)+"px";};
const showTip=(e,txt)=>{gtip.textContent=txt;gtip.classList.add("on");moveTip(e);};
const hideTip=()=>gtip.classList.remove("on");
const hoverable=(node,txt)=>{node.addEventListener("mouseenter",e=>showTip(e,txt));node.addEventListener("mousemove",moveTip);node.addEventListener("mouseleave",hideTip);};
function geomap(dns){
  const cs=(dns.countries||[]).filter(c=>CENT[c.cc]);
  if(!cs.length)return null;
  const NS="http://www.w3.org/2000/svg";
  const mk=(n,a)=>{const e=document.createElementNS(NS,n);for(const k in a)e.setAttribute(k,a[k]);return e;};
  const wrap=el("div","geowrap");
  const svg=mk("svg",{viewBox:"0 0 360 150",class:"geomap"});
  svg.appendChild(mk("path",{d:LAND,class:"land"}));
  const px=lon=>lon+180, py=lat=>(85-lat)*150/140;
  for(let lon=-150;lon<=150;lon+=30)svg.appendChild(mk("line",{x1:px(lon),y1:0,x2:px(lon),y2:150,class:"grat"}));
  for(let lat=-45;lat<=75;lat+=30)svg.appendChild(mk("line",{x1:0,y1:py(lat),x2:360,y2:py(lat),class:"grat"}));
  const hc=CENT[homeCC]||[39,-98];const hx=px(hc[1]),hy=py(hc[0]);
  const max=Math.max(...cs.map(c=>c.count));
  cs.forEach(c=>{
    const ll=CENT[c.cc],x=px(ll[1]),y=py(ll[0]);
    const d=Math.hypot(x-hx,y-hy),mx=(hx+x)/2,my=(hy+y)/2-d*0.28;
    const arc=mk("path",{d:`M${hx} ${hy} Q${mx} ${my} ${x} ${y}`,class:"arc"});
    arc.style.strokeWidth=(0.6+c.count/max*1.6);svg.appendChild(arc);
    const dot=mk("circle",{cx:x,cy:y,r:1.3+c.count/max*2.8,class:"dot"});
    const sites=(c.domains||[]).slice(0,3).map(d=>d.domain).join(", ");
    hoverable(dot,ccName(c.cc)+" \u00b7 "+c.count+" lookup"+(c.count>1?"s":"")+(sites?" \u00b7 "+sites:""));
    svg.appendChild(dot);
    svg.appendChild(Object.assign(mk("text",{x:x+2.4,y:y+1,class:"clab"}),{textContent:c.cc}));
  });
  svg.appendChild(mk("circle",{cx:hx,cy:hy,r:3,class:"pulse"}));
  const home=mk("circle",{cx:hx,cy:hy,r:2,class:"home"});hoverable(home,"Home \u00b7 "+homeCC);svg.appendChild(home);
  wrap.appendChild(svg);
  return wrap;
}
function icon(name){const ns="http://www.w3.org/2000/svg",svg=document.createElementNS(ns,"svg"),use=document.createElementNS(ns,"use");svg.setAttribute("viewBox","0 0 24 24");svg.setAttribute("aria-hidden","true");use.setAttribute("href","#i-"+name);svg.append(use);return svg;}

for(const b of document.querySelectorAll('.tabs button')){
  b.onclick=()=>{curTab=b.dataset.tab;for(const x of document.querySelectorAll('.tabs button'))x.setAttribute('aria-selected',String(x===b));
    for(const id of ['overview','devices','topology','traffic','threats','drill','history'])document.getElementById(id).hidden=(id!==curTab);
    paint(lastState,true);};
}

const CC_NAME={US:"United States",GB:"United Kingdom",IE:"Ireland",DE:"Germany",FR:"France",NL:"Netherlands",SE:"Sweden",NO:"Norway",FI:"Finland",DK:"Denmark",ES:"Spain",IT:"Italy",PT:"Portugal",CH:"Switzerland",AT:"Austria",BE:"Belgium",PL:"Poland",CZ:"Czechia",RO:"Romania",GR:"Greece",RU:"Russia",UA:"Ukraine",TR:"Turkey",IL:"Israel",AE:"United Arab Emirates",SA:"Saudi Arabia",IN:"India",PK:"Pakistan",BD:"Bangladesh",CN:"China",HK:"Hong Kong",TW:"Taiwan",JP:"Japan",KR:"South Korea",SG:"Singapore",MY:"Malaysia",TH:"Thailand",VN:"Vietnam",ID:"Indonesia",PH:"Philippines",AU:"Australia",NZ:"New Zealand",CA:"Canada",MX:"Mexico",BR:"Brazil",AR:"Argentina",CL:"Chile",CO:"Colombia",PE:"Peru",ZA:"South Africa",NG:"Nigeria",EG:"Egypt",KE:"Kenya"};
function ccName(cc){return (cc&&CC_NAME[cc.toUpperCase()])||cc||"Unknown";}
function flagEmoji(cc){return (cc&&cc.length===2)?cc.toUpperCase().replace(/./g,c=>String.fromCodePoint(0x1F1E6+c.charCodeAt(0)-65)):"\u{1F310}";}

(function(){
  const PAGE=100;
  const h=document.getElementById("history");
  const box=el("input","search");box.type="search";box.placeholder="Search a domain or IP — blank shows the latest";box.setAttribute("aria-label","Search DNS history");
  const note=el("div","sub");note.style.margin=".2rem 0 .7rem";note.textContent="Every DNS lookup picket has seen, newest first. Blocked ones are struck through.";
  const out=el("div","feed");
  const more=el("button","tinybtn");more.type="button";more.textContent="Load more";more.style.margin="12px 0";more.hidden=true;
  h.append(box,note,out,more);
  let t,off=0,loading=false;
  function line(l){const row=el("div",l.blocked?"blocked":"");const when=new Date(l.ts*1000).toLocaleString([], {month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"});row.append(el("span","ip",l.client),el("span","d",l.domain),l.blocked?el("span","blk","blocked"):el("span",null,when));return row;}
  async function load(reset){
    if(loading)return;loading=true;
    if(reset){off=0;out.textContent="";more.hidden=true;}
    more.disabled=true;
    try{
      const q=encodeURIComponent(box.value.trim());
      const rows=await (await fetch("/history?limit="+PAGE+"&offset="+off+"&q="+q,{headers:{"X-Picket-Key":key}})).json();
      if(reset&&!rows.length){out.append(el("div","sub","No matching lookups in the log yet."));more.hidden=true;return;}
      rows.forEach(l=>out.append(line(l)));
      off+=rows.length;
      more.hidden=rows.length<PAGE;
    }catch(e){if(reset)out.textContent="";out.append(el("div","sub","Could not read the log."));more.hidden=true;}
    finally{loading=false;more.disabled=false;}
  }
  box.addEventListener("input",()=>{clearTimeout(t);t=setTimeout(()=>load(true),300);});
  more.addEventListener("click",()=>load(false));
  document.querySelector('.tabs button[data-tab="history"]').addEventListener("click",()=>load(true),{once:true});
})();
function pane(v){
  const says=[v.name,v.kind,v.vendor,v.count>1?"x"+v.count:"",v.ip,v.ports&&v.ports.length?"ports "+v.ports.join(", "):"",v.level?words[v.level]:""].filter(Boolean).join(" · ");
  const p=el("div","pane "+(v.level||"")+(v.new?" new":""));p.setAttribute("aria-label",says);p.append(icon(iconOf(v.kind)));return p;
}

function house(devices){
  const wrap=el("div","street");
  const h=el("section","house");
  h.append((()=>{const r=el("div","roof");r.append(el("h2",null,"Your network"),el("p",null,devices.length+(devices.length===1?" device":" devices")));return r;})());
  const wall=el("div","wall");
  if(!devices.length){wall.append(el("p",null,"No devices listed yet."));}
  floors.forEach(f=>{
    const here=devices.filter(d=>floorOf(d.kind)===f).sort((a,b)=>(rank[b.level]??-1)-(rank[a.level]??-1)||a.ip.localeCompare(b.ip,undefined,{numeric:true}));
    if(here.length){const fl=el("div","floor");fl.append(el("h3",null,f[0]));const ps=el("div","panes");here.slice(0,14).forEach(d=>ps.append(pane(d)));if(here.length>14){const m=el("span","morechip");m.textContent="+"+(here.length-14);ps.append(m);}fl.append(ps);wall.append(fl);}
  });
  h.append(wall);wrap.append(h);return wrap;
}

function header(s){
  const worst=s.findings.reduce((w,f)=>Math.max(w,rank[f.level]??0),-1);
  const level=["look","fix","act"][worst]||"";document.body.dataset.state=level;
  document.getElementById("pill").textContent=level?words[level]:"All quiet";
  const act=s.findings.filter(f=>f.level==="act").length;
  const t=document.getElementById("title"),sub=document.getElementById("sub");
  if(!s.findings.length){t.textContent="All quiet at home";sub.textContent=s.devices.length+" devices on your network, "+(s.dns?s.dns.total:0)+" lookups seen.";}
  else if(act){t.textContent=act+(act===1?" thing needs you now":" things need you now");sub.textContent="See the Threats tab.";}
  else{t.textContent=s.findings.length+(s.findings.length===1?" thing to look at":" things to look at");sub.textContent="See the Threats tab.";}
  document.getElementById("n-dev").textContent=s.devices.length?" "+s.devices.length:"";
  document.getElementById("n-dns").textContent=(s.dns&&s.dns.total)?" "+s.dns.total:"";
  const np=(s.pending||[]).length,openc=(s.incidents||[]).filter(i=>i.status!=="resolved").length;
  document.getElementById("n-thr").textContent=np?" "+np:(openc?" "+openc:"");
  const auto=s.autonomy||"suggest";
  for(const b of document.querySelectorAll("#dial button"))b.classList.toggle("on",b.dataset.mode===auto);
}

const numCache={};
function countUp(node,to,key){
  const from=numCache[key];numCache[key]=to;
  if(from==null||from===to||Math.abs(to-from)>100000){node.textContent=to;return;}
  const start=performance.now(),dur=600;
  function step(t){const k=Math.min(1,(t-start)/dur);const v=Math.round(from+(to-from)*(1-Math.pow(1-k,3)));node.textContent=v;if(k<1)requestAnimationFrame(step);}
  requestAnimationFrame(step);
}
function overview(s){
  const o=document.getElementById("overview");o.textContent="";
  o.append(house(s.devices));
  const act=s.findings.filter(f=>f.level==="act").length,fix=s.findings.filter(f=>f.level==="fix").length;
  const tiles=el("div","tiles");const tile=(cls,n,label)=>{const d=el("div","tile "+cls);const b=el("b");d.append(b,el("span",null,label));countUp(b,n,label);return d;};
  tiles.append(tile("",s.devices.length,"devices"),tile("",s.dns?s.dns.total:0,"DNS lookups"),tile(act?"act":"",act,"need you now"),tile(fix?"fix":"",fix,"to fix"));
  o.append(tiles);
  const fresh=(s.devices||[]).filter(d=>d.new);
  if(fresh.length){const nd=el("div","newdevs");nd.append(icon("newdev"),el("b",null,fresh.length+(fresh.length===1?" new device":" new devices")),el("span","nn",fresh.slice(0,6).map(d=>d.name||d.vendor||d.ip).join(", ")));o.append(nd);}
  const traps=el("div","traps");(s.traps||[]).forEach(p=>{const x=el("span","trap");x.append(el("i"),document.createTextNode("decoy on port "+p));traps.append(x);});
  if((s.traps||[]).length){const w=el("span","trap");w.append(document.createTextNode("watching since "+ago(s.since)));traps.append(w);}
  o.append(traps);
}

function contCtl(ip,cut){
  const b=el("button","tinybtn"+(cut?" on":""));b.type="button";b.textContent=cut?"Release":"Contain";
  b.title=cut?("Restore "+ip+" to the network"):("Cut "+ip+" off the network");
  b.addEventListener("click",async()=>{
    if(!cut&&!confirm("Cut "+ip+" off the internet?\nIt stays cut until you release it or its lease ends. Release restores it at once."))return;
    b.disabled=true;await post((cut?"/release?ip=":"/contain?ip=")+encodeURIComponent(ip));tick();
  });
  return b;
}
function devices(s){
  const d=document.getElementById("devices");d.textContent="";
  if(!s.devices.length){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No devices yet. "}),document.createTextNode("Set scan_cidr so picket lists your network, or this host can't scan (macOS blocks it)."));d.append(e);return;}
  const conSet=new Set((s.contained||[]).map(c=>c.ip));
  const sorted=[...s.devices].sort((a,b)=>(rank[b.level]??-1)-(rank[a.level]??-1)||a.ip.localeCompare(b.ip,undefined,{numeric:true}));
  const PER=15,pages=Math.max(1,Math.ceil(sorted.length/PER));
  devPage=Math.min(Math.max(0,devPage),pages-1);
  const list=el("div","devlist");
  sorted.slice(devPage*PER,devPage*PER+PER).forEach(v=>{
    const row=el("div","dev");row.append(pane(v));
    const mid=el("div");mid.append(Object.assign(el("b"),{textContent:(v.name||v.vendor||v.kind)+(v.count>1?" x"+v.count:"")}));
    const sub1=[v.name?v.kind:"",v.vendor,v.count>1?v.count+" devices":v.ip,v.ports&&v.ports.length?"ports "+v.ports.join(", "):"",v.lookups?v.lookups+" lookups":""].filter(Boolean).join("  ·  ");
    mid.append(el("div","sub",sub1));
    if(v.top&&v.top.length)mid.append(el("div","sub","reaches "+v.top.map(x=>x.domain).slice(0,4).join(", ")));
    mid.style.cursor="pointer";mid.addEventListener("click",()=>openDevice(v.ip));
    row.append(mid);
    const cut=conSet.has(v.ip);
    if(cut)row.append(el("span","chip contained","cut off"));
    row.append(v.level?el("span","flag "+v.level,words[v.level]):v.new?el("span","flag look","New"):el("span","sub",ago(v.last)));
    if(s.contain_on&&v.count===1)row.append(contCtl(v.ip,cut));
    list.append(row);
  });
  d.append(list);
  if(pages>1){
    const pg=el("div","pager");
    const prev=el("button","pgbtn");prev.type="button";prev.textContent="\u2039 Prev";prev.disabled=devPage===0;prev.addEventListener("click",()=>{devPage--;devices(lastState);});
    const lab=el("span","pglabel");lab.textContent="Page "+(devPage+1)+" of "+pages+"  \u00b7  "+sorted.length+" devices";
    const next=el("button","pgbtn");next.type="button";next.textContent="Next \u203a";next.disabled=devPage>=pages-1;next.addEventListener("click",()=>{devPage++;devices(lastState);});
    pg.append(prev,lab,next);d.append(pg);
  }
}

function traffic(s){
  const t=document.getElementById("traffic");t.textContent="";
  const dns=s.dns||{total:0,blocked:0,top:[],recent:[]};
  if(!dns.total){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No DNS yet. "}),document.createTextNode("Turn on picket's DNS (dns_serve) and point your devices' DNS at this box to see where they reach out."));t.append(e);return;}
  const head=el("div","tiles");const tile=(cls,n,label)=>{const d=el("div","tile "+cls);d.append(Object.assign(el("b"),{textContent:n}),el("span",null,label));return d;};
  head.append(tile("",dns.total,"lookups"),tile(dns.blocked?"act":"",dns.blocked||0,"blocked"));t.append(head);
  {const gm=geomap(dns);if(gm){t.append(el("h3","sec","Where traffic goes"));t.append(gm);}}
  t.append(el("h3","sec","Most-looked-up domains"));
  const max=Math.max(1,...dns.top.map(x=>x.count));
  const beaconDoms=new Set((s.findings||[]).filter(f=>/^Possible beacon:/.test(f.title||"")&&f.domain).map(f=>f.domain));
  dns.top.forEach(x=>{const b=el("div","dombar");const track=el("div","track");const fill=el("div","fill");fill.style.width=(x.count/max*100)+"%";fill.append(el("div","dom",x.domain));track.append(fill);b.append(track,el("div","c",String(x.count)));if(beaconDoms.has(x.domain)){const tg=el("span","btag");tg.append(icon("beacon"),document.createTextNode("beacon"));b.append(tg);}const cb=blockCtl(x.domain);if(cb)b.append(cb);t.append(b);});
  if(dns.countries&&dns.countries.length){
    t.append(el("h3","sec","Destinations by country"));
    t.append(el("div","sub","Tap a country to see which sites your devices reach there."));
    const wrap=el("div");wrap.style.marginTop=".5rem";
    dns.countries.forEach(x=>{
      const bar=el("div","cbar"+(openCC.has(x.cc)?" open":""));
      const head=el("div","chead");
      head.append(el("span","cflag",flagEmoji(x.cc)));
      const name=el("div","cname");name.append(document.createTextNode(ccName(x.cc)));name.append(Object.assign(el("small"),{textContent:x.cc}));
      const cnt=el("div","c",x.count+(x.count===1?" lookup":" lookups"));
      head.append(name,cnt);
      if(blockState.active){
        const blocked=(s.country_blocks||[]).includes(x.cc);
        const cb=el("button","tinybtn"+(blocked?" on":""));cb.type="button";cb.textContent=blocked?"Unblock":"Block";
        cb.title=blocked?("Stop blocking "+ccName(x.cc)):("Block traffic that resolves to "+ccName(x.cc));
        cb.addEventListener("click",async(e)=>{e.stopPropagation();cb.disabled=true;await post("/countryblock?on="+(blocked?0:1)+"&cc="+x.cc);tick();});
        head.append(cb);
      }
      head.append(el("div","cchev","\u25b8"));
      const doms=el("div","cdoms");
      (x.domains||[]).forEach(d=>{const r=el("div");r.append(el("span","cd",d.domain),el("span","c",String(d.count)));doms.append(r);});
      if(!(x.domains||[]).length)doms.append(el("div","sub","No resolved domains recorded."));
      head.addEventListener("click",()=>{if(bar.classList.toggle("open"))openCC.add(x.cc);else openCC.delete(x.cc);});
      bar.append(head,doms);wrap.append(bar);
    });
    t.append(wrap);
  }
  t.append(el("h3","sec","Recent lookups"));
  const feed=el("div","feed");(dns.recent||[]).forEach(l=>{const row=el("div",l.blocked?"blocked":"");row.append(el("span","ip",l.client),el("span","d",l.domain),l.blocked?el("span","blk","blocked"):el("span",null,ago(l.ts)));feed.append(row);});
  t.append(feed);
}

function chip(st){const c=el("span","chip "+st);c.textContent=st;return c;}
const akLabel={dns_block:"Block",egress_cut:"Cut off",quarantine:"Quarantine",notify:"Alert",command:"Run"};
function actionRow(a){
  const r=el("div","logrow "+a.status);r.append(el("span","dot"));
  let txt=(akLabel[a.kind]||a.kind)+" "+a.target+" — "+a.status.replace(/_/g," ");
  if(a.result&&a.status==="failed")txt+=": "+a.result;
  r.append(el("span",null,txt));
  if(a.status==="executed"){const u=el("button","deny");u.type="button";u.textContent="Undo";u.addEventListener("click",async()=>{u.disabled=true;await post("/undo?id="+a.id);tick();});r.append(u);}
  return r;
}
function catOf(t){t=t||"";
  if(/^Possible beacon:/.test(t))return{label:"Beacon",icon:"beacon"};
  if(/reached a new country:/.test(t))return{label:"New country",icon:"globe"};
  if(/rogue DHCP/i.test(t))return{label:"Rogue DHCP",icon:"shield"};
  if(/^New device joined:/.test(t))return{label:"New device",icon:"newdev"};
  if(/camera|security holes/i.test(t))return{label:"Camera",icon:"camera"};
  if(/scanning|probing|decoy/i.test(t))return{label:"Decoy / scan",icon:"shield"};
  if(/impersonating your router|ARP/i.test(t))return{label:"ARP spoof",icon:"shield"};
  if(/tunneling|Unusual domain|watched|flagged threat|reaching/i.test(t))return{label:"Domain",icon:"globe"};
  return{label:"Alert",icon:"shield"};
}
function threats(s){
  const t=document.getElementById("threats");t.textContent="";
  const pending=s.pending||[];
  const incs=(s.incidents||[]).filter(i=>i.status!=="resolved");
  if(!pending.length&&!incs.length){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"All clear. "}),document.createTextNode("No open incidents. The agent is watching and will act under the autonomy you set above."));t.append(e);t.append(watchNote());return;}
  if(pending.length){
    const box=el("div","inbox");
    box.append(Object.assign(el("h2"),{textContent:"Needs your approval ("+pending.length+")"}));
    pending.forEach(a=>{
      const row=el("div","ask");row.append(el("div","why",a.reason));
      const ok=el("button","approve");ok.type="button";ok.textContent="Approve";
      const no=el("button","deny");no.type="button";no.textContent="Dismiss";
      ok.addEventListener("click",async()=>{ok.disabled=no.disabled=true;await post("/approve?id="+a.id);tick();});
      no.addEventListener("click",async()=>{ok.disabled=no.disabled=true;await post("/deny?id="+a.id);tick();});
      row.append(ok,no);box.append(row);
    });
    t.append(box);
  }
  incs.sort((a,b)=>((rank[b.level]??0)-(rank[a.level]??0))||((b.updated||0)-(a.updated||0)));
  const THR_PER=6;
  const tpages=Math.max(1,Math.ceil(incs.length/THR_PER));
  thrPage=Math.min(Math.max(0,thrPage),tpages-1);
  incs.slice(thrPage*THR_PER,thrPage*THR_PER+THR_PER).forEach(i=>{
    const f=(i.findings&&i.findings[0])||{};
    const c=el("div","card "+i.level);
    const head=el("div","chead2");const cat=catOf(i.title);head.append(icon(cat.icon),el("span","cat",cat.label),el("span","lvl",words[i.level]||""),chip(i.status));c.append(head);
    c.append(el("h3",null,i.title));
    if(i.count>1)c.append(el("div","sub","Seen "+i.count+" times"));
    if(f.explain)c.append(el("div","ex",f.explain));
    const ev=el("div","ev");(f.evidence||[]).forEach(e=>ev.append(el("div",null,"• "+e)));c.append(ev);
    if(f.advice)c.append(el("div","advice",f.advice));
    const acts=(i.actions||[]).filter(a=>a.status!=="proposed");
    if(acts.length){const log=el("div","log");acts.forEach(a=>log.append(actionRow(a)));c.append(log);}
    const foot=el("div","cardfoot");
    const ctl=blockCtl(f.domain);if(ctl)foot.append(ctl);
    const res=el("button","deny");res.type="button";res.textContent="Mark resolved";
    res.addEventListener("click",async()=>{res.disabled=true;await post("/resolve?key="+encodeURIComponent(i.key));tick();});
    foot.append(res);c.append(foot);
    t.append(c);
  });
  if(tpages>1){
    const pg=el("div","pager");
    const prev=el("button","pgbtn");prev.type="button";prev.textContent="\u2039 Prev";prev.disabled=thrPage===0;prev.addEventListener("click",()=>{thrPage--;threats(lastState);});
    const lab=el("span","pglabel");lab.textContent="Page "+(thrPage+1)+" of "+tpages+"  \u00b7  "+incs.length+" threats";
    const next=el("button","pgbtn");next.type="button";next.textContent="Next \u203a";next.disabled=thrPage>=tpages-1;next.addEventListener("click",()=>{thrPage++;threats(lastState);});
    pg.append(prev,lab,next);t.append(pg);
  }
  t.append(watchNote());
}
function watchNote(){const w=el("div","note");w.append(Object.assign(el("b"),{textContent:"Picket watches for: "}),document.createTextNode("decoy touches, port scans, risky ports, camera flaws, watched and auto-generated (C2) domains, DNS tunneling, and ARP spoofing."));return w;}

function drill(s){
  const d=document.getElementById("drill");d.textContent="";
  const head=el("div","drillhead");head.append(el("h2",null,"Red-team drill"));
  const btn=el("button","runbtn");btn.type="button";btn.textContent="Run drill";
  btn.addEventListener("click",async()=>{btn.disabled=true;btn.textContent="Running…";await post("/drill");await tick();});
  head.append(btn);d.append(head);
  d.append(el("div","sub","Replays attacker techniques through the detector and scores what the defender catches, mapped to MITRE ATT&CK. Sends no traffic."));
  const ex=s.exercise;
  if(!ex){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No drill run yet. "}),document.createTextNode("Run one to measure your coverage."));d.append(e);return;}
  const pct=ex.total?Math.round(ex.caught*100/ex.total):0;
  const gauge=el("div","gauge");
  const ring=el("div","ring");ring.append(el("span",null,pct+"%"));
  requestAnimationFrame(()=>ring.style.setProperty("--pct",pct));
  const meta=el("div","gmeta");
  meta.append(Object.assign(el("b"),{textContent:ex.caught+" of "+ex.total+" techniques caught"}),el("div","sub",(ex.total-ex.caught)+" slipped past — a real gap to close"),el("div","sub","last run "+ago(ex.ran)));
  gauge.append(ring,meta);d.append(gauge);
  const list=el("div","plays");
  ex.results.forEach(r=>{
    const row=el("div","play "+(r.caught?"hit":"miss"));
    const main=el("div");main.append(el("b",null,r.name),el("span","mitre",r.mitre));
    main.append(el("div","sub",r.desc));
    main.append(el("div","outcome",(r.caught?"Caught — ":"Missed — ")+r.outcome));
    row.append(el("span","pdot"),main,el("span","ptag",r.caught?"caught":"missed"));
    list.append(row);
  });
  d.append(list);
  d.append(el("div","note","Offline and safe: the attacker address is 203.0.113.9 (reserved for documentation) and no packet is sent."));
}
function topology(s){
  const host=document.getElementById("topology");host.textContent="";
  const devs=(s.devices||[]).filter(d=>d.ip);
  if(!devs.length){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No devices to map yet. "}),document.createTextNode("Set scan_cidr so picket can see your network."));host.append(e);return;}
  const nets={};devs.forEach(d=>{const n=d.ip.split(".").slice(0,3).join(".");nets[n]=(nets[n]||0)+1;});
  const net=Object.keys(nets).sort((a,b)=>nets[b]-nets[a])[0];const gw=net+".1";
  const order=["Phone or tablet","Computer","TV or box","Speaker","Camera","Smart home","Printer","Router or Wi-Fi","Device"];
  const fleet=devs.filter(d=>d.ip.startsWith(net+"."));
  const gwIp=(fleet.find(d=>d.name==="_gateway")||fleet.find(d=>d.ip.endsWith(".1"))||{}).ip||gw;
  const meshRe=/^(google|eero|netgear|ubiquiti|linksys|asus|tp-?link)/i;
  const isInfra=d=>d.ip!==gwIp&&(d.kind==="Router or Wi-Fi"||(d.kind==="Device"&&meshRe.test((d.vendor||"").trim())));
  const infra=fleet.filter(isInfra);
  const leaves=fleet.filter(d=>d.ip!==gwIp&&!isInfra(d));
  const groups={};leaves.forEach(d=>{(groups[d.kind]=groups[d.kind]||[]).push(d);});
  const gkeys=Object.keys(groups).sort((a,b)=>(order.indexOf(a)+99)%100-(order.indexOf(b)+99)%100);
  const N=fleet.length,gap=0.14,baseR=190,ringGap=60,minChord=42;
  const wts=gkeys.map(k=>Math.sqrt(groups[k].length)+0.5);
  const wsum=wts.reduce((a,b)=>a+b,0)||1,span=2*Math.PI-gap*gkeys.length;
  const nodes=[],labels=[];
  let acc=-Math.PI/2,maxR=baseR;
  gkeys.forEach((k,gi)=>{
    const items=groups[k],w=Math.max(span*wts[gi]/wsum,1e-4),a0=acc+gap/2,a1=a0+w;
    const pad=Math.min(0.09,w*0.35),na0=a0+pad,naw=Math.max(w-2*pad,1e-4);
    let placed=0,ring=0,outerR=baseR;
    while(placed<items.length){
      const R=baseR+ring*ringGap,cap=Math.max(1,Math.floor(naw*R/minChord)+1),rowN=items.slice(placed,placed+cap);
      rowN.forEach((d,i)=>{const ang=rowN.length>1?na0+(i/(rowN.length-1))*naw:na0+naw/2;nodes.push({d,dx:Math.cos(ang)*R,dy:Math.sin(ang)*R});});
      outerR=R;placed+=rowN.length;ring++;
    }
    maxR=Math.max(maxR,outerR);
    const mid=(a0+a1)/2,lr=outerR+56,ca=Math.cos(mid);
    labels.push({k,lx:ca*lr,ly:Math.sin(mid)*lr,anchor:ca>0.34?"start":ca<-0.34?"end":"middle"});
    acc=a1+gap/2;
  });
  const infraR=112;
  infra.forEach((d,i)=>{const ang=-Math.PI/2+(i+0.5)/Math.max(infra.length,1)*2*Math.PI;nodes.push({d,infra:true,dx:Math.cos(ang)*infraR,dy:Math.sin(ang)*infraR});});
  const extent=maxR+128,cx=extent,cy=extent,W=Math.round(2*extent),H=W;
  nodes.forEach(n=>{n.x=cx+n.dx;n.y=cy+n.dy;});
  labels.forEach(l=>{l.x=cx+l.lx;l.y=cy+l.ly;});
  const conSet=new Set((s.contained||[]).map(c=>c.ip));
  const esc=t=>String(t).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
  let svg='<svg viewBox="0 0 '+W+' '+H+'" xmlns="http://www.w3.org/2000/svg">';
  nodes.forEach(n=>{const lv=n.d.level||"",active=(n.d.lookups||0)>0;svg+='<line class="edge '+(n.infra?"infra ":"")+lv+(active?" flow":"")+'" x1="'+cx+'" y1="'+cy+'" x2="'+n.x.toFixed(1)+'" y2="'+n.y.toFixed(1)+'"/>';});
  labels.forEach(l=>{svg+='<text class="glabel" style="text-anchor:'+l.anchor+'" dominant-baseline="middle" x="'+l.x.toFixed(1)+'" y="'+l.y.toFixed(1)+'">'+esc(l.k)+'</text>';});
  svg+='<g class="gw"><circle class="halo" cx="'+cx+'" cy="'+cy+'"/><rect x="'+(cx-48)+'" y="'+(cy-25)+'" width="96" height="50" rx="11"/><text x="'+cx+'" y="'+(cy-2)+'">Gateway</text><text x="'+cx+'" y="'+(cy+15)+'" font-size="10" opacity=".85">'+esc(gw)+'</text></g>';
  nodes.forEach(n=>{
    const lv=n.d.level||"",cut=conSet.has(n.d.ip);
    let raw=n.d.name?n.d.name.split(".")[0]:(n.d.vendor?n.d.vendor.split(/[\s,]/)[0]:"."+n.d.ip.split(".").pop());
    const lbl=raw.length>9?raw.slice(0,8)+"\u2026":raw;
    const r=n.infra?19:15,ic=n.infra?20:17,off=n.infra?-10:-8.5,ty=n.infra?31:27;
    svg+='<g class="node '+(n.infra?"infra ":"")+lv+(cut?" cut":"")+'" data-ip="'+esc(n.d.ip)+'" transform="translate('+n.x.toFixed(1)+','+n.y.toFixed(1)+')"><circle class="bg" r="'+r+'"/><use href="#i-'+iconOf(n.d.kind)+'" x="'+off+'" y="'+off+'" width="'+ic+'" height="'+ic+'"/><text class="nlabel" y="'+ty+'">'+esc(lbl)+'</text></g>';
  });
  svg+="</svg>";
  const wrap=el("div","topo");wrap.innerHTML=svg;host.append(wrap);
  const leg=el("div","topolegend");
  [["All good","var(--ok)"],["Look","var(--look)"],["Fix","var(--fix)"],["Act","var(--act)"],["Contained","var(--act)"]].forEach(([t,c])=>{const sp=el("span");const i=el("i");i.style.color=c;sp.append(i,document.createTextNode(t));leg.append(sp);});
  host.append(leg);
  wrap.querySelectorAll(".node").forEach(g=>{
    g.addEventListener("click",()=>openDevice(g.dataset.ip));
    g.addEventListener("pointerenter",e=>topoTip(e,g.dataset.ip));
    g.addEventListener("pointerleave",()=>{document.getElementById("tip").hidden=true;});
  });
}
function topoTip(e,ip){
  const d=(lastState.devices||[]).find(x=>x.ip===ip);if(!d)return;
  const tp=document.getElementById("tip");tp.hidden=false;
  tp.textContent=(d.name||d.ip)+"  ·  "+d.kind+(d.vendor?"  ·  "+d.vendor:"");
  const r=e.currentTarget.getBoundingClientRect();
  tp.style.left=Math.min(innerWidth-130,Math.max(130,r.left+r.width/2))+"px";tp.style.top=(r.top-10)+"px";
}
function openDevice(ip){
  const d=(lastState.devices||[]).find(x=>x.ip===ip);if(!d)return;
  const dr=document.getElementById("drawer"),sc=document.getElementById("scrim");dr.textContent="";
  const x=el("button","dx");x.type="button";x.textContent="\u00d7";x.addEventListener("click",closeDrawer);dr.append(x);
  const head=el("div","dhead"),ic=el("div","ic");ic.append(icon(iconOf(d.kind)));
  const ht=el("div");ht.append(el("h2",null,d.name||d.kind),el("div","dsub",d.kind+(d.vendor?"  ·  "+d.vendor:"")));
  head.append(ic,ht);dr.append(head);
  if(d.level){const b=el("div","advice");b.style.color="var(--"+d.level+")";b.style.marginTop=".6rem";b.textContent=words[d.level];dr.append(b);}
  const kv=el("dl","kv"),add=(k,v)=>{if(v==null||v==="")return;kv.append(el("dt",null,k),el("dd",null,String(v)));};
  add("IP",d.ip);add("MAC",d.mac||"unknown");add("Vendor",d.vendor);add("First seen",d.first_seen?ago(d.first_seen):"unknown");add("Last seen",ago(d.last));add("DNS lookups",d.lookups||0);
  dr.append(kv);
  if(d.ports&&d.ports.length){dr.append(el("h3",null,"Open ports"));const sv=el("div","svc");d.ports.forEach(p=>sv.append(el("span",null,String(p))));dr.append(sv);}
  if(d.top&&d.top.length){dr.append(el("h3",null,"Top destinations"));d.top.slice(0,8).forEach(t=>{const r=el("div","ddest");r.append(el("b",null,t.domain),el("span",null,String(t.count)));dr.append(r);});}
  if(lastState.contain_on){dr.append(el("h3",null,"Action"));const cut=(lastState.contained||[]).some(c=>c.ip===d.ip);dr.append(contCtl(d.ip,cut));}
  dr.hidden=false;sc.hidden=false;
}
function closeDrawer(){document.getElementById("drawer").hidden=true;document.getElementById("scrim").hidden=true;}
document.addEventListener("click",e=>{
  if(document.getElementById("drawer").hidden)return;
  if(e.target.closest("#drawer")||e.target.closest(".node")||e.target.closest(".pane"))return;
  closeDrawer();
},true);
addEventListener("keydown",e=>{if(e.key==="Escape")closeDrawer();});
const tip=document.getElementById("tip");
function showName(e){const at=e.target.closest?.(".pane[aria-label]");tip.hidden=!at||e.type==="focusout";if(tip.hidden)return;const box=at.getBoundingClientRect();tip.textContent=at.getAttribute("aria-label");tip.style.left=Math.min(innerWidth-130,Math.max(130,box.left+box.width/2))+"px";tip.style.top=box.top-8+"px";}
for(const k of ["pointerover","focusin","focusout"])document.addEventListener(k,showName);
addEventListener("scroll",()=>tip.hidden=true,true);

// Signature of the data a given tab draws from, so a tab is rebuilt only when
// its own inputs change — not on every 3s poll, and never while it is hidden.
function blockSig(){return blockState.active+":"+[...blockState.set].sort().join(",");}
function secSig(tab,s){
  const dns=s.dns||{};
  switch(tab){
    case"overview":return s.devices.length+"|"+JSON.stringify(s.findings.map(f=>[f.level,f.title,f.device]))+"|"+(dns.total||0)+"/"+(dns.blocked||0)+"|"+(s.traps||[]).join(",")+"|"+(s.since||0);
    case"devices":return JSON.stringify(s.devices)+"|"+JSON.stringify(s.findings.map(f=>[f.device,f.level]))+"|"+JSON.stringify(s.contained)+"|"+s.contain_on;
    case"traffic":return JSON.stringify(dns)+"|"+s.home+"|"+blockSig()+"|"+JSON.stringify(s.country_blocks);
    case"threats":return JSON.stringify(s.incidents)+"|"+JSON.stringify(s.pending)+"|"+(s.autonomy||"")+"|"+blockSig();
    case"drill":return JSON.stringify(s.exercise);
    case"topology":return JSON.stringify((s.devices||[]).map(d=>[d.ip,d.level,d.kind]))+"|"+JSON.stringify(s.contained);
    default:return"";
  }
}
// Repaints the header (cheap, always) and ONLY the active tab, and only when its
// signature changed. force=true (tab switch, block toggle) repaints regardless.
function paint(s,force){
  const hsig=(s.findings.map(f=>f.level).join(",")||"-")+"|"+s.devices.length+"|"+((s.dns&&s.dns.total)||0)+"|"+s.findings.length+"|"+((s.pending||[]).length)+"|"+(s.autonomy||"");
  if(force||sig.h!==hsig){header(s);sig.h=hsig;}
  const fn={overview,devices,topology,traffic,threats,drill}[curTab];
  if(fn){const ts=secSig(curTab,s);if(force||sig[curTab]!==ts){fn(s);sig[curTab]=ts;}}
}
function render(s){s.findings=s.findings||[];s.devices=s.devices||[];lastState=s;homeCC=(s.home&&CENT[s.home])?s.home:"US";paint(s,false);}

let timer;
async function tick(){clearTimeout(timer);
  try{const [s]=await Promise.all([fetch("/state",{headers:{"X-Picket-Key":key}}).then(r=>r.json()),loadBlocks()]);render(s);}
  catch(e){document.getElementById("title").textContent="Picket has stopped";document.getElementById("sub").textContent="Start it again to watch your network.";}
  timer=setTimeout(tick,3000);
}
tick();
}
</script>
</html>"##;
