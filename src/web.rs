use crate::engine::Shared;
use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

#[derive(Clone)]
struct Ctx {
    shared: Shared,
    key: String,
}

/// Serves the homeowner page and a JSON view of the current state. The data
/// endpoint requires the secret key, so the page is safe to reach over the
/// network; the page itself carries the key as ?k=KEY.
pub async fn serve(bind: &str, shared: Shared, key: String) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/", get(index))
        .route("/state", get(state))
        .with_state(Ctx { shared, key });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn index() -> Html<&'static str> {
    Html(PAGE)
}

async fn state(AxState(ctx): AxState<Ctx>, headers: HeaderMap) -> Response {
    let given = headers.get("x-picket-key").and_then(|v| v.to_str().ok());
    if !ctx.key.is_empty() && given != Some(ctx.key.as_str()) {
        return (StatusCode::UNAUTHORIZED, "bad or missing key").into_response();
    }
    Json(ctx.shared.read().await.clone()).into_response()
}

const PAGE: &str = r##"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Picket</title>
<style>
:root{
  --bg:#0e0f1e;--panel:#191c33;--panel2:#20244180;--ink:#eef0ff;--soft:#9aa0c8;
  --calm:#59e3a7;--look:#7cc4ff;--fix:#ffb020;--act:#ff5160;
  --ring:#2a2f55;--accent:var(--calm);
}
*{box-sizing:border-box;min-width:0}
body{margin:0;min-height:100vh;background:
  radial-gradient(1200px 600px at 50% -10%,#1b1f42 0,transparent 60%),var(--bg);
  color:var(--ink);font:16px/1.55 ui-rounded,"SF Pro Rounded","Segoe UI",system-ui,sans-serif}
.wrap{max-width:900px;margin:0 auto;padding:clamp(20px,4vw,40px) clamp(16px,4vw,32px) 56px}
h1,h2,h3,p{margin:0}
.hero{display:grid;grid-template-columns:auto 1fr;gap:24px;align-items:center;padding:8px 0 24px}
.emblem{width:120px;height:120px;flex:none}
.emblem .pulse{transform-origin:center;animation:pulse 2.6s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:.25}50%{opacity:.7}}
@media(prefers-reduced-motion:reduce){.emblem .pulse{animation:none}}
.status h1{font-size:clamp(1.7rem,4.6vw,2.6rem);line-height:1.1;letter-spacing:-.02em}
.status p{color:var(--soft);margin-top:.4rem}
.state-pill{display:inline-flex;align-items:center;gap:.5rem;font-size:.82rem;font-weight:700;
  text-transform:uppercase;letter-spacing:.06em;color:var(--accent);margin-bottom:.5rem}
.dot{width:.6rem;height:.6rem;border-radius:50%;background:var(--accent);box-shadow:0 0 10px var(--accent)}
.traps{display:flex;flex-wrap:wrap;gap:.5rem;margin:4px 0 26px}
.trap{display:inline-flex;align-items:center;gap:.4rem;background:var(--panel);border:1px solid var(--ring);
  border-radius:999px;padding:.35rem .7rem;font-size:.86rem;color:var(--soft)}
.trap b{color:var(--ink)}
.trap i{width:.5rem;height:.5rem;border-radius:50%;background:var(--calm);box-shadow:0 0 8px var(--calm)}
.banner{display:flex;gap:.7rem;align-items:flex-start;background:#2a0f16;border:1px solid var(--act);
  border-radius:14px;padding:14px 16px;margin-bottom:20px}
.banner svg{flex:none;margin-top:2px}
.banner b{color:#ffd7db}
.cards{display:grid;gap:14px}
.card{background:var(--panel);border-radius:16px;padding:16px 18px;border-left:5px solid var(--look)}
.card.fix{border-color:var(--fix)}.card.act{border-color:var(--act)}
.card .lvl{font-size:.76rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--look)}
.card.fix .lvl{color:var(--fix)}.card.act .lvl{color:var(--act)}
.card h3{font-size:1.1rem;margin:.2rem 0 .5rem;overflow-wrap:anywhere}
.card .ex{color:var(--ink);margin-bottom:.6rem}
.card .evid{color:var(--soft);font-size:.92rem;display:grid;gap:.2rem}
.card .when{color:var(--soft);font-size:.82rem;margin-top:.6rem}
.allclear{background:var(--panel2);border:1px solid var(--ring);border-radius:16px;padding:22px;color:var(--soft)}
.allclear b{color:var(--ink)}
.foot{color:var(--soft);font-size:.85rem;margin-top:30px;border-top:1px solid var(--ring);padding-top:16px}
.off{color:var(--soft);font-size:.86rem;margin-top:10px}
body[data-state=look]{--accent:var(--look)}
body[data-state=fix]{--accent:var(--fix)}
body[data-state=act]{--accent:var(--act)}
</style>
<div class="wrap">
  <div class="hero">
    <svg class="emblem" viewBox="0 0 120 120" fill="none" aria-hidden="true">
      <circle class="pulse" cx="60" cy="60" r="54" stroke="var(--accent)" stroke-width="1.5" opacity=".4"/>
      <circle cx="60" cy="60" r="40" stroke="var(--ring)" stroke-width="1.5"/>
      <circle cx="60" cy="60" r="26" stroke="var(--ring)" stroke-width="1.5"/>
      <path d="M48 62v-9l12-9 12 9v9a2 2 0 0 1-2 2H50a2 2 0 0 1-2-2z" fill="var(--panel)" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round"/>
      <g id="pips"></g>
    </svg>
    <div class="status">
      <div class="state-pill"><span class="dot"></span><span id="pill">Watching</span></div>
      <h1 id="title">Starting…</h1>
      <p id="sub"></p>
    </div>
  </div>
  <div class="traps" id="traps"></div>
  <div id="alert"></div>
  <div class="cards" id="cards"></div>
  <div class="foot">Picket sets decoys on your network and watches who touches them. It changes nothing on your devices and reads no passwords.</div>
</div>
<script>
{
const key = new URLSearchParams(location.search).get('k') || '';
const words={look:"Take a look",fix:"Fix when you can",act:"Do this now"};
const rank={look:0,fix:1,act:2};
const el=(t,c,txt)=>{const n=document.createElement(t);if(c)n.className=c;if(txt!=null)n.textContent=txt;return n;};
const ago=ts=>{if(!ts)return"";const s=Math.max(0,Math.floor(Date.now()/1000)-ts);
  if(s<60)return"just now";if(s<3600)return Math.floor(s/60)+" min ago";
  if(s<86400)return Math.floor(s/3600)+" h ago";return Math.floor(s/86400)+" d ago";};

function pips(n){
  const g=document.getElementById("pips");g.textContent="";
  const k=Math.max(1,Math.min(n,8));
  for(let i=0;i<k;i++){const a=-Math.PI/2+i/k*Math.PI*2;
    const c=document.createElementNS("http://www.w3.org/2000/svg","circle");
    c.setAttribute("cx",60+40*Math.cos(a));c.setAttribute("cy",60+40*Math.sin(a));
    c.setAttribute("r",3.2);c.setAttribute("fill","var(--accent)");g.appendChild(c);}
}

function render(s){
  const fs=(s.findings||[]).slice().sort((a,b)=>(b.ts||0)-(a.ts||0));
  const worst=fs.reduce((w,f)=>Math.max(w,rank[f.level]??0),-1);
  const level=["look","fix","act"][worst]||"";
  const auto=fs.some(f=>/automatically/.test(f.title));
  document.body.dataset.state=level;

  document.getElementById("pill").textContent=level?words[level]:"All quiet";
  const title=document.getElementById("title"),sub=document.getElementById("sub");
  if(!fs.length){title.textContent="All quiet at home";
    sub.textContent="No one has touched a trap. Picket is watching.";}
  else if(auto){title.textContent="Something is probing you";
    sub.textContent="Automated, machine-paced touches — not a person. Act on the red items below.";}
  else if(level==="act"){const n=fs.filter(f=>f.level==="act").length;
    title.textContent=n+(n===1?" thing needs you now":" things need you now");
    sub.textContent="Start with the top item.";}
  else{title.textContent=fs.length+(fs.length===1?" thing to look at":" things to look at");
    sub.textContent="Nothing lets a stranger straight in.";}

  const traps=document.getElementById("traps");traps.textContent="";
  pips((s.traps||[]).length);
  (s.traps||[]).forEach(p=>{const t=el("span","trap");t.append(el("i"),document.createTextNode(" port "),Object.assign(el("b"),{textContent:p}),document.createTextNode(" armed"));traps.appendChild(t);});
  if((s.traps||[]).length){const w=el("span","trap");w.append(document.createTextNode("watching since "+ago(s.since)));traps.appendChild(w);}

  const alert=document.getElementById("alert");alert.textContent="";
  if(auto){const b=el("div","banner");
    b.innerHTML='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#ff5160" stroke-width="2" stroke-linecap="round"><path d="M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>';
    const d=el("div");d.append(Object.assign(el("b"),{textContent:"Automated probing detected. "}),document.createTextNode("A scanner or agent is sweeping your network. Block the source and check the devices named below."));
    b.appendChild(d);alert.appendChild(b);}

  const cards=document.getElementById("cards");cards.textContent="";
  if(!fs.length){const a=el("div","allclear");
    a.append(Object.assign(el("b"),{textContent:"Nothing to do. "}),
      document.createTextNode((s.traps||[]).length+" traps are set. If anything touches one, it appears here with what to do."));
    cards.appendChild(a);
    const scanOff=!(s.devices&&s.devices.length);
    if(scanOff){const o=el("p","off");o.textContent="Network scan is off on this host. The traps still catch anything that probes them.";cards.appendChild(o);}
    return;}
  fs.forEach(f=>{const c=el("div","card "+f.level);
    c.appendChild(el("div","lvl",words[f.level]));
    c.appendChild(el("h3",null,f.title));
    if(f.explain)c.appendChild(el("div","ex",f.explain));
    const ev=el("div","evid");(f.evidence||[]).forEach(e=>ev.appendChild(el("div",null,"• "+e)));
    c.appendChild(ev);
    c.appendChild(el("div","when",ago(f.ts)));
    cards.appendChild(c);});
}

async function tick(){
  try{const s=await (await fetch("/state",{headers:{"X-Picket-Key":key}})).json();render(s);}
  catch(e){document.getElementById("title").textContent="Picket has stopped";
    document.getElementById("sub").textContent="Start it again to watch your network.";}
  setTimeout(tick,3000);
}
tick();
}
</script>
</html>"##;
