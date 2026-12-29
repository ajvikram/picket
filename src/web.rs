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

/// Serves the homeowner dashboard and a JSON view of the current state. The data
/// endpoint requires the secret key, so the page is safe to reach over the
/// network; the page carries the key as ?k=KEY.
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
  --calm:#59e3a7;--look:#7cc4ff;--fix:#ffb020;--act:#ff5160;--line:#2a2f55;--accent:var(--calm);
}
*{box-sizing:border-box;min-width:0}
body{margin:0;min-height:100vh;background:radial-gradient(1200px 600px at 50% -10%,#1b1f42 0,transparent 60%),var(--bg);
  color:var(--ink);font:16px/1.5 ui-rounded,"SF Pro Rounded","Segoe UI",system-ui,sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:clamp(18px,4vw,36px) clamp(14px,4vw,28px) 56px}
h1,h2,h3,p{margin:0}
.top{display:grid;grid-template-columns:auto 1fr;gap:18px;align-items:center}
.emblem{width:84px;height:84px;flex:none}
.emblem .pulse{animation:pulse 2.6s ease-in-out infinite}
@keyframes pulse{0%,100%{opacity:.25}50%{opacity:.7}}
@media(prefers-reduced-motion:reduce){.emblem .pulse{animation:none}}
.pill{display:inline-flex;align-items:center;gap:.45rem;font-size:.78rem;font-weight:700;text-transform:uppercase;
  letter-spacing:.06em;color:var(--accent)}
.dot{width:.55rem;height:.55rem;border-radius:50%;background:var(--accent);box-shadow:0 0 10px var(--accent)}
h1{font-size:clamp(1.5rem,4vw,2.2rem);line-height:1.1;letter-spacing:-.02em}
.lead{color:var(--soft);margin-top:.2rem}
.tabs{display:flex;gap:.3rem;background:var(--panel);border-radius:.8rem;padding:.3rem;margin:22px 0 18px;overflow:auto}
.tabs button{flex:1;white-space:nowrap;padding:.5rem .8rem;border:0;background:none;color:var(--soft);font:inherit;
  font-weight:650;border-radius:.6rem;cursor:pointer;min-height:40px}
.tabs button[aria-selected=true]{background:var(--line);color:#fff}
.tabs .n{font-size:.78rem;color:var(--soft);margin-left:.3rem}
section[hidden]{display:none}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin-bottom:18px}
.tile{background:var(--panel);border-radius:14px;padding:14px 16px}
.tile b{font-size:1.7rem;display:block;line-height:1.1}
.tile span{color:var(--soft);font-size:.86rem}
.tile.act b{color:var(--act)}.tile.fix b{color:var(--fix)}
.traps{display:flex;flex-wrap:wrap;gap:.45rem;margin-bottom:8px}
.trap{display:inline-flex;align-items:center;gap:.35rem;background:var(--panel);border:1px solid var(--line);
  border-radius:999px;padding:.3rem .65rem;font-size:.84rem;color:var(--soft)}
.trap i{width:.45rem;height:.45rem;border-radius:50%;background:var(--calm);box-shadow:0 0 8px var(--calm)}
.row{display:grid;grid-template-columns:auto 1fr auto;gap:12px;align-items:center;background:var(--panel);
  border-radius:12px;padding:12px 14px;margin-bottom:8px;border-left:4px solid transparent}
.row.look{border-color:var(--look)}.row.fix{border-color:var(--fix)}.row.act{border-color:var(--act)}
.row .k{font-weight:650;overflow-wrap:anywhere}
.row .sub{color:var(--soft);font-size:.86rem}
.row .ip{color:var(--soft);font-variant-numeric:tabular-nums;font-size:.9rem}
.flag{font-size:.72rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:.2rem .5rem;border-radius:999px}
.flag.look{background:#13324d;color:var(--look)}.flag.fix{background:#3a2a07;color:var(--fix)}.flag.act{background:#3a0f16;color:var(--act)}
.bar{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:center;margin-bottom:7px}
.bar .track{height:22px;border-radius:6px;background:var(--panel);overflow:hidden}
.bar .fill{height:100%;background:linear-gradient(90deg,#3a4bd8,#7cc4ff);border-radius:6px;min-width:3px}
.bar .dom{position:relative;padding:0 10px;line-height:22px;overflow-wrap:anywhere;font-size:.9rem}
.bar .c{color:var(--soft);font-variant-numeric:tabular-nums;font-size:.9rem}
.feed{display:grid;gap:4px;margin-top:10px}
.feed div{display:grid;grid-template-columns:auto 1fr auto;gap:10px;color:var(--soft);font-size:.9rem;padding:4px 0;border-top:1px solid var(--line)}
.feed .d{color:var(--ink);overflow-wrap:anywhere}
.card{background:var(--panel);border-radius:14px;padding:15px 17px;margin-bottom:12px;border-left:5px solid var(--look)}
.card.fix{border-color:var(--fix)}.card.act{border-color:var(--act)}
.card .lvl{font-size:.74rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--look)}
.card.fix .lvl{color:var(--fix)}.card.act .lvl{color:var(--act)}
.card h3{font-size:1.05rem;margin:.2rem 0 .4rem;overflow-wrap:anywhere}
.card .ex{margin-bottom:.4rem}.card .ev{color:var(--soft);font-size:.9rem;display:grid;gap:.15rem}
.empty{background:var(--panel2);border:1px solid var(--line);border-radius:14px;padding:20px;color:var(--soft)}
.empty b{color:var(--ink)}
.note{color:var(--soft);font-size:.85rem;margin-top:14px;border-top:1px solid var(--line);padding-top:12px}
body[data-state=look]{--accent:var(--look)}body[data-state=fix]{--accent:var(--fix)}body[data-state=act]{--accent:var(--act)}
</style>
<div class="wrap">
  <div class="top">
    <svg class="emblem" viewBox="0 0 120 120" fill="none" aria-hidden="true">
      <circle class="pulse" cx="60" cy="60" r="54" stroke="var(--accent)" stroke-width="1.5" opacity=".4"/>
      <circle cx="60" cy="60" r="38" stroke="var(--line)" stroke-width="1.5"/>
      <path d="M48 62v-9l12-9 12 9v9a2 2 0 0 1-2 2H50a2 2 0 0 1-2-2z" fill="var(--panel)" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round"/>
    </svg>
    <div>
      <div class="pill"><span class="dot"></span><span id="pill">Watching</span></div>
      <h1 id="title">Starting…</h1>
      <p class="lead" id="sub"></p>
    </div>
  </div>
  <div class="tabs" role="tablist">
    <button role="tab" data-tab="overview" aria-selected="true">Overview</button>
    <button role="tab" data-tab="devices">Devices<span class="n" id="n-dev"></span></button>
    <button role="tab" data-tab="traffic">Traffic<span class="n" id="n-dns"></span></button>
    <button role="tab" data-tab="threats">Threats<span class="n" id="n-thr"></span></button>
  </div>
  <section id="overview"></section>
  <section id="devices" hidden></section>
  <section id="traffic" hidden></section>
  <section id="threats" hidden></section>
  <div class="note">Picket watches your network from one place: the devices on it, where they reach out, and anyone touching a decoy. It changes nothing and reads no passwords.</div>
</div>
<script>
{
const key = new URLSearchParams(location.search).get('k') || '';
const words={look:"Take a look",fix:"Fix when you can",act:"Do this now"};
const rank={look:0,fix:1,act:2};
let tab = "overview";
const el=(t,c,txt)=>{const n=document.createElement(t);if(c)n.className=c;if(txt!=null)n.textContent=txt;return n;};
const ago=ts=>{if(!ts)return"";const s=Math.max(0,Math.floor(Date.now()/1000)-ts);
  if(s<60)return"just now";if(s<3600)return Math.floor(s/60)+"m ago";if(s<86400)return Math.floor(s/3600)+"h ago";return Math.floor(s/86400)+"d ago";};

for(const b of document.querySelectorAll('.tabs button')){
  b.onclick=()=>{tab=b.dataset.tab;
    for(const x of document.querySelectorAll('.tabs button'))x.setAttribute('aria-selected',String(x===b));
    for(const id of ['overview','devices','traffic','threats'])document.getElementById(id).hidden=(id!==tab);
  };
}

function header(s){
  const worst=s.findings.reduce((w,f)=>Math.max(w,rank[f.level]??0),-1);
  const level=["look","fix","act"][worst]||"";
  document.body.dataset.state=level;
  document.getElementById("pill").textContent=level?words[level]:"All quiet";
  const t=document.getElementById("title"),sub=document.getElementById("sub");
  const act=s.findings.filter(f=>f.level==="act").length;
  if(!s.findings.length){t.textContent="All quiet at home";sub.textContent=s.devices.length+" devices on your network, "+(s.dns?s.dns.total:0)+" lookups seen.";}
  else if(act){t.textContent=act+(act===1?" thing needs you now":" things need you now");sub.textContent="Start on the Threats tab.";}
  else{t.textContent=s.findings.length+" things to look at";sub.textContent="See the Threats tab.";}
  document.getElementById("n-dev").textContent=s.devices.length?" "+s.devices.length:"";
  document.getElementById("n-dns").textContent=(s.dns&&s.dns.total)?" "+s.dns.total:"";
  document.getElementById("n-thr").textContent=s.findings.length?" "+s.findings.length:"";
}

function overview(s){
  const o=document.getElementById("overview");o.textContent="";
  const act=s.findings.filter(f=>f.level==="act").length, fix=s.findings.filter(f=>f.level==="fix").length;
  const tiles=el("div","tiles");
  const tile=(cls,n,label)=>{const d=el("div","tile "+cls);d.append(Object.assign(el("b"),{textContent:n}),el("span",null,label));return d;};
  tiles.append(tile("",s.devices.length,"devices"),tile("",s.dns?s.dns.total:0,"DNS lookups"),
    tile(act?"act":"",act,"need you now"),tile(fix?"fix":"",fix,"to fix"));
  o.append(tiles);
  const traps=el("div","traps");
  (s.traps||[]).forEach(p=>{const x=el("span","trap");x.append(el("i"),document.createTextNode("decoy on port "+p));traps.appendChild(x);});
  if((s.traps||[]).length){const w=el("span","trap");w.append(document.createTextNode("watching since "+ago(s.since)));traps.appendChild(w);}
  o.append(traps);
  if(!s.findings.length){const e=el("div","empty");
    e.append(Object.assign(el("b"),{textContent:"Nothing needs you. "}),document.createTextNode("Devices, traffic and decoys all look normal."));
    o.append(e);}
}

function devices(s){
  const d=document.getElementById("devices");d.textContent="";
  if(!s.devices.length){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No devices yet. "}),document.createTextNode("Set scan_cidr so picket lists your network, or this host can't scan (macOS blocks it)."));d.append(e);return;}
  const list=[...s.devices].sort((a,b)=>(rank[b.level]??-1)-(rank[a.level]??-1)||a.ip.localeCompare(b.ip,undefined,{numeric:true}));
  list.forEach(v=>{
    const r=el("div","row "+(v.level||""));
    r.append(el("div","k",v.kind));
    const mid=el("div");mid.append(el("div","ip",v.ip));
    if(v.ports&&v.ports.length)mid.append(el("div","sub","open ports: "+v.ports.join(", ")));
    r.append(mid);
    r.append(v.level?el("span","flag "+v.level,words[v.level]):el("span","sub",ago(v.last)));
    d.append(r);
  });
}

function traffic(s){
  const t=document.getElementById("traffic");t.textContent="";
  const dns=s.dns||{total:0,top:[],recent:[]};
  if(!dns.total){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No DNS yet. "}),document.createTextNode("Turn on picket's DNS in config (dns_serve) and point your devices' DNS at this box to see where they reach out."));t.append(e);return;}
  t.append(el("h3",null,"Most-looked-up domains"));
  const max=Math.max(1,...dns.top.map(x=>x.count));
  dns.top.forEach(x=>{
    const b=el("div","bar");
    const track=el("div","track");const fill=el("div","fill");fill.style.width=(x.count/max*100)+"%";
    const dom=el("div","dom",x.domain);fill.append(dom);track.append(fill);
    b.append(track,el("div","c",String(x.count)));t.append(b);
  });
  t.append(el("h3",{},"Recent lookups"));
  const feed=el("div","feed");
  (dns.recent||[]).forEach(l=>{const row=el("div");row.append(el("span","ip",l.client),el("span","d",l.domain),el("span",null,ago(l.ts)));feed.append(row);});
  t.append(feed);
}

function threats(s){
  const t=document.getElementById("threats");t.textContent="";
  if(!s.findings.length){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No threats. "}),document.createTextNode("Nothing has touched a decoy or opened a risky door."));t.append(e);return;}
  [...s.findings].sort((a,b)=>(b.ts||0)-(a.ts||0)).forEach(f=>{
    const c=el("div","card "+f.level);
    c.append(el("div","lvl",words[f.level]),el("h3",null,f.title));
    if(f.explain)c.append(el("div","ex",f.explain));
    const ev=el("div","ev");(f.evidence||[]).forEach(e=>ev.append(el("div",null,"• "+e)));
    c.append(ev);t.append(c);
  });
}

function render(s){
  s.findings=s.findings||[];s.devices=s.devices||[];
  header(s);overview(s);devices(s);traffic(s);threats(s);
}

let timer;
async function tick(){
  clearTimeout(timer);
  try{const s=await (await fetch("/state",{headers:{"X-Picket-Key":key}})).json();render(s);}
  catch(e){document.getElementById("title").textContent="Picket has stopped";document.getElementById("sub").textContent="Start it again to watch your network.";}
  timer=setTimeout(tick,3000);
}
tick();
}
</script>
</html>"##;
