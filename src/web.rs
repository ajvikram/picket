use crate::config::Action;
use crate::engine::Shared;
use crate::model::{Finding, Level};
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
}

/// Serves the homeowner dashboard and a JSON view of the current state. The data
/// endpoint requires the secret key, so the page is safe to reach over the
/// network; the page carries the key as ?k=KEY.
pub async fn serve(bind: &str, shared: Shared, key: String, action: Option<Action>) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/", get(index))
        .route("/state", get(state))
        .route("/block", post(block))
        .with_state(Ctx { shared, key, action });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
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
:root{color-scheme:dark;--sky:#2b1a3f;--hill:#352150;--ground:#1c102a;--wall:#5b3b72;--wall2:#474182;--roof:#7a4a86;
 --lit:#ffe9bd;--lit-ink:#4a2b16;--dark:#1d1030;--dark-ink:#a493bb;--act:#ff4b2b;--fix:#ff9d2e;--look:#a9d6ff;
 --ink:#fff;--soft:#cbbcdc;--paper:#fff;--paper-ink:#2b1a3f;--paper-soft:#6a5a7d;--paper-line:#e4dcec;--w:46px}
*{box-sizing:border-box;min-width:0}
body{margin:0;min-height:100vh;background:radial-gradient(ellipse 60% 13rem at 20% 100%,var(--hill) 99%,transparent),radial-gradient(ellipse 55% 16rem at 84% 100%,var(--hill) 99%,transparent),var(--sky);
 color:var(--ink);font:16px/1.5 ui-rounded,"SF Pro Rounded","Segoe UI Variable Text",system-ui,sans-serif;overflow-x:clip}
h1,h2,h3,p{margin:0}
.wide{max-width:1180px;margin:0 auto;padding:clamp(18px,3.5vw,40px) clamp(16px,4vw,36px) 60px}
header{display:flex;flex-wrap:wrap;gap:.4rem 1.5rem;align-items:baseline;justify-content:space-between}
.pill{font-size:.78rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--accent,var(--look))}
h1{font-size:clamp(1.7rem,4vw,2.6rem);line-height:1.08;letter-spacing:-.02em;font-weight:750}
.lead{color:var(--soft);margin-top:.3rem;width:100%}
.bar{display:flex;flex-wrap:wrap;gap:.8rem 1.4rem;align-items:center;margin:20px 0 18px}
.tabs{display:flex;gap:.25rem;background:var(--dark);border-radius:.8rem;padding:.25rem;overflow:auto}
.tabs button{padding:.45rem .9rem;border:0;background:none;color:var(--soft);font:inherit;font-weight:650;border-radius:.6rem;cursor:pointer;min-height:38px;white-space:nowrap}
.tabs button[aria-selected=true]{background:var(--wall);color:#fff}
.tabs .n{opacity:.7;font-size:.82rem;margin-left:.25rem}
.key{display:flex;flex-wrap:wrap;gap:.3rem 1rem;color:var(--soft);font-size:.86rem}
.key span{display:flex;align-items:center;gap:.4rem}.key i{width:.9rem;height:.9rem;border-radius:.25rem;box-shadow:0 0 0 1px #ffffff40}
button:focus-visible{outline:3px solid var(--look);outline-offset:3px}
section[hidden]{display:none}
.street{display:flex;flex-wrap:wrap;gap:1.6rem;align-items:end}
.house{flex:1 1 20rem;max-width:46rem;display:flex;flex-direction:column}
.roof{height:4.8rem;margin-inline:-.55rem;background:var(--roof);clip-path:polygon(14% 0,86% 0,100% 100%,0 100%);display:grid;place-content:center;text-align:center;line-height:1.2}
.roof h2{font-size:1.1rem;font-weight:700}.roof p{font-size:.85rem;color:#efe4f8}
.wall{background:var(--wall);padding:1rem 1rem 1rem;display:grid;gap:.8rem;border-radius:0 0 .4rem .4rem}
.floor{display:grid;grid-template-columns:6.2rem minmax(0,1fr);gap:.7rem;align-items:start}
.floor h3{font-size:.82rem;font-weight:600;line-height:1.2;color:#efe4f8;padding-top:.7rem}
.panes{display:flex;flex-wrap:wrap;gap:.5rem}
.pane{position:relative;width:var(--w);height:var(--w);border-radius:.45rem;background:var(--lit);color:var(--lit-ink);display:grid;place-items:center;transition:transform .12s}
.pane:hover{transform:translateY(-2px)}
.pane svg{width:1.55rem;height:1.55rem}
.pane.look{background:var(--look);color:#14304a}.pane.fix{background:var(--fix);color:#3a1c00}.pane.act{background:var(--act);color:#fff}
.pane.act::after,.pane.fix::after{content:"!";position:absolute;top:-.45rem;right:-.45rem;width:1.25rem;height:1.25rem;border-radius:50%;background:#fff;color:#b3240a;font:800 .85rem/1.25rem system-ui;text-align:center}
.pane.new::before{content:"New";position:absolute;bottom:-.42rem;left:50%;translate:-50%;background:#fff;color:var(--paper-ink);font-size:.62rem;font-weight:700;line-height:1;padding:.12rem .3rem;border-radius:.3rem}
#tip{position:fixed;z-index:3;translate:-50% -100%;background:#fff;color:var(--paper-ink);font-size:.86rem;font-weight:650;line-height:1.25;padding:.35rem .6rem;border-radius:.5rem;pointer-events:none;max-width:16rem;text-align:center}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-top:18px}
.tile{background:var(--wall2);border-radius:14px;padding:13px 16px}
.tile b{font-size:1.7rem;display:block;line-height:1.1}.tile span{color:#d8cfe8;font-size:.86rem}
.tile.act b{color:#ffd0c6}.tile.fix b{color:#ffe0ab}
.traps{display:flex;flex-wrap:wrap;gap:.45rem;margin-top:14px}
.trap{display:inline-flex;align-items:center;gap:.35rem;background:var(--wall2);border-radius:999px;padding:.3rem .7rem;font-size:.84rem;color:#d8cfe8}
.trap i{width:.45rem;height:.45rem;border-radius:50%;background:#8ef0bf;box-shadow:0 0 8px #8ef0bf}
.devlist{display:grid;gap:.5rem;margin-top:1.4rem}
.dev{display:grid;grid-template-columns:var(--w) 1fr auto;gap:.8rem;align-items:center;background:var(--wall2);border-radius:12px;padding:.5rem .7rem}
.dev .pane{pointer-events:none}.dev b{overflow-wrap:anywhere}.dev .sub{color:#cdbfe4;font-size:.85rem}
.flag{font-size:.7rem;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:.18rem .5rem;border-radius:999px}
.flag.look{background:#13324d;color:var(--look)}.flag.fix{background:#4a2f07;color:var(--fix)}.flag.act{background:#4a130c;color:#ff9f90}
.dombar{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:center;margin-bottom:7px}
.track{height:24px;border-radius:7px;background:var(--wall2);overflow:hidden}
.fill{height:100%;background:linear-gradient(90deg,var(--roof2),#8fa0ff);border-radius:7px;min-width:4px}
.dom{position:relative;padding:0 11px;line-height:24px;overflow-wrap:anywhere;font-size:.9rem;color:#fff}
.c{color:var(--soft);font-variant-numeric:tabular-nums}
.feed{display:grid;gap:3px;margin-top:12px}
.feed div{display:grid;grid-template-columns:auto 1fr auto;gap:10px;color:var(--soft);font-size:.9rem;padding:5px 0;border-top:1px solid #ffffff14}
.feed .d{color:#fff;overflow-wrap:anywhere}.feed .ip{font-variant-numeric:tabular-nums}
.blk{color:#ff9f90;font-weight:700;font-size:.82rem}.feed .blocked .d{color:#ffb9af;text-decoration:line-through}
.card{background:var(--paper);color:var(--paper-ink);border-radius:14px;padding:15px 17px;margin-bottom:12px;border-left:6px solid var(--look);color-scheme:light}
.card.fix{border-color:var(--fix)}.card.act{border-color:var(--act)}
.card .lvl{font-size:.74rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:#2a6496}
.card.fix .lvl{color:#8a4a00}.card.act .lvl{color:#b3240a}
.card h3{font-size:1.08rem;margin:.2rem 0 .45rem;overflow-wrap:anywhere}
.card .ex{margin-bottom:.45rem}.card .ev,.card .ev *{color:var(--paper-soft)}.card .ev{font-size:.92rem;display:grid;gap:.15rem}
.blockbtn{margin-top:.6rem;background:var(--act);color:#fff;border:0;border-radius:.6rem;padding:.4rem .9rem;font:inherit;font-weight:650;cursor:pointer;min-height:38px}.blockbtn:disabled{opacity:.6}
.empty{background:#ffffff12;border:1px dashed var(--soft);border-radius:14px;padding:20px;color:var(--soft)}
.empty b{color:#fff}
h3.sec{margin:1.3rem 0 .6rem;font-size:1.05rem}
.note{color:var(--soft);font-size:.85rem;margin-top:26px;border-top:1px solid #ffffff20;padding-top:14px}
body[data-state=look]{--accent:var(--look)}body[data-state=fix]{--accent:var(--fix)}body[data-state=act]{--accent:var(--act)}
.geowrap{margin:.3rem 0 1.1rem;background:#1a1733;border:1px solid #ffffff14;border-radius:14px;padding:10px}
.geomap{width:100%;height:auto;display:block}
.geomap .grat{stroke:#ffffff12;stroke-width:.3}
.geomap .arc{fill:none;stroke:var(--accent);opacity:.55;stroke-linecap:round;stroke-dasharray:4 4;animation:flow 1.1s linear infinite}
@keyframes flow{to{stroke-dashoffset:-8}}
.geomap .dot{fill:var(--accent);stroke:#1a1733;stroke-width:.4;cursor:pointer}
.geomap .dot:hover{fill:#fff}
.geomap .clab{fill:#fff;font-size:3px;opacity:.75}
.geomap .home{fill:#ffd36b;stroke:#1a1733;stroke-width:.5}
.geomap .pulse{fill:none;stroke:#ffd36b;opacity:.6;animation:pul 2.2s ease-out infinite}
@keyframes pul{from{r:2;opacity:.6}to{r:10;opacity:0}}
.tip{position:fixed;z-index:50;background:#0d0b1a;color:#fff;border:1px solid #ffffff22;border-radius:8px;padding:5px 9px;font-size:.82rem;pointer-events:none;opacity:0;transition:opacity .1s;white-space:nowrap}
.tip.on{opacity:1}
</style>
<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>
<g id="i-tv" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="12" rx="1.5"/><path d="M8 20.5h8"/></g>
<g id="i-camera" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 8.5 16 5l2 6.5-12 3.6z"/><path d="M9 14.4V18H4.5M18.5 7l2 .5"/></g>
<g id="i-computer" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4.5" y="5" width="15" height="10" rx="1.5"/><path d="M2.5 19h19"/></g>
<g id="i-plug" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4"/></g>
<g id="i-wifi" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 10a12 12 0 0 1 17 0M6.8 13.4a7.4 7.4 0 0 1 10.4 0M10 16.7a3 3 0 0 1 4 0M12 19.5h.01"/></g>
<g id="i-phone" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/></g>
<g id="i-speaker" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="3" width="12" height="18" rx="2.5"/><circle cx="12" cy="14" r="3.2"/><path d="M12 7h.01"/></g>
<g id="i-printer" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M7 9V3.5h10V9M7 17H4V9h16v8h-3"/><path d="M7 14h10v6.5H7z"/></g>
<g id="i-unknown" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M8.5 9a3.5 3.5 0 1 1 5 3.2c-1 .5-1.5 1.1-1.5 2.3M12 18.5h.01"/></g>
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
      <button role="tab" data-tab="traffic">Traffic<span class="n" id="n-dns"></span></button>
      <button role="tab" data-tab="threats">Threats<span class="n" id="n-thr"></span></button>
    </div>
    <div class="key">
      <span><i style="background:var(--lit)"></i>normal</span>
      <span><i style="background:var(--look)"></i>look</span>
      <span><i style="background:var(--fix)"></i>fix</span>
      <span><i style="background:var(--act)"></i>open to anyone</span>
    </div>
  </div>
  <section id="overview"></section>
  <section id="devices" hidden></section>
  <section id="traffic" hidden></section>
  <section id="threats" hidden></section>
  <div class="note">One view of your home network: the devices on it, where they reach out, and anyone touching a decoy. Picket changes nothing and reads no passwords.</div>
</div>
<svg id="tip-holder" style="display:none"></svg>
<div id="tip" hidden></div>
<script>
{
const key = new URLSearchParams(location.search).get('k') || '';
const words={look:"Take a look",fix:"Fix when you can",act:"Do this now"};
const rank={look:0,fix:1,act:2};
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
const CENT={US:[39,-98],CA:[56,-106],MX:[23,-102],BR:[-10,-55],AR:[-34,-64],CL:[-30,-71],CO:[4,-73],PE:[-10,-76],GB:[54,-2],IE:[53,-8],FR:[46,2],DE:[51,10],NL:[52,5],BE:[50,4],LU:[49.8,6],CH:[47,8],AT:[47,14],IT:[42,13],ES:[40,-4],PT:[39,-8],SE:[62,15],NO:[62,10],FI:[64,26],DK:[56,10],PL:[52,19],CZ:[49.8,15],SK:[48.7,19],HU:[47,20],RO:[46,25],BG:[43,25],GR:[39,22],UA:[49,32],RU:[61,100],TR:[39,35],IL:[31,35],AE:[24,54],SA:[24,45],QA:[25,51],IN:[22,79],PK:[30,70],BD:[24,90],LK:[7,81],CN:[35,105],HK:[22.3,114],TW:[24,121],JP:[36,138],KR:[37,128],SG:[1.3,104],MY:[4,102],TH:[15,101],VN:[16,106],ID:[-2,118],PH:[13,122],AU:[-25,134],NZ:[-42,172],ZA:[-29,24],NG:[10,8],EG:[27,30],KE:[0,38],MA:[32,-6],IS:[65,-18],EE:[59,26],LV:[57,25],LT:[55,24],HR:[45,16],RS:[44,21],SI:[46,15]};
const gtip=el("div","tip");document.body.appendChild(gtip);
const moveTip=e=>{gtip.style.left=(e.clientX+12)+"px";gtip.style.top=(e.clientY+14)+"px";};
const showTip=(e,txt)=>{gtip.textContent=txt;gtip.classList.add("on");moveTip(e);};
const hideTip=()=>gtip.classList.remove("on");
const hoverable=(node,txt)=>{node.addEventListener("mouseenter",e=>showTip(e,txt));node.addEventListener("mousemove",moveTip);node.addEventListener("mouseleave",hideTip);};
function geomap(dns){
  const cs=(dns.countries||[]).filter(c=>CENT[c.domain]);
  if(!cs.length)return null;
  const NS="http://www.w3.org/2000/svg";
  const mk=(n,a)=>{const e=document.createElementNS(NS,n);for(const k in a)e.setAttribute(k,a[k]);return e;};
  const wrap=el("div","geowrap");
  const svg=mk("svg",{viewBox:"0 0 360 150",class:"geomap"});
  const px=lon=>lon+180, py=lat=>(85-lat)*150/140;
  for(let lon=-150;lon<=150;lon+=30)svg.appendChild(mk("line",{x1:px(lon),y1:0,x2:px(lon),y2:150,class:"grat"}));
  for(let lat=-45;lat<=75;lat+=30)svg.appendChild(mk("line",{x1:0,y1:py(lat),x2:360,y2:py(lat),class:"grat"}));
  const hc=CENT[homeCC]||[39,-98];const hx=px(hc[1]),hy=py(hc[0]);
  const max=Math.max(...cs.map(c=>c.count));
  cs.forEach(c=>{
    const ll=CENT[c.domain],x=px(ll[1]),y=py(ll[0]);
    const d=Math.hypot(x-hx,y-hy),mx=(hx+x)/2,my=(hy+y)/2-d*0.28;
    const arc=mk("path",{d:`M${hx} ${hy} Q${mx} ${my} ${x} ${y}`,class:"arc"});
    arc.style.strokeWidth=(0.6+c.count/max*1.6);svg.appendChild(arc);
    const dot=mk("circle",{cx:x,cy:y,r:1.3+c.count/max*2.8,class:"dot"});
    hoverable(dot,c.domain+" \u00b7 "+c.count+" lookup"+(c.count>1?"s":""));
    svg.appendChild(dot);
    svg.appendChild(Object.assign(mk("text",{x:x+2.4,y:y+1,class:"clab"}),{textContent:c.domain}));
  });
  svg.appendChild(mk("circle",{cx:hx,cy:hy,r:3,class:"pulse"}));
  const home=mk("circle",{cx:hx,cy:hy,r:2,class:"home"});hoverable(home,"Home \u00b7 "+homeCC);svg.appendChild(home);
  wrap.appendChild(svg);
  return wrap;
}
function icon(name){const ns="http://www.w3.org/2000/svg",svg=document.createElementNS(ns,"svg"),use=document.createElementNS(ns,"use");svg.setAttribute("viewBox","0 0 24 24");svg.setAttribute("aria-hidden","true");use.setAttribute("href","#i-"+name);svg.append(use);return svg;}

for(const b of document.querySelectorAll('.tabs button')){
  b.onclick=()=>{tab=b.dataset.tab;for(const x of document.querySelectorAll('.tabs button'))x.setAttribute('aria-selected',String(x===b));
    for(const id of ['overview','devices','traffic','threats'])document.getElementById(id).hidden=(id!==tab);};
}

function pane(v){
  const says=[v.name,v.kind,v.count>1?"x"+v.count:"",v.ip,v.ports&&v.ports.length?"ports "+v.ports.join(", "):"",v.level?words[v.level]:""].filter(Boolean).join(" · ");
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
    if(here.length){const fl=el("div","floor");fl.append(el("h3",null,f[0]));const ps=el("div","panes");here.forEach(d=>ps.append(pane(d)));fl.append(ps);wall.append(fl);}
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
  else{t.textContent=s.findings.length+" things to look at";sub.textContent="See the Threats tab.";}
  document.getElementById("n-dev").textContent=s.devices.length?" "+s.devices.length:"";
  document.getElementById("n-dns").textContent=(s.dns&&s.dns.total)?" "+s.dns.total:"";
  document.getElementById("n-thr").textContent=s.findings.length?" "+s.findings.length:"";
}

function overview(s){
  const o=document.getElementById("overview");o.textContent="";
  o.append(house(s.devices));
  const act=s.findings.filter(f=>f.level==="act").length,fix=s.findings.filter(f=>f.level==="fix").length;
  const tiles=el("div","tiles");const tile=(cls,n,label)=>{const d=el("div","tile "+cls);d.append(Object.assign(el("b"),{textContent:n}),el("span",null,label));return d;};
  tiles.append(tile("",s.devices.length,"devices"),tile("",s.dns?s.dns.total:0,"DNS lookups"),tile(act?"act":"",act,"need you now"),tile(fix?"fix":"",fix,"to fix"));
  o.append(tiles);
  const traps=el("div","traps");(s.traps||[]).forEach(p=>{const x=el("span","trap");x.append(el("i"),document.createTextNode("decoy on port "+p));traps.append(x);});
  if((s.traps||[]).length){const w=el("span","trap");w.append(document.createTextNode("watching since "+ago(s.since)));traps.append(w);}
  o.append(traps);
}

function devices(s){
  const d=document.getElementById("devices");d.textContent="";
  if(!s.devices.length){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No devices yet. "}),document.createTextNode("Set scan_cidr so picket lists your network, or this host can't scan (macOS blocks it)."));d.append(e);return;}
  d.append(house(s.devices));
  const list=el("div","devlist");
  [...s.devices].sort((a,b)=>(rank[b.level]??-1)-(rank[a.level]??-1)||a.ip.localeCompare(b.ip,undefined,{numeric:true})).forEach(v=>{
    const row=el("div","dev");row.append(pane(v));
    const mid=el("div");mid.append(Object.assign(el("b"),{textContent:(v.name||v.kind)+(v.count>1?" x"+v.count:"")}));
    mid.append(el("div","sub",(v.name?v.kind+"  ·  ":"")+(v.count>1?v.count+" devices":v.ip)+(v.ports&&v.ports.length?"  ·  ports "+v.ports.join(", "):"")+(v.lookups?"  ·  "+v.lookups+" lookups":"")));
    if(v.top&&v.top.length)mid.append(el("div","sub","reaches "+v.top.map(x=>x.domain).slice(0,4).join(", ")));
    row.append(mid);row.append(v.level?el("span","flag "+v.level,words[v.level]):v.new?el("span","flag look","New"):el("span","sub",ago(v.last)));
    list.append(row);
  });
  d.append(list);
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
  dns.top.forEach(x=>{const b=el("div","dombar");const track=el("div","track");const fill=el("div","fill");fill.style.width=(x.count/max*100)+"%";fill.append(el("div","dom",x.domain));track.append(fill);b.append(track,el("div","c",String(x.count)));t.append(b);});
  if(dns.countries&&dns.countries.length){t.append(el("h3","sec","Top countries"));const cmax=Math.max(1,...dns.countries.map(x=>x.count));dns.countries.forEach(x=>{const flag=x.domain.length===2?x.domain.toUpperCase().replace(/./g,c=>String.fromCodePoint(0x1F1E6+c.charCodeAt(0)-65)):"";const b=el("div","dombar");const track=el("div","track");const fill=el("div","fill");fill.style.width=(x.count/cmax*100)+"%";fill.append(el("div","dom",flag+" "+x.domain));track.append(fill);b.append(track,el("div","c",String(x.count)));t.append(b);});}
  t.append(el("h3","sec","Recent lookups"));
  const feed=el("div","feed");(dns.recent||[]).forEach(l=>{const row=el("div",l.blocked?"blocked":"");row.append(el("span","ip",l.client),el("span","d",l.domain),l.blocked?el("span","blk","blocked"):el("span",null,ago(l.ts)));feed.append(row);});
  t.append(feed);
}

function threats(s){
  const t=document.getElementById("threats");t.textContent="";
  if(!s.findings.length){const e=el("div","empty");e.append(Object.assign(el("b"),{textContent:"No threats. "}),document.createTextNode("Nothing has touched a decoy or opened a risky door."));t.append(e);return;}
  [...s.findings].sort((a,b)=>(b.ts||0)-(a.ts||0)).forEach(f=>{const c=el("div","card "+f.level);c.append(el("div","lvl",words[f.level]),el("h3",null,f.title));if(f.explain)c.append(el("div","ex",f.explain));const ev=el("div","ev");(f.evidence||[]).forEach(e=>ev.append(el("div",null,"• "+e)));c.append(ev);
    t.append(c);});
}

const tip=document.getElementById("tip");
function showName(e){const at=e.target.closest?.(".pane[aria-label]");tip.hidden=!at||e.type==="focusout";if(tip.hidden)return;const box=at.getBoundingClientRect();tip.textContent=at.getAttribute("aria-label");tip.style.left=Math.min(innerWidth-130,Math.max(130,box.left+box.width/2))+"px";tip.style.top=box.top-8+"px";}
for(const k of ["pointerover","focusin","focusout"])document.addEventListener(k,showName);
addEventListener("scroll",()=>tip.hidden=true,true);

function render(s){s.findings=s.findings||[];s.devices=s.devices||[];homeCC=(s.home&&CENT[s.home])?s.home:"US";header(s);overview(s);devices(s);traffic(s);threats(s);}

let timer;
async function tick(){clearTimeout(timer);
  try{const s=await (await fetch("/state",{headers:{"X-Picket-Key":key}})).json();render(s);}
  catch(e){document.getElementById("title").textContent="Picket has stopped";document.getElementById("sub").textContent="Start it again to watch your network.";}
  timer=setTimeout(tick,3000);
}
tick();
}
</script>
</html>"##;
