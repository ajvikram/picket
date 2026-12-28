use crate::engine::{Shared, State};
use axum::extract::State as AxState;
use axum::response::Html;
use axum::routing::get;
use axum::{Json, Router};

/// Serves the local page and a JSON view of the current state. Bind stays on
/// loopback by default so nothing is exposed off this machine.
pub async fn serve(bind: &str, shared: Shared) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/", get(index))
        .route("/state", get(state))
        .with_state(shared);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn index() -> Html<&'static str> {
    Html(PAGE)
}

async fn state(AxState(shared): AxState<Shared>) -> Json<State> {
    Json(shared.read().await.clone())
}

const PAGE: &str = r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Picket</title>
<style>
body{margin:0;background:#1c102a;color:#fff;font:16px/1.5 ui-rounded,system-ui,sans-serif}
.wrap{max-width:820px;margin:0 auto;padding:24px}
h1{font-size:1.8rem}
.f{background:#2a1a3f;border-radius:12px;padding:14px 16px;margin:12px 0;border-left:5px solid #a9d6ff}
.f.fix{border-color:#ff9d2e}.f.act{border-color:#ff4b2b}
.lvl{font-size:.8rem;text-transform:uppercase;letter-spacing:.05em;color:#cbbcdc}
.ex{color:#cbbcdc;margin-top:6px}
.ev{color:#8f7aa8;font-size:.9rem}
small{color:#8f7aa8}
</style>
<div class="wrap">
<h1>Picket</h1>
<p><small>Decoys and detectors watch your network. Anything that touches a decoy shows up below.</small></p>
<div id="out"></div>
</div>
<script>
const words={look:"Take a look",fix:"Fix when you can",act:"Do this now"};
async function tick(){
  try{
    const s=await (await fetch("/state")).json();
    const out=document.getElementById("out");
    if(!s.findings.length){out.innerHTML='<p><small>Nothing yet. '+s.devices.length+' devices seen.</small></p>';}
    else{out.innerHTML=s.findings.slice().reverse().map(f=>{
      const ev=f.evidence.map(e=>'<div class="ev">• '+esc(e)+'</div>').join('');
      const ex=f.explain?'<div class="ex">'+esc(f.explain)+'</div>':'';
      return '<div class="f '+f.level+'"><div class="lvl">'+words[f.level]+'</div><b>'+esc(f.title)+'</b>'+ex+ev+'</div>';
    }).join('');}
  }catch(e){}
  setTimeout(tick,3000);
}
function esc(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML;}
tick();
</script>
</html>"#;
