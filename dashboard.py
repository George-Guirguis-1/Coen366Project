import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote


# Builds a JSON-friendly snapshot of the server state for the dashboard.
def snapshot(server):
    with server.store.lock:
        users = {n: {k: u[k] for k in ("role", "ip", "udp_port", "tcp_port", "subscriptions", "registered_at")}
                 | {"authenticated": u.get("authenticated", False)} for n, u in server.users.items()}
        incidents = {}
        for key, inc in server.incidents.items():
            item = {k: inc.get(k) for k in ("publisher", "category", "location", "severity", "version", "title", "description",
                                            "status", "attachment", "created_at", "close_reason")}
            for k in ("title", "description", "attachment", "close_reason"):
                if item.get(k):
                    item[k] = unquote(item[k]).replace("_", " ")
            item["sources"] = inc.get("sources", [])
            item["deliveries"] = server.store.data["deliveries"].get(key, {})
            incidents[key] = item
        reports = dict(server.store.data["status_reports"])
    return {"started": server.started, "users": users, "incidents": incidents, "status_reports": reports,
            "stats": server.stats.snapshot(), "rtt": server.retx.snapshot(),
            "queues": {"jobs": server.work.size(), "datagrams": server.outbox.size()},
            "features": {"auth": server.auth_mode, "tls": bool(server.tls), "smart_retx": server.smart}}


# Starts the read-only dashboard web server in a background thread.
def start_dashboard(server, host, port):
    class Handler(BaseHTTPRequestHandler):
        # Serves the page or the JSON state.
        def do_GET(self):
            if self.path == "/api/state":
                body, kind = json.dumps(snapshot(server)).encode("utf-8"), "application/json"
            elif self.path in ("/", "/index.html"):
                body, kind = PAGE.encode("utf-8"), "text/html; charset=utf-8"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        # Keeps HTTP requests out of the protocol log.
        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>CENRS Incident Dashboard</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{--bg:#f6f6f4;--card:#fff;--ink:#0b0b0b;--muted:#5f5f5f;--line:#e7e7e7;--axis:#c2c2c2;
--crit:#dc3c3d;--warn:#fbb315;--info:#3b7dd8;--good:#0aac23;--closed:#8a8a8a;--bldg:#ecebe6}
@media (prefers-color-scheme:dark){:root{--bg:#111;--card:#191919;--ink:#f2f2f2;--muted:#a3a3a3;--line:#303030;--axis:#474747;--bldg:#262626}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{display:flex;align-items:baseline;gap:16px;padding:16px 24px;border-bottom:1px solid var(--line);flex-wrap:wrap}
h1{font-size:18px;margin:0}h2{font-size:14px;margin:0 0 10px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.pill{font-size:12px;padding:2px 8px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
main{display:grid;grid-template-columns:minmax(360px,1.1fr) 1fr;gap:16px;padding:16px 24px}
@media (max-width:900px){main{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;overflow:auto}
.tiles{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:12px}.tile{flex:1;min-width:110px}
.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.tile span{color:var(--muted);font-size:12px}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--muted);font-size:12px}
.sev{display:inline-flex;align-items:center;gap:6px;font-weight:600;font-size:12px}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.CRITICAL .dot{background:var(--crit)}.WARNING .dot{background:var(--warn)}.INFO .dot{background:var(--info)}.CLOSED .dot{background:var(--closed)}
svg text{font:600 12px system-ui,sans-serif;fill:var(--ink)}svg .sub{font-weight:400;fill:var(--muted);font-size:11px}
.bldg{fill:var(--bldg);stroke:var(--axis);stroke-width:1.5}.campus{fill:none;stroke:var(--axis);stroke-dasharray:6 5;stroke-width:1.5}
.marker{stroke:var(--card);stroke-width:2}.pulse{animation:p 1.4s ease-out infinite;transform-box:fill-box;transform-origin:center}
@keyframes p{0%{opacity:.7;transform:scale(1)}100%{opacity:0;transform:scale(2.6)}}
@media (prefers-reduced-motion:reduce){.pulse{animation:none;opacity:.25}}
.banner{display:none;margin-bottom:10px;padding:8px 12px;border-radius:8px;border:1px solid var(--crit);font-weight:600}
.muted{color:var(--muted)}.full{grid-column:1/-1}.tag{font-size:11px;border:1px solid var(--line);border-radius:4px;padding:0 4px;margin-right:4px}
#tip{position:fixed;pointer-events:none;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 10px;box-shadow:0 4px 14px rgba(0,0,0,.15);display:none;max-width:280px;font-size:12px}
</style></head><body>
<header><h1>CENRS Incident Dashboard</h1><span class="pill" id="features"></span><span class="muted" id="updated"></span></header>
<main>
<section class="card"><h2>Campus map</h2><div class="banner" id="banner"></div>
<svg id="map" viewBox="0 0 560 360" width="100%" role="img" aria-label="Campus map of active incidents">
<rect class="campus" x="20" y="30" width="330" height="300" rx="14"/><text x="34" y="52">SGW campus</text>
<rect class="bldg" x="50" y="80" width="120" height="90" rx="6"/><text x="64" y="104">HALL</text><text class="sub" x="64" y="120">Hall Building</text>
<rect class="bldg" x="200" y="80" width="120" height="90" rx="6"/><text x="214" y="104">EV</text><text class="sub" x="214" y="120">Engineering &amp; VA</text>
<rect class="bldg" x="125" y="210" width="130" height="90" rx="6"/><text x="139" y="234">JMSB</text><text class="sub" x="139" y="250">Molson School</text>
<rect class="campus" x="380" y="30" width="160" height="300" rx="14"/><text x="394" y="52">LOYOLA campus</text>
<rect class="bldg" x="400" y="120" width="120" height="110" rx="6"/><text x="414" y="144">LOYOLA</text>
<g id="markers"></g></svg>
<div class="muted" style="font-size:12px;margin-top:6px"><span class="sev CRITICAL"><i class="dot"></i>Critical</span> &nbsp;
<span class="sev WARNING"><i class="dot"></i>Warning</span> &nbsp;<span class="sev INFO"><i class="dot"></i>Info</span> &nbsp; Active incidents only. SGW marks the whole downtown campus, ALL the whole university.</div>
</section>
<section class="card"><h2>Overview</h2><div class="tiles" id="tiles"></div><h2 style="margin-top:12px">Active incidents</h2><table id="active"></table></section>
<section class="card"><h2>Delivery of acknowledged messages</h2><table id="deliv"></table></section>
<section class="card"><h2>Safety status reports</h2><table id="reports"></table></section>
<section class="card"><h2>Registered users</h2><table id="users"></table></section>
<section class="card"><h2>Delivery statistics</h2><table id="stats"></table><div class="muted" id="queues" style="margin-top:8px;font-size:12px"></div></section>
</main><div id="tip"></div>
<script>
const SPOT={HALL:[110,145],EV:[260,145],JMSB:[190,275],LOYOLA:[460,185],SGW:[300,300]};
const COLOR={CRITICAL:'var(--crit)',WARNING:'var(--warn)',INFO:'var(--info)'};
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const sev=s=>`<span class="sev ${esc(s)}"><i class="dot"></i>${esc(s)}</span>`;
const row=(cells,h)=>'<tr>'+cells.map(c=>h?`<th>${c}</th>`:`<td>${c}</td>`).join('')+'</tr>';
const tip=document.getElementById('tip');
function render(d){
  const inc=Object.entries(d.incidents);const active=inc.filter(([,i])=>i.status==='ACTIVE');
  document.getElementById('features').textContent=`auth ${d.features.auth} · TLS ${d.features.tls?'on':'off'} · smart retx ${d.features.smart_retx?'on':'off'}`;
  document.getElementById('updated').textContent='Updated '+new Date().toLocaleTimeString();
  const crit=active.filter(([,i])=>i.severity==='CRITICAL').length;
  const help=Object.values(d.status_reports).filter(s=>s==='NEED_HELP').length;
  let unconf=0;inc.forEach(([,i])=>Object.values(i.deliveries).forEach(v=>Object.values(v).forEach(s=>{if(s==='UNCONFIRMED')unconf++})));
  document.getElementById('tiles').innerHTML=[['Active incidents',active.length],['Critical',crit],['Need help',help],['Unconfirmed deliveries',unconf],['Users',Object.keys(d.users).length]]
    .map(([l,v])=>`<div class="tile"><b>${v}</b><span>${l}</span></div>`).join('');
  const all=active.filter(([,i])=>i.location==='ALL');const b=document.getElementById('banner');
  b.style.display=all.length?'block':'none';b.innerHTML=all.map(([k,i])=>`${sev(i.severity)} &nbsp;${esc(k)} campus-wide: ${esc(i.title)}`).join('<br>');
  const per={};active.filter(([,i])=>SPOT[i.location]).forEach(e=>(per[e[1].location]=per[e[1].location]||[]).push(e));
  let m='';for(const [loc,list] of Object.entries(per)){list.sort((a,b)=>['CRITICAL','WARNING','INFO'].indexOf(a[1].severity)-['CRITICAL','WARNING','INFO'].indexOf(b[1].severity));
    list.forEach(([k,i],n)=>{const [x,y]=SPOT[loc];const cx=x-((list.length-1)*11)+n*22;
      if(i.severity==='CRITICAL')m+=`<circle class="pulse" cx="${cx}" cy="${y}" r="9" fill="${COLOR.CRITICAL}"/>`;
      m+=`<circle class="marker" data-k="${esc(k)}" cx="${cx}" cy="${y}" r="9" fill="${COLOR[i.severity]}"/>`;});}
  const g=document.getElementById('markers');g.innerHTML=m;
  g.querySelectorAll('.marker').forEach(el=>{const i=d.incidents[el.dataset.k];
    el.onmousemove=e=>{tip.style.display='block';tip.style.left=(e.clientX+14)+'px';tip.style.top=(e.clientY+14)+'px';
      tip.innerHTML=`<b>${esc(el.dataset.k)}</b> v${i.version} ${sev(i.severity)}<br>${esc(i.category)} at ${esc(i.location)}<br>${esc(i.title)}: ${esc(i.description)}<br><span class="muted">by ${esc(i.publisher)}</span>`;};
    el.onmouseleave=()=>tip.style.display='none';});
  document.getElementById('active').innerHTML=row(['ID','Severity','Where','Title','Ver','Attachment'],1)+
    (active.map(([k,i])=>row([esc(k),sev(i.severity),esc(i.category)+' / '+esc(i.location),esc(i.title)+'<div class="muted">'+esc(i.description)+'</div>',i.version,
      i.attachment&&i.attachment!=='NONE'?esc(i.attachment)+(i.sources.length?`<div class="muted">also cached by ${esc(i.sources.join(', '))}</div>`:''):'-'])).join('')||row(['<span class="muted">No active incidents</span>','','','','','']));
  let dl=row(['Incident','Version','Client','Status'],1);
  inc.forEach(([k,i])=>Object.entries(i.deliveries).forEach(([v,r])=>Object.entries(r).forEach(([n,s])=>{dl+=row([esc(k),v,esc(n),`<span class="tag">${esc(s)}</span>`])})));
  document.getElementById('deliv').innerHTML=dl;
  document.getElementById('reports').innerHTML=row(['Incident','User','Status'],1)+Object.entries(d.status_reports).map(([k,s])=>{const [a,n]=k.split('|');return row([esc(a),esc(n),`<span class="tag">${esc(s)}</span>`])}).join('');
  document.getElementById('users').innerHTML=row(['Name','Role','Endpoint','Subscriptions','Auth'],1)+Object.entries(d.users).sort().map(([n,u])=>row([esc(n),esc(u.role),`${esc(u.ip)}:${u.udp_port}/${u.tcp_port}`,u.subscriptions.map(s=>esc(s.join('/'))).join(', ')||'-',u.authenticated?'yes':'-'])).join('');
  document.getElementById('stats').innerHTML=row(['Message','Sent','Retx','ACKed','Late','Unconfirmed','Avg ACK ms','Max ACK ms'],1)+Object.entries(d.stats).map(([k,s])=>row([esc(k),s.sent,s.retransmissions,s.acked,s.late_acks,s.unconfirmed,s.avg_ack_ms??'-',s.max_ack_ms??'-'])).join('');
  document.getElementById('queues').textContent=`Queued jobs ${d.queues.jobs}, queued datagrams ${d.queues.datagrams}. `+Object.entries(d.rtt).map(([n,r])=>`${n}: RTT ${r.srtt_ms} ms, timeout ${r.rto_ms} ms`).join(' · ');
}
async function tick(){try{render(await (await fetch('/api/state')).json())}catch(e){document.getElementById('updated').textContent='Server unreachable'}}
tick();setInterval(tick,2000);
</script></body></html>"""
