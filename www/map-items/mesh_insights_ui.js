// Passive mesh observations and explicit administrator diagnostics.
(function () {
 let snapshot = {observations:{}}, map, nodes = [], layer, enabled = false, dialog, selected, busy = false;
 const endpoint = '/map-items/api_mesh_insights.php';
 const el = (tag, text) => { const e = document.createElement(tag); if (text != null) e.textContent = text; return e; };
 const id = n => typeof n === 'number' ? '!' + (n >>> 0).toString(16).padStart(8,'0') : String(n || '').toLowerCase();
 const age = t => { const s = Math.max(0,Math.floor(Date.now()/1000-Number(t))); return !t ? 'unknown' : s < 60 ? s+'s ago' : s < 3600 ? Math.floor(s/60)+'m ago' : Math.floor(s/3600)+'h ago'; };
 function links() {
  if (!layer) return;
  layer.clearLayers();
  if (!enabled) return;
  const pos = new Map();
  nodes.forEach(n => { if (n.latitude != null && n.longitude != null && Number.isFinite(+n.latitude) && Number.isFinite(+n.longitude)) pos.set(id(n.node_id),[+n.latitude,+n.longitude]); });
  const seen = new Set();
  Object.entries(snapshot.observations || {}).forEach(([src,o]) => {
   if (!o.neighbors) return;
   (o.neighbors.data.neighbors || []).forEach(n => {
    const dst = id(n.nodeId), key = [src,dst].sort().join(':');
    if (src === dst || seen.has(key) || !pos.has(src) || !pos.has(dst)) return;
    const t = n.lastRxTime || o.neighbors.at, stale = Date.now()/1000-t > 43200;
    L.polyline([pos.get(src),pos.get(dst)],{color:stale?'#64748b':'#38bdf8',weight:2,opacity:stale?0.4:0.8,dashArray:'5 6'})
     .bindTooltip(el('span',src+' reports '+dst+' · SNR '+(n.snr ?? '?')+' · '+age(t))).addTo(layer);
    seen.add(key);
   });
  });
 }
 document.addEventListener('gb-mesh-map', e => {
  map=e.detail.map; nodes=e.detail.nodes;
  if (!layer) {
   layer=L.layerGroup().addTo(map);
   const control=L.control({position:'topright'});
   control.onAdd=() => {
    const label=el('label'); label.style.cssText='background:white;color:#17212b;padding:6px;border-radius:4px;display:block';
    const check=el('input'); check.type='checkbox'; check.onchange=()=>{enabled=check.checked;links();};
    label.append(check,document.createTextNode(' Reported links')); L.DomEvent.disableClickPropagation(label); return label;
   };
   control.addTo(map);
  }
  links();
 });
 const recentSeconds = () => Math.max(60, Number(window.GB_MAP_CFG?.staleNodeMinutes || 120) * 60);
 const fresh = t => Number(t) > 0 && Date.now()/1000 - Number(t) <= recentSeconds();
 const value = (v, unit='') => v == null || v === '' ? '—' : String(v) + unit;
 function renderHealth() {
  const target=document.getElementById('gb-mesh-summary');
  if (!target) return;
  const all=new Map(Object.entries(snapshot.nodes || {}));
  Object.keys(snapshot.observations || {}).forEach(id=>{if(!all.has(id)) all.set(id,{});});
  const rows=[...all.entries()].sort((a,b)=>Number(b[1].lastHeard || 0)-Number(a[1].lastHeard || 0));
  const recent=rows.filter(([,n])=>fresh(n.lastHeard)).length;
  const reported=rows.filter(([id])=>snapshot.observations?.[id]?.telemetry?._observed?.deviceMetrics ||
    snapshot.observations?.[id]?.telemetry?.data?._observed?.deviceMetrics).length;
  const neighbors=rows.filter(([id])=>snapshot.observations?.[id]?.neighbors).length;
  target.textContent=rows.length+' known nodes · '+recent+' recently heard · '+(rows.length-recent)+
    ' stale or unknown · '+reported+' with device metrics · '+neighbors+' neighbor reports';
  const gateway=document.getElementById('gb-mesh-gateway');
  gateway.replaceChildren();
  const g=snapshot.gateway || {}, stamp=Date.parse(g.generated_at || '')/1000;
  const current=Number.isFinite(stamp) && Date.now()/1000-stamp < 600;
  gateway.append(el('h3','Gateway radio'), el('p',
    (current ? (g.connected === true ? 'Connected' : g.connected === false ? 'Disconnected' : 'Unknown') :
      'Connection state unknown or stale')+' · snapshot '+age(stamp)));
  if(g.node_id || g.firmware || g.preset) gateway.append(el('p',
    'Node '+value(g.node_id)+' · firmware '+value(g.firmware)+' · preset '+value(g.preset)));
  const host=document.getElementById('gb-mesh-node-health');
  const filter=(document.getElementById('gb-mesh-filter')?.value || '').trim().toLowerCase();
  const onlyRecent=document.getElementById('gb-mesh-recent')?.checked;
  host.replaceChildren();
  const table=el('table'); table.style.cssText='width:100%;border-collapse:collapse;text-align:left;white-space:nowrap';
  const head=el('thead'), hr=el('tr');
  ['Node','Last heard','SNR (dB)','Hops','Battery','Voltage','Channel use','TX airtime','Device metrics','Neighbors'].forEach(label=>{
   const th=el('th',label); th.scope='col'; th.style.cssText='padding:0.5rem;border-bottom:1px solid #64748b'; hr.append(th);
  });
  head.append(hr); table.append(head);
  const body=el('tbody'); let count=0;
  rows.forEach(([id,n])=>{
   if(filter && !(id+' '+(n.name || '')).toLowerCase().includes(filter)) return;
   if(onlyRecent && !fresh(n.lastHeard)) return;
   count++;
   const obs=snapshot.observations?.[id] || {}, t=obs.telemetry, m=t?.data?.deviceMetrics || {};
   const metricAt=t?.data?._observed?.deviceMetrics;
   const tr=el('tr'), name=el('td'), button=el('button',(n.name ? n.name+' · ' : '')+id);
   button.type='button'; button.className='gb-mesh-node'; button.dataset.nodeId=id; name.append(button); tr.append(name);
   const battery=m.batteryLevel == null ? '—' : Number(m.batteryLevel)>100 ? 'External power' : value(m.batteryLevel,'%');
   [age(n.lastHeard)+(n.lastHeard && !fresh(n.lastHeard) ? ' (stale)' : ''),
    value(n.snr),value(n.hopsAway),battery,value(m.voltage,' V'),value(m.channelUtilization,'%'),
    value(m.airUtilTx,'%'),metricAt ? age(metricAt)+(!fresh(metricAt) ? ' (stale)' : '') : '—',
    obs.neighbors ? (obs.neighbors.data.neighbors || []).length+' · '+age(obs.neighbors.at) : '—'
   ].forEach(v=>tr.append(el('td',v)));
   [...tr.children].forEach(td=>{td.style.cssText='padding:0.5rem;border-bottom:1px solid #475569';});
   body.append(tr);
  });
  table.append(body); host.append(table);
  if(!count) host.append(el('p','No nodes match the current view.'));
 }
 const timestamp = t => {
  if (!Number.isFinite(Number(t)) || Number(t)<=0) return 'Unknown time';
  const d=new Date(Number(t)*1000);
  return Number.isFinite(d.getTime()) ? d.toLocaleString() : 'Unknown time';
 };
 let deliveryLimit=25;
 const openHistory=new Set();
 function renderDelivery() {
  const box=document.getElementById('gb-delivery-history');
  if (!box) return;
  const summary=document.getElementById('gb-delivery-summary'), more=document.getElementById('gb-delivery-more');
  const seconds=Number(document.getElementById('gb-delivery-window').value);
  const counts=snapshot.health?.[seconds];
  if (!snapshot.history || !counts) {
   summary.textContent='Delivery history is unavailable.'; box.replaceChildren(); more.hidden=true; return;
  }
  const groups=[['confirmed','Destination acknowledged'],['pending','Pending'],['unconfirmed','Unconfirmed'],
   ['issue','Errors or timeouts'],['other','Other']];
  const total=Object.values(counts).reduce((a,b)=>a+Number(b),0);
  summary.replaceChildren();
  const stats=el('div'); stats.style.cssText='display:flex;gap:0.6rem;flex-wrap:wrap;margin:0.75rem 0';
  groups.forEach(([key,label])=>{
   if(key==='other' && !counts[key]) return;
   const card=el('div'); card.style.cssText='border:1px solid #64748b;border-radius:6px;padding:0.5rem 0.8rem';
   card.append(el('strong',String(counts[key] || 0)),el('div',label)); stats.append(card);
  });
  summary.append(el('p',total+' packets with activity in this period'),stats);
  const filter=(document.getElementById('gb-delivery-filter').value || '').trim().toLowerCase();
  const group=document.getElementById('gb-delivery-outcome').value;
  const cutoff=Date.now()/1000-seconds;
  const rows=snapshot.history.filter(h=>Number(h.updated)>=cutoff &&
   (group==='all' || h.outcome?.[1]===group) &&
   [h.destination,h.body,h.status,h.outcome?.[0]].join(' ').toLowerCase().includes(filter));
  box.querySelectorAll('details[data-history-id]').forEach(d=>{
   if(d.open) openHistory.add(d.dataset.historyId); else openHistory.delete(d.dataset.historyId);
  });
  box.replaceChildren();
  const shown=el('p','Showing '+Math.min(deliveryLimit,rows.length)+' matching records from the latest 200 packets.');
  box.append(shown);
  rows.slice(0,deliveryLimit).forEach(h=>{
   const item=el('details'); item.dataset.historyId=String(h.id); item.open=openHistory.has(String(h.id));
   item.style.cssText='border-bottom:1px solid #64748b;padding:0.6rem 0';
   const state=h.outcome || ['Unknown','other','No interpretation is available.'];
   const destination=h.destination==='^all'?'Broadcast':h.destination;
   item.append(el('summary',state[0]+' · '+destination+' · '+timestamp(h.updated)));
   item.append(el('p',state[2]));
   const text=el('p',h.body); text.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere'; item.append(text);
   const events=Array.isArray(h.events)?h.events:[];
   item.append(el('p','Packet #'+h.id+' · '+events.filter(e=>e.status==='retry_queued').length+' retries recorded'));
   const list=el('ol'); list.style.cssText='padding-left:1.5rem;list-style:decimal';
   const labels={queued:'Queued',retry_queued:'Retry queued',awaiting_ack:'Awaiting acknowledgment',
    destination_ack:'Destination acknowledged',relay_heard:'Relay heard',radio_accepted:'Radio accepted',
    failed_attempt:'Attempt failed',send_error:'Send error',ack_timeout:'Acknowledgment timed out',gave_up:'Retries exhausted'};
   events.forEach(ev=>{
    const detail=ev.detail && ev.detail!=='NONE' ? ' · '+ev.detail : '';
    list.append(el('li',timestamp(ev.at)+' · '+(labels[ev.status] || ev.status || 'Unknown')+detail));
   });
   item.append(list); box.append(item);
  });
  if(!rows.length) box.append(el('p','No matching records in the available history.'));
  more.hidden=rows.length<=deliveryLimit;
  more.textContent='Show more ('+Math.min(deliveryLimit,rows.length)+' of '+rows.length+')';
 }
 document.addEventListener('input',e=>{
  if(e.target.id==='gb-mesh-filter' || e.target.id==='gb-mesh-recent') renderHealth();
  if(['gb-delivery-filter','gb-delivery-outcome','gb-delivery-window'].includes(e.target.id)) {
   deliveryLimit=25; renderDelivery();
  }
 });
 document.addEventListener('click',e=>{
  if(e.target.id==='gb-delivery-more') {deliveryLimit+=25; renderDelivery();}
 });
 function summary() { renderHealth(); renderDelivery(); }
 function details() {
  const body=dialog.querySelector('section'); body.replaceChildren(el('h3','Mesh details · '+selected));
  const o=snapshot.observations?.[selected] || {}, tele=o.telemetry?.data || {}, m=tele.deviceMetrics || {};
  body.append(el('p',o.telemetry?'Telemetry received '+age(o.telemetry.at):'No telemetry received.'));
  const labels={batteryLevel:'Battery',voltage:'Voltage',channelUtilization:'Channel utilization',airUtilTx:'Transmit airtime',uptimeSeconds:'Uptime (s)'};
  if(tele._observed?.deviceMetrics) body.append(el('p','Device metrics '+age(tele._observed.deviceMetrics))); 
  Object.entries(labels).forEach(([k,l])=>{if(m[k]!=null) body.append(el('div',l+': '+m[k]+(['batteryLevel','channelUtilization','airUtilTx'].includes(k)?'%':k==='voltage'?' V':'')));});
  ['environmentMetrics','airQualityMetrics'].forEach(k=>{if(tele[k]) body.append(el('p',k+' · '+age(tele._observed?.[k])+': '+Object.entries(tele[k]).map(([a,b])=>a+' '+b).join(', ')));});
  if(o.neighbors) body.append(el('p','Neighbor report '+age(o.neighbors.at)+' · '+(o.neighbors.data.neighbors || []).map(n=>id(n.nodeId)).join(', ')));
  if(o.trace) {
   body.append(el('p','Trace received '+age(o.trace.at)));
   body.append(el('p','Outward hops: '+(o.trace.data.route || []).map(id).join(' → ')));
   body.append(el('p','Return hops: '+(o.trace.data.routeBack || []).map(id).join(' → ')));
  }
  if(snapshot.can_trace) {
   const b=el('button','Request trace'); b.type='button';
   b.onclick=async()=> {
    b.disabled=true;
    try {
     const r=await fetch(endpoint,{method:'POST',body:new URLSearchParams({node_id:selected,csrf_token:window.GB_MAP_CFG.csrfToken})});
     const d=await r.json(); body.append(el('p',r.ok && d.queued?'Request queued. Reopen details to see a response.':d.error || 'Request failed.'));
    } catch (_) {body.append(el('p','Could not queue request.'));}
    setTimeout(()=>{b.disabled=false;},35000);
   }; body.append(b);
  }
 }
 async function refresh() {
  if(busy) return;
  busy=true;
  try {
   const r=await fetch(endpoint,{cache:'no-store'}); if(!r.ok) throw Error();
   snapshot=await r.json(); summary(); links();
  } catch (_) {const s=document.getElementById('gb-mesh-summary'); if(s) s.textContent='Mesh observations unavailable.';}
  finally {busy=false;}
 }
 document.addEventListener('click',e=>{
  const b=e.target.closest('.gb-mesh-node'); if(!b) return;
  selected=b.dataset.nodeId;
  if(!dialog) {
   dialog=el('dialog'); dialog.style.cssText='max-width:90%;color:#17212b;background:white;padding:1em;border-radius:8px';
   const close=el('button','Close'); close.type='button'; close.onclick=()=>dialog.close();
   dialog.append(el('section'),close); document.body.append(dialog);
  }
  details(); dialog.showModal(); refresh().then(()=>{if(dialog.open) details();});
 });
 function tick(){if(document.visibilityState==='visible' && !dialog?.open) refresh();}
 if(document.readyState==='loading') document.addEventListener('DOMContentLoaded',tick); else tick();
 setInterval(tick,30000);
})();
