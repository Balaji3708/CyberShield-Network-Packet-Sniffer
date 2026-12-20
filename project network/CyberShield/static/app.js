async function control(action){
  const r=await fetch('/api/'+action,{method:'POST'}); const d=await r.json();
  document.getElementById('notice').textContent=d.message; refresh();
}
async function clearData(){
  if(!confirm('Delete locally stored packet metadata and alerts?'))return;
  await fetch('/api/clear',{method:'POST'}); refresh();
}
function cell(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function refresh(){
  try{
    const d=await (await fetch('/api/stats')).json();
    ['packets','tcp','udp','icmp','alerts'].forEach(k=>document.getElementById(k).textContent=d[k]??0);
    const live=!!d.running;
    document.getElementById('status').textContent=live?'CAPTURING':'STOPPED';
    document.querySelector('.status').classList.toggle('live',live);
    document.getElementById('error').textContent=d.last_error?'Capture error: '+d.last_error:'';
    document.getElementById('packetRows').innerHTML=d.recent_packets.length?d.recent_packets.map(p=>
      `<tr><td>${cell(p.captured_at)}</td><td>${cell(p.src_ip)}</td><td>${cell(p.dst_ip)}</td><td><span class="pill">${cell(p.protocol)}</span></td><td>${cell(p.src_port)}</td><td>${cell(p.dst_port)}</td><td>${cell(p.packet_size)}</td></tr>`).join(''):'<tr><td colspan="7" class="empty">No packets captured yet</td></tr>';
    document.getElementById('alertRows').innerHTML=d.recent_alerts.length?d.recent_alerts.map(a=>
      `<tr><td>${cell(a.created_at)}</td><td class="${a.severity==='High'?'high':'medium'}">${cell(a.severity)}</td><td>${cell(a.source_ip)}</td><td>${cell(a.alert_type)}</td><td>${cell(a.description)}</td></tr>`).join(''):'<tr><td colspan="5" class="empty">No alerts yet</td></tr>';
  }catch(e){document.getElementById('error').textContent='Dashboard connection error: '+e;}
}
refresh();setInterval(refresh,1500);