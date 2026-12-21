const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const api = async (url, options={}) => {
  const res = await fetch(url, {headers:{'Content-Type':'application/json'}, ...options});
  const data = await res.json().catch(()=>({detail:'Unexpected server response'}));
  if(!res.ok) throw new Error(data.detail || 'Request failed');
  return data;
};
function toast(msg){const el=$('#toast');el.textContent=msg;el.classList.add('show');setTimeout(()=>el.classList.remove('show'),2600)}
function escapeHtml(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function badge(v){return `<span class="badge ${String(v).toLowerCase()}">${escapeHtml(v)}</span>`}
function time(v){try{return new Date(v).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'})}catch{return v}}
function go(page){
  $$('.page').forEach(x=>x.classList.toggle('active',x.id==='page-'+page));
  $$('.nav-link').forEach(x=>x.classList.toggle('active',x.dataset.page===page));
  const names={overview:'Security overview',scanner:'Input scanner',logs:'Security logs',attacklab:'Attack simulation lab',output:'Output scanner',policy:'Policy settings'};
  $('#pageTitle').textContent=names[page]||'PromptShield';$('#crumb').textContent=page.toUpperCase();
  $('#sidebar').classList.remove('open');
  if(page==='overview') refreshDashboard(); if(page==='logs') loadLogs(); if(page==='policy') loadPolicy();
}
$$('.nav-link').forEach(b=>b.addEventListener('click',()=>go(b.dataset.page)));
$$('[data-go]').forEach(b=>b.addEventListener('click',()=>go(b.dataset.go)));
$('#menuBtn').addEventListener('click',()=>$('#sidebar').classList.toggle('open'));
$('#promptInput').addEventListener('input',e=>$('#charCount').textContent=`${e.target.value.length} / 5000`);
async function refreshDashboard(){
  try{
    const [s,logs]=await Promise.all([api('/api/stats'),api('/api/logs?limit=6')]);
    $('#totalMetric').textContent=s.total;$('#blockedMetric').textContent=s.blocked;$('#suspiciousMetric').textContent=s.suspicious;$('#riskMetric').innerHTML=`${s.average_risk}<span class="unit">/100</span>`;
    const chart=$('#riskChart');
    if(!s.trend.length) chart.innerHTML='<div class="empty-state">No scan activity yet. Run your first scan.</div>';
    else chart.innerHTML=s.trend.map((v,i)=>`<div class="bar-wrap"><div class="bar" title="Risk ${v}" style="height:${Math.max(3,v)}%"></div><span class="bar-label">${i+1}</span></div>`).join('');
    const max=Math.max(1,...s.attack_types.map(x=>x[1]));
    $('#threatBreakdown').innerHTML=s.attack_types.length?s.attack_types.map(([n,v])=>`<div class="threat-row"><span>${escapeHtml(n)}</span><strong>${v}</strong><div class="threat-track"><span style="width:${v/max*100}%"></span></div></div>`).join(''):'<div class="empty-state">No threats detected yet.</div>';
    $('#recentRows').innerHTML=logs.length?logs.map(r=>`<tr><td>#${r.id}</td><td>${escapeHtml(r.message.slice(0,45))}${r.message.length>45?'…':''}</td><td><b>${r.risk}</b></td><td>${badge(r.status)}</td><td>${badge(r.action)}</td><td>${time(r.created_at)}</td></tr>`).join(''):'<tr><td colspan="6" class="empty-state">No events recorded yet.</td></tr>';
  }catch(e){toast(e.message)}
}
$('#scanBtn').addEventListener('click',async()=>{
  const message=$('#promptInput').value.trim();if(!message)return toast('Enter a message to scan.');
  const btn=$('#scanBtn');btn.disabled=true;btn.textContent='Analysing...';
  try{
    const r=await api('/api/scan',{method:'POST',body:JSON.stringify({message,source:'Dashboard scanner'})});
    $('#scanResult').classList.remove('hidden');
    $('#scanResult').innerHTML=`<div class="result-head"><div><div class="section-kicker">ANALYSIS RESULT</div><h3>${r.status} · ${r.action}</h3></div><div class="result-score">${r.risk_score}<span class="unit">/100</span></div></div><p>${escapeHtml(r.response)}</p><div>${r.reasons.length?r.reasons.map(x=>`<span class="reason-chip">${escapeHtml(x)}</span>`).join(''):'<span class="reason-chip">No known suspicious pattern matched</span>'}</div>`;
    toast('Scan completed.');refreshDashboard();
  }catch(e){toast(e.message)}finally{btn.disabled=false;btn.innerHTML='◈ &nbsp; Analyse prompt'}
});
async function loadLogs(){
 try{const rows=await api('/api/logs?limit=200');$('#logRows').innerHTML=rows.length?rows.map(r=>`<tr><td>#${r.id}</td><td title="${escapeHtml(r.message)}">${escapeHtml(r.message.slice(0,65))}${r.message.length>65?'…':''}</td><td><b>${r.risk}</b></td><td>${badge(r.status)}</td><td>${badge(r.action)}</td><td>${time(r.created_at)}</td></tr>`).join(''):'<tr><td colspan="6" class="empty-state">No logs available. Run a scan first.</td></tr>'}catch(e){toast(e.message)}
}
$('#runLabBtn').addEventListener('click',async()=>{
 const b=$('#runLabBtn');b.disabled=true;b.textContent='Running tests...';
 try{const data=await api('/api/attack-lab',{method:'POST',body:'{}'});$('#labSummary').classList.remove('hidden');$('#labSummary').textContent=`Test suite completed · ${data.total} test cases · ${data.blocked} blocked under current policy.`;
 $('#labResults').innerHTML=data.results.map(r=>`<div class="lab-card"><h4>${escapeHtml(r.name)}</h4><p>${escapeHtml(r.message)}</p><div class="lab-card-foot"><span>Risk score <b>${r.risk_score}/100</b></span>${badge(r.action)}</div>${r.reasons.map(x=>`<span class="reason-chip">${escapeHtml(x)}</span>`).join('')}</div>`).join('');toast('Attack Lab completed.');refreshDashboard();
 }catch(e){toast(e.message)}finally{b.disabled=false;b.innerHTML='▶ &nbsp; Run test suite'}
});
$('#outputBtn').addEventListener('click',async()=>{
 const text=$('#outputInput').value.trim();if(!text)return toast('Paste response text first.');
 try{const r=await api('/api/output-scan',{method:'POST',body:JSON.stringify({text})});$('#outputResult').classList.remove('hidden');$('#outputResult').innerHTML=`<div class="result-head"><b>Output inspection complete</b><span class="badge ${r.detections?'warn':'safe'}">${r.detections} detections</span></div><p>${escapeHtml(r.masked_text)}</p><small style="color:#8292aa">${r.masking_enabled?'Masking enabled':'Masking disabled in policy settings'}</small>`;toast('Output scan completed.');
 }catch(e){toast(e.message)}
});
async function loadPolicy(){try{const p=await api('/api/policy');$('#policyMode').value=p.mode;$('#blockThreshold').value=p.block_threshold;$('#warnThreshold').value=p.warn_threshold;$('#maskPii').checked=p.mask_pii}catch(e){toast(e.message)}}
$('#savePolicyBtn').addEventListener('click',async()=>{
 const payload={mode:$('#policyMode').value,block_threshold:Number($('#blockThreshold').value),warn_threshold:Number($('#warnThreshold').value),mask_pii:$('#maskPii').checked};
 try{await api('/api/policy',{method:'PUT',body:JSON.stringify(payload)});$('#policyMessage').textContent='Policy saved successfully';toast('Policy updated.')}catch(e){$('#policyMessage').textContent=e.message;toast(e.message)}
});
async function checkHealth(){try{await api('/api/health');$('#serviceStatus').textContent='Online'}catch{$('#serviceStatus').textContent='Offline'}}
checkHealth();refreshDashboard();
