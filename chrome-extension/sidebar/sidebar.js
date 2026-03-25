// ═══════════════════════════════════════════════════════════════════════
//  GuardeX sidebar.js
//  ALL chrome API calls go through bg() → background service worker.
//  Sidebar NEVER calls chrome.tabs or fetch() directly.
// ═══════════════════════════════════════════════════════════════════════

const $ = id => document.getElementById(id);
const esc = s => String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
const ts  = () => new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit'});

// ── Send message to background ────────────────────────────────────────
function bg(msg) {
  return new Promise(res => {
    chrome.runtime.sendMessage(msg, r => {
      if (chrome.runtime.lastError) res({error: chrome.runtime.lastError.message});
      else res(r);
    });
  });
}

// ── Colors ────────────────────────────────────────────────────────────
const C = {fraud:'#ff2d55',suspicious:'#ffb830',genuine:'#00e676',
           unknown:'#8892a4',phishing:'#ff2d55',safe:'#00e676'};
function c(v) { return C[v]||C.unknown; }

// ── UI states ─────────────────────────────────────────────────────────
function loading(el, txt) {
  el.innerHTML = `<div class="loading"><div class="spin"></div>${esc(txt||'Analyzing…')}</div>`;
}
function err(el, msg) {
  el.innerHTML = `<div class="err-card">⚠ ${esc(msg)}</div>`;
}

// ═══════════════════════════════════════════════════════════════════════
//  Result card builders
// ═══════════════════════════════════════════════════════════════════════
function msgCard(r) {
  if (!r)      return `<div class="err-card">No response.</div>`;
  if (r.error) return `<div class="err-card">⚠ ${esc(r.error)}</div>`;
  const col   = c(r.classification);
  const icon  = r.classification==='fraud'?'✕':r.classification==='suspicious'?'⚠':'✓';
  const pct   = r.confidence||0;
  const reasons = (r.reasons||[]).slice(0,5).map(x=>`<li>${esc(x)}</li>`).join('');
  const urls    = (r.urls_analyzed||[]).map(u=>urlBadge(u)).join('');

  return `<div class="rcard" style="--rc:${col}">
    <div class="rv">${icon} ${esc((r.classification||'unknown').toUpperCase())}</div>
    ${bar(pct, col)}
    <div class="rconf">${esc(r.threat_level||'')} Risk · ${esc(r.model_used||'hybrid')}</div>
    ${r.ai_explanation?`<div class="rexpl">${esc(r.ai_explanation)}</div>`:''}
    ${reasons?`<ul class="rlist">${reasons}</ul>`:''}
    ${urls?`<div class="rurls">${urls}</div>`:''}
    ${r.safety_tip?`<div class="rtip">💡 ${esc(r.safety_tip)}</div>`:''}
  </div>`;
}

function urlCard(r) {
  if (!r)      return `<div class="err-card">No response.</div>`;
  if (r.error) return `<div class="err-card">⚠ ${esc(r.error)}</div>`;
  const col     = c(r.verdict);
  const icon    = r.verdict==='phishing'?'✕':r.verdict==='suspicious'?'⚠':'✓';
  const pct     = r.risk_score||0;
  const reasons = (r.reasons||[]).slice(0,5).map(x=>`<li>${esc(x)}</li>`).join('');
  return `<div class="rcard" style="--rc:${col}">
    <div class="rv">${icon} ${esc((r.verdict||'unknown').toUpperCase())}</div>
    ${bar(pct, col)}
    <div class="rconf">${esc(r.threat_level||'')} Risk</div>
    ${reasons?`<ul class="rlist">${reasons}</ul>`:''}
    ${r.verdict==='safe'?`<div class="rtip">✓ No major threats detected.</div>`:''}
  </div>`;
}

function bar(pct, col) {
  return `<div class="bwrap"><div class="btrack"><div class="bfill" style="width:${pct}%;background:${col}"></div></div>
          <span class="bpct" style="color:${col}">${pct}%</span></div>`;
}

function urlBadge(u) {
  return `<div class="urlrow">
    <span class="ubadge ${u.verdict}">${esc((u.verdict||'?').toUpperCase())}</span>
    <span class="utext">${esc((u.url||'').slice(0,45))}</span>
    <span class="urisk">${u.risk_score||0}%</span>
  </div>`;
}

function pageCard(r, meta) {
  if (!r || r.error) return `<div class="err-card">⚠ ${esc(r?.error||'Scan failed.')}</div>`;
  let html = '';
  const mr = r.messageResult;
  if (mr && !mr.error) html += msgCard(mr);
  const bad  = (r.urlResults||[]).filter(u=>u.verdict!=='safe');
  const good = (r.urlResults||[]).filter(u=>u.verdict==='safe');
  if (bad.length) {
    html += `<div class="rcard" style="--rc:#ffb830;margin-top:8px">
      <div class="rv">⚠ ${bad.length} Risky Link${bad.length>1?'s':''}</div>
      <div class="rurls">${bad.map(u=>urlBadge(u)).join('')}</div>
    </div>`;
  } else if (good.length) {
    html += `<div class="rcard" style="--rc:#00e676;margin-top:8px">
      <div class="rv">✓ ${good.length} links scanned — all safe</div>
    </div>`;
  }
  if (meta?.emails?.length) {
    html += `<div class="rcard" style="--rc:#7c3aed;margin-top:8px">
      <div class="rv" style="font-size:13px">📧 ${meta.emails.length} email address${meta.emails.length>1?'es':''} found</div>
      <ul class="rlist">${meta.emails.slice(0,5).map(e=>`<li>${esc(e)}</li>`).join('')}</ul>
    </div>`;
  }
  if (meta?.phones?.length) {
    html += `<div class="rcard" style="--rc:#06b6d4;margin-top:8px">
      <div class="rv" style="font-size:13px">📞 ${meta.phones.length} phone number${meta.phones.length>1?'s':''} found</div>
      <ul class="rlist">${meta.phones.slice(0,5).map(p=>`<li>${esc(p)}</li>`).join('')}</ul>
    </div>`;
  }
  if (meta?.forms?.some(f=>f.suspicious)) {
    html += `<div class="rcard" style="--rc:#ff2d55;margin-top:8px">
      <div class="rv" style="font-size:13px">⚠ Suspicious form detected</div>
      <div class="rconf">Form posts to a suspicious URL — do NOT enter credentials</div>
    </div>`;
  }
  return html || `<div class="rtip">✓ No threats detected on this page.</div>`;
}

// ── Deep scan card — shows all 6 layers ──────────────────────────────
function deepCard(r) {
  if (!r)      return `<div class="err-card">No response.</div>`;
  if (r.error) return `<div class="err-card">⚠ ${esc(r.error)}</div>`;

  const col  = c(r.verdict);
  const icon = r.verdict==='phishing'?'✕':r.verdict==='suspicious'?'⚠':'✓';
  const L    = r.layers || {};

  const layerRows = [
    { key:'heuristic',    label:'Heuristics',           score: L.heuristic?.score     },
    { key:'trust',        label:'Backlink Trust (PageRank)', score: L.trust?.score     },
    { key:'nmap',         label:'N-Map Topology',        score: L.nmap?.score          },
    { key:'urlhaus',      label:'URLhaus (abuse.ch)',    score: L.urlhaus?.score        },
    { key:'openphish',    label:'OpenPhish Feed',        score: L.openphish?.score      },
    { key:'phishtank',    label:'PhishTank',             score: L.phishtank?.score      },
    { key:'virustotal',   label:'VirusTotal (70+ engines)', score: L.virustotal?.score  },
  ].filter(l => l.score != null && l.score !== undefined);

  const layerHtml = layerRows.map(l => {
    const lc = l.score >= 65 ? '#ff2d55' : l.score >= 35 ? '#ffb830' : '#00e676';
    return `<div class="layer-row">
      <span class="layer-name">${esc(l.label)}</span>
      <div class="layer-bar"><div class="layer-fill" style="width:${l.score}%;background:${lc}"></div></div>
      <span class="layer-score" style="color:${lc}">${l.score}%</span>
    </div>`;
  }).join('');

  // Domain intel (Layer F — nmap/whois/LBP)
  let intelHtml = '';
  if (r.domain_intel) {
    const di  = r.domain_intel;
    const lbp = di.layers?.lbp;
    const lbpPct = ((lbp?.lbp_probability||0)*100).toFixed(1);
    const lbpCol = lbp?.lbp_probability > 0.7 ? '#ff2d55' : lbp?.lbp_probability > 0.4 ? '#ffb830' : '#00e676';
    const whois  = di.layers?.whois;
    const sslL   = di.layers?.ssl;
    const nmap2  = di.layers?.nmap;

    intelHtml = `<div class="intel-block">
      <div class="intel-title">⬡ Domain Intelligence (LBP Graph)</div>
      <div class="lbp-row">
        <span class="lbp-label">LBP malicious probability</span>
        <div class="lbp-bar"><div class="lbp-fill" style="width:${lbpPct}%;background:${lbpCol}"></div></div>
        <span style="color:${lbpCol};font-family:monospace;font-size:12px;font-weight:700">${lbpPct}%</span>
      </div>
      <div class="intel-grid">
        <div class="ig-cell">
          <div class="ig-k">Domain Age</div>
          <div class="ig-v" style="color:${whois?.age_days<90?'#ff2d55':'#8892a4'}">
            ${whois?.age_days!=null ? whois.age_days+' days' : 'Unknown'}
          </div>
        </div>
        <div class="ig-cell">
          <div class="ig-k">SSL Cert</div>
          <div class="ig-v" style="color:${sslL?.valid===false?'#ff2d55':'#00e676'}">
            ${sslL?.valid===false?'Invalid':'Valid'}
          </div>
        </div>
        <div class="ig-cell">
          <div class="ig-k">Open Ports</div>
          <div class="ig-v" style="color:${(nmap2?.suspicious?.length||0)>0?'#ffb830':'#8892a4'}">
            ${nmap2?.available===false ? 'nmap N/A' : (nmap2?.open_ports?.length||0)+' found'}
          </div>
        </div>
      </div>
      ${(di.findings||[]).length?`<ul class="rlist">${di.findings.slice(0,5).map(f=>`<li>${esc(f)}</li>`).join('')}</ul>`:''}
    </div>`;
  }

  const reasons = (r.reasons||[]).slice(0,6).map(x=>`<li>${esc(x)}</li>`).join('');

  return `<div class="rcard deep-card" style="--rc:${col}">
    <div class="rv">${icon} ${esc((r.verdict||'unknown').toUpperCase())} — Deep Analysis</div>
    ${bar(r.risk_score||0, col)}
    <div class="rconf">${esc(r.threat_level||'')} Risk · 6-Layer Engine</div>

    <div class="layers-block">
      <div class="layers-title">Layer Scores</div>
      ${layerHtml}
    </div>

    ${intelHtml}
    ${reasons?`<ul class="rlist">${reasons}</ul>`:''}
    ${r.ai_explanation?`<div class="rexpl">${esc(r.ai_explanation)}</div>`:''}
    ${r.safety_tip?`<div class="rtip">💡 ${esc(r.safety_tip)}</div>`:''}
  </div>`;
}

// ═══════════════════════════════════════════════════════════════════════
//  Live threat feed
// ═══════════════════════════════════════════════════════════════════════
let feedN = 0;
function addFeed(level, type, text, extra) {
  const feed = $('feed');
  $('feedEmpty')?.remove();
  if (++feedN > 40) feed.lastElementChild?.remove();
  const item = document.createElement('div');
  item.className = 'fi';
  item.innerHTML = `
    <div class="fi-dot ${level}"></div>
    <div class="fi-body">
      <div class="fi-type ${level}">${esc(type)}</div>
      <div class="fi-txt">${esc((text||'').slice(0,90))}</div>
      ${extra?`<div class="fi-extra">${esc(extra)}</div>`:''}
      <div class="fi-ts">${ts()}</div>
    </div>`;
  feed.prepend(item);
}

function feedResult(r, scanType) {
  if (!r || r.error) return;
  if (scanType === 'url') {
    if (r.verdict === 'safe') return;
    const lv = r.verdict === 'phishing' ? 'high' : 'med';
    addFeed(lv, r.verdict.toUpperCase()+' URL', r.url||'', r.reasons?.[0]||'');
  } else {
    if (r.classification === 'genuine') return;
    const lv = r.classification === 'fraud' ? 'high' : 'med';
    addFeed(lv, r.classification.toUpperCase(), r.ai_explanation||('Confidence: '+(r.confidence||0)+'%'), r.fraud_type||'');
  }
}

// ═══════════════════════════════════════════════════════════════════════
//  Tab switching + auto-extract on each tab
// ═══════════════════════════════════════════════════════════════════════
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
    tab.classList.add('active');
    $('panel-'+tab.dataset.tab)?.classList.add('active');
    autoExtract(tab.dataset.tab);
  });
});

// Auto-extract fills the relevant strip when switching tabs
async function autoExtract(panel) {
  if (panel === 'url' || panel === 'deep') {
    const r = await bg({type:'AUTO_EXTRACT', panel:'url'});
    if (r && !r.error) {
      const url = r.url || '';
      if (panel === 'url') {
        $('autoUrlPreview').textContent = url.slice(0,60) + (url.length>60?'…':'');
        $('autoStripUrl').style.display = 'flex';
      }
      if (panel === 'deep') {
        $('autoDeepUrl').textContent = url.slice(0,60) + (url.length>60?'…':'');
        $('autoStripDeep').style.display = 'flex';
      }
    }
  }
  if (panel === 'scan') {
    const r = await bg({type:'AUTO_EXTRACT', panel:'scan'});
    if (r && r.text && !r.error) {
      const preview = r.text.slice(0,80).replace(/\s+/g,' ').trim();
      $('autoTextPreview').textContent = preview + (r.text.length>80?'…':'');
      $('autoStripScan').style.display = 'flex';
      $('autoStripScan').dataset.fullText = r.text;
    }
  }
  if (panel === 'page') {
    const r = await bg({type:'AUTO_EXTRACT', panel:'page'});
    if (r && !r.error) {
      $('psSiteTitle').textContent = (r.title||'—').slice(0,40);
      $('psDomain').textContent    = r.domain || '—';
      $('psLinks').textContent     = (r.urls||[]).length + ' links found';
      $('psForms').textContent     = (r.formCount||0) + ' form(s)';
    }
  }
}

// ── Use auto-extracted values ─────────────────────────────────────────
$('useCurrentUrlBtn').addEventListener('click', () => {
  const r = bg({type:'AUTO_EXTRACT',panel:'url'});
  r.then(d => { if(d?.url) $('urlInput').value = d.url; });
});
$('usePageTextBtn').addEventListener('click', () => {
  const full = $('autoStripScan')?.dataset.fullText;
  if (full) $('msgInput').value = full.slice(0, 2000);
});
$('useDeepUrlBtn').addEventListener('click', () => {
  const url = $('autoDeepUrl')?.textContent.replace('…','');
  if (url && url !== 'Getting current URL…') $('deepUrlInput').value = url;
});

// ═══════════════════════════════════════════════════════════════════════
//  SCAN TAB
// ═══════════════════════════════════════════════════════════════════════
$('scanBtn').addEventListener('click', async () => {
  const text = $('msgInput').value.trim();
  if (!text) return;
  const el = $('scanResult');
  loading(el);
  $('scanBtn').disabled = true;
  const r = await bg({type:'ANALYZE_MESSAGE', text});
  el.innerHTML = msgCard(r);
  feedResult(r, 'message');
  $('scanBtn').disabled = false;
});
$('clearScanBtn').addEventListener('click', () => {
  $('msgInput').value = '';
  $('scanResult').innerHTML = '';
});
$('msgInput').addEventListener('keydown', e => {
  if (e.key==='Enter' && (e.ctrlKey||e.metaKey)) $('scanBtn').click();
});

// ═══════════════════════════════════════════════════════════════════════
//  URL TAB
// ═══════════════════════════════════════════════════════════════════════
$('urlBtn').addEventListener('click', async () => {
  const url = $('urlInput').value.trim();
  if (!url) return;
  const el = $('urlResult');
  loading(el, 'Analyzing URL…');
  $('urlBtn').disabled = true;
  const r = await bg({type:'ANALYZE_URL', url});
  el.innerHTML = urlCard(r);
  feedResult(r, 'url');
  $('urlBtn').disabled = false;
});
$('urlInput').addEventListener('keydown', e => { if(e.key==='Enter') $('urlBtn').click(); });

// ─ QR decode ─────────────────────────────────────────────────────────
let pendingQr = null;

async function loadJsQR() {
  if (window.jsQR) return true;
  return new Promise((res,rej) => {
    const s = document.createElement('script');
    s.src = 'https://cdnjs.cloudflare.com/ajax/libs/jsqr/1.4.0/jsQR.js';
    s.onload  = () => res(true);
    s.onerror = () => rej(new Error('jsQR unavailable'));
    document.head.appendChild(s);
  });
}

async function handleQrFile(file) {
  $('qrTxt').textContent = 'Decoding…';
  try { await loadJsQR(); } catch {
    $('qrTxt').textContent = 'QR decoder unavailable. Paste the URL manually.';
    return;
  }
  const reader = new FileReader();
  reader.onload = e => {
    const img = new Image();
    img.onload = () => {
      const cv = document.createElement('canvas');
      cv.width = img.width; cv.height = img.height;
      cv.getContext('2d').drawImage(img,0,0);
      const d = cv.getContext('2d').getImageData(0,0,cv.width,cv.height);
      const code = window.jsQR(d.data, d.width, d.height);
      if (!code) { $('qrTxt').textContent = 'No QR code found in image.'; return; }
      $('qrTxt').textContent = 'QR: ' + code.data.slice(0,50);
      $('urlInput').value = code.data;
      pendingQr = code.data;
      addFeed('info','QR DECODED', code.data);
      $('urlBtn').click();
    };
    img.src = e.target.result;
  };
  reader.readAsDataURL(file);
}

$('qrFile').addEventListener('change', e => { if(e.target.files[0]) handleQrFile(e.target.files[0]); });
$('qrDrop').addEventListener('dragover', e => { e.preventDefault(); $('qrDrop').classList.add('drag'); });
$('qrDrop').addEventListener('dragleave', () => $('qrDrop').classList.remove('drag'));
$('qrDrop').addEventListener('drop', e => {
  e.preventDefault(); $('qrDrop').classList.remove('drag');
  const f = e.dataTransfer.files[0];
  if (f?.type.startsWith('image/')) handleQrFile(f);
});
document.addEventListener('paste', e => {
  const img = Array.from(e.clipboardData?.items||[]).find(i=>i.type.startsWith('image/'));
  if (img) { document.querySelector('[data-tab="url"]').click(); handleQrFile(img.getAsFile()); }
});

// ═══════════════════════════════════════════════════════════════════════
//  PAGE TAB
// ═══════════════════════════════════════════════════════════════════════
document.querySelectorAll('.chip').forEach(chip => {
  chip.addEventListener('click', () => chip.classList.toggle('on'));
});

$('pageBtn').addEventListener('click', async () => {
  const el = $('pageResult');
  loading(el, 'Deep scanning page…');
  $('pageBtn').disabled = true;

  const opts = {
    scanText:   $('cbText').checked,
    scanLinks:  $('cbLinks').checked,
    scanForms:  $('cbForms').checked,
    scanEmails: $('cbEmails').checked,
    scanPhones: $('cbPhones').checked,
    scanMeta:   true,
  };

  const r = await bg({type:'FULL_PAGE_SCAN', opts});
  if (r?.error) { err(el, r.error); $('pageBtn').disabled = false; return; }

  el.innerHTML = pageCard(r, r.meta);
  const mr = r.messageResult;
  if (mr) feedResult(mr, 'message');
  (r.urlResults||[]).forEach(u => feedResult(u, 'url'));
  $('pageBtn').disabled = false;
});

// Quick scan from context bar
$('ctxScanBtn').addEventListener('click', () => {
  document.querySelector('[data-tab="page"]').click();
  setTimeout(() => $('pageBtn')?.click(), 100);
});

// ═══════════════════════════════════════════════════════════════════════
//  DEEP SCAN TAB — 6-Layer Analysis
// ═══════════════════════════════════════════════════════════════════════
$('deepBtn').addEventListener('click', async () => {
  const url = $('deepUrlInput').value.trim();
  if (!url) return;
  const el = $('deepResult');
  loading(el, 'Running 6-layer analysis (nmap may take 10–30s)…');
  $('deepBtn').disabled = true;
  const r = await bg({type:'DEEP_SCAN_URL', url});
  el.innerHTML = deepCard(r);
  feedResult(r, 'url');
  $('deepBtn').disabled = false;
});
$('deepUrlInput').addEventListener('keydown', e => { if(e.key==='Enter') $('deepBtn').click(); });

// ═══════════════════════════════════════════════════════════════════════
//  CONFIG TAB
// ═══════════════════════════════════════════════════════════════════════
async function loadSettings() {
  const s = await bg({type:'GET_SETTINGS'});
  if (!s) return;
  $('apiInput').value        = s.apiBase || 'http://localhost:4000/api';
  $('sw-autoScan').checked   = !!s.autoScan;
  $('sw-hoverCheck').checked = !!s.hoverCheck;
  $('sw-scanQR').checked     = !!s.scanQR;
  $('sw-showBadge').checked  = !!s.showBadge;
}

$('saveApiBtn').addEventListener('click', async () => {
  const url = $('apiInput').value.trim().replace(/\/$/,'');
  if (!url) return;
  await bg({type:'SAVE_SETTINGS', settings:{apiBase:url}});
  $('saveApiBtn').textContent = 'Saved!';
  setTimeout(() => $('saveApiBtn').textContent = 'Save', 1500);
  checkConn();
});

['sw-autoScan','sw-hoverCheck','sw-scanQR','sw-showBadge'].forEach(id => {
  $(id).addEventListener('change', e => {
    const key = id.replace('sw-','');
    bg({type:'SAVE_SETTINGS', settings:{[key]:e.target.checked}});
  });
});

// ═══════════════════════════════════════════════════════════════════════
//  Connection check
// ═══════════════════════════════════════════════════════════════════════
async function checkConn() {
  $('connDot').className = 'conn-dot chk';
  $('connLabel').textContent = '…';
  const r = await bg({type:'CHECK_BACKEND'});
  const ok = r?.ok;
  $('connDot').className = 'conn-dot ' + (ok?'on':'off');
  $('connLabel').textContent = ok ? 'Online' : 'Offline';
  $('offlineBar').classList.toggle('show', !ok);
  if ($('connInfo')) {
    $('connInfo').textContent = ok
      ? '✓ Connected to ' + (r.base||'backend')
      : '✗ Cannot reach ' + (r?.base||'http://localhost:4000/api');
    $('connInfo').style.color = ok ? '#00e676' : '#ff2d55';
  }
}

$('retryBtn').addEventListener('click', checkConn);
$('clearFeedBtn').addEventListener('click', () => {
  feedN = 0;
  $('feed').innerHTML = `<div class="feed-empty" id="feedEmpty">
    <svg viewBox="0 0 24 24" fill="none" width="28" height="28">
      <path d="M12 2L3 7v5c0 5.25 3.75 10.15 9 11.35C17.25 22.15 21 17.25 21 12V7L12 2Z"
            stroke="#1e2d45" stroke-width="1.5"/></svg>
    <p>Feed cleared. Watching for threats…</p></div>`;
});

// ═══════════════════════════════════════════════════════════════════════
//  Listen for events from background (relayed via content script postMessage)
// ═══════════════════════════════════════════════════════════════════════
window.addEventListener('message', e => {
  if (!e.data?.__gx) return;
  const { event, data } = e.data;

  if (event === 'AUTO_THREAT') {
    feedResult(data.result, data.scanType||'message');
    const hot = data.result?.classification==='fraud'||data.result?.verdict==='phishing';
    if (hot) {
      const feed = $('feed');
      feed.style.boxShadow = 'inset 0 0 0 2px #ff2d55';
      setTimeout(()=> feed.style.boxShadow = '', 2500);
    }
  }
  if (event === 'SCAN_RESULT') {
    const t = data.type==='url' ? 'url' : 'scan';
    document.querySelector(`[data-tab="${t}"]`)?.click();
    if (data.type==='url') $('urlResult').innerHTML = urlCard(data.result);
    else $('scanResult').innerHTML = msgCard(data.result);
    feedResult(data.result, data.type);
  }
  if (event === 'PAGE_RESULT') {
    document.querySelector('[data-tab="page"]')?.click();
    $('pageResult').innerHTML = pageCard(data, data.meta);
  }
  if (event === 'QR_SRC' && data.src) {
    document.querySelector('[data-tab="url"]')?.click();
    fetch(data.src).then(r=>r.blob()).then(b=>handleQrFile(new File([b],'qr.png',{type:b.type}))).catch(()=>{
      $('urlInput').value = data.src;
    });
  }
});

// Also listen via chrome.runtime.onMessage (for direct messages from background)
chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.type === 'GX_TO_SIDEBAR') {
    window.dispatchEvent(new MessageEvent('message', {data:{__gx:true, event:msg.event, data:msg.data}}));
  }
});

// ═══════════════════════════════════════════════════════════════════════
//  Current page context bar
// ═══════════════════════════════════════════════════════════════════════
async function updatePageCtx() {
  const r = await bg({type:'GET_ACTIVE_TAB'});
  if (r?.domain) {
    $('pageDomain').textContent = r.domain.slice(0,40);
  }
}

// ═══════════════════════════════════════════════════════════════════════
//  Init
// ═══════════════════════════════════════════════════════════════════════
loadSettings();
checkConn();
updatePageCtx();
autoExtract('scan'); // auto-extract on first load (default tab)

// Refresh connection every 30s
setInterval(checkConn, 30000);

// Listen for tab changes to update context bar
chrome.tabs.onActivated.addListener(() => {
  updatePageCtx();
  autoExtract(document.querySelector('.tab.active')?.dataset.tab || 'scan');
});
chrome.tabs.onUpdated.addListener((id, info) => {
  if (info.status === 'complete') {
    updatePageCtx();
    const activeTab = document.querySelector('.tab.active')?.dataset.tab || 'scan';
    setTimeout(() => autoExtract(activeTab), 1200);
  }
});
