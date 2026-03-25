// ═══════════════════════════════════════════════════════════════════════
//  GuardeX — background.js  (MV3 Service Worker)
//  ALL message routing lives here. Sidebar & content scripts NEVER
//  call fetch() or chrome.tabs directly — everything goes through here.
// ═══════════════════════════════════════════════════════════════════════

const DEFAULT_API = 'http://localhost:4000/api';

// ── Open sidebar on icon click ────────────────────────────────────────
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });

// ── Install ───────────────────────────────────────────────────────────
chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.sync.set({
    apiBase:'http://localhost:4000/api', autoScan:true,
    hoverCheck:true, scanQR:true, showBadge:true,
  });
  buildMenus();
});

function buildMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({id:'gx-text', title:'GuardeX: Scan selected text',     contexts:['selection']});
    chrome.contextMenus.create({id:'gx-link', title:'GuardeX: Deep-scan this link',    contexts:['link']});
    chrome.contextMenus.create({id:'gx-img',  title:'GuardeX: Scan image for QR code', contexts:['image']});
    chrome.contextMenus.create({id:'gx-page', title:'GuardeX: Full page threat scan',  contexts:['page']});
  });
}

// ── Context menus ─────────────────────────────────────────────────────
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab?.id) return;
  if (info.menuItemId==='gx-text' && info.selectionText) {
    const r = await api('/analyze/message',{message:info.selectionText,source:'extension'});
    toSidebar(tab.id,'SCAN_RESULT',{type:'message',result:r,input:info.selectionText});
    notif('message',r);
  }
  if (info.menuItemId==='gx-link' && info.linkUrl) {
    const r = await api('/analyze/url',{url:info.linkUrl});
    toSidebar(tab.id,'SCAN_RESULT',{type:'url',result:r,input:info.linkUrl});
    notif('url',r);
  }
  if (info.menuItemId==='gx-img' && info.srcUrl) {
    toSidebar(tab.id,'QR_SRC',{src:info.srcUrl});
  }
  if (info.menuItemId==='gx-page') {
    const data = await getPageData(tab.id,{scanText:true,scanLinks:true,scanForms:true,scanMeta:true});
    if (data) {
      const r = await bulkScan(data.text, data.urls);
      toSidebar(tab.id,'PAGE_RESULT',{...r, meta:data});
    }
  }
});

// ═══════════════════════════════════════════════════════════════════════
//  Central message router
// ═══════════════════════════════════════════════════════════════════════
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg?.type) return;

  switch(msg.type) {

    // ── Scan text message ─────────────────────────────────────────────
    case 'ANALYZE_MESSAGE':
      api('/analyze/message',{message:clean(msg.text),source:'extension'})
        .then(sendResponse).catch(e=>sendResponse({error:e.message}));
      return true;

    // ── Standard URL scan ─────────────────────────────────────────────
    case 'ANALYZE_URL':
      api('/analyze/url',{url:clean(msg.url)})
        .then(sendResponse).catch(e=>sendResponse({error:e.message}));
      return true;

    // ── Deep URL scan (backlinks + nmap + LBP + all layers) ──────────
    case 'DEEP_SCAN_URL':
      api('/analyze/url/deep',{url:clean(msg.url)})
        .then(sendResponse).catch(e=>sendResponse({error:e.message}));
      return true;

    // ── Domain intelligence (standalone nmap+whois+LBP) ───────────────
    case 'DOMAIN_INTEL':
      api('/analyze/domain',{url:clean(msg.url)})
        .then(sendResponse).catch(e=>sendResponse({error:e.message}));
      return true;

    // ── Bulk page scan ────────────────────────────────────────────────
    case 'BULK_SCAN':
      bulkScan(msg.text, msg.urls)
        .then(sendResponse).catch(e=>sendResponse({error:e.message}));
      return true;

    // ── Get current tab info (URL, title, domain) ─────────────────────
    case 'GET_ACTIVE_TAB':
      chrome.tabs.query({active:true,currentWindow:true}, tabs => {
        if (!tabs?.[0]) { sendResponse({error:'No active tab'}); return; }
        sendResponse({
          url:    tabs[0].url,
          title:  tabs[0].title,
          id:     tabs[0].id,
          domain: (() => { try { return new URL(tabs[0].url).hostname; } catch { return ''; } })(),
        });
      });
      return true;

    // ── Get page data from content script ─────────────────────────────
    // THIS is the correct way — background relays to content script
    case 'GET_PAGE_DATA':
      chrome.tabs.query({active:true,currentWindow:true}, async tabs => {
        if (!tabs?.[0]?.id) { sendResponse({error:'No active tab'}); return; }
        const data = await getPageData(tabs[0].id, msg.opts || {});
        sendResponse(data || {error:'Content script unavailable on this page'});
      });
      return true;

    // ── Full page scan (extract + analyze in one shot) ─────────────────
    case 'FULL_PAGE_SCAN':
      chrome.tabs.query({active:true,currentWindow:true}, async tabs => {
        if (!tabs?.[0]?.id) { sendResponse({error:'No active tab'}); return; }
        const data = await getPageData(tabs[0].id,{
          scanText:true, scanLinks:true, scanForms:true,
          scanMeta:true, scanEmails:true, scanPhones:true,
        });
        if (!data) { sendResponse({error:'Cannot scan this page (try a regular website)'}); return; }
        const bulk = await bulkScan(data.text, data.urls);
        sendResponse({...bulk, meta:data});
      });
      return true;

    // ── Auto-extract current tab data for a specific panel ───────────
    case 'AUTO_EXTRACT':
      chrome.tabs.query({active:true,currentWindow:true}, async tabs => {
        if (!tabs?.[0]) { sendResponse({error:'No active tab'}); return; }
        const tab = tabs[0];
        if (msg.panel === 'url') {
          sendResponse({ url: tab.url, title: tab.title });
        } else if (msg.panel === 'scan') {
          const data = await getPageData(tab.id, {scanText:true});
          sendResponse({ text: data?.text || '', title: tab.title, domain: data?.domain });
        } else if (msg.panel === 'page') {
          const data = await getPageData(tab.id, {
            scanText:true, scanLinks:true, scanForms:true,
            scanMeta:true, scanEmails:true, scanPhones:true,
          });
          sendResponse(data || {error:'Cannot access this page'});
        }
      });
      return true;

    // ── Settings ──────────────────────────────────────────────────────
    case 'SAVE_SETTINGS':
      chrome.storage.sync.set(msg.settings, ()=>sendResponse({ok:true}));
      return true;

    case 'GET_SETTINGS':
      chrome.storage.sync.get(
        {apiBase:DEFAULT_API,autoScan:true,hoverCheck:true,scanQR:true,showBadge:true},
        sendResponse
      );
      return true;

    // ── Health check ──────────────────────────────────────────────────
    case 'CHECK_BACKEND':
      healthCheck().then(sendResponse).catch(()=>sendResponse({ok:false}));
      return true;

    // ── Threat from content script ────────────────────────────────────
    case 'THREAT_DETECTED':
      handleThreat(msg, sender.tab);
      break;
  }
});

// ═══════════════════════════════════════════════════════════════════════
//  Core helpers
// ═══════════════════════════════════════════════════════════════════════

// Get page data FROM content script (inject if needed)
async function getPageData(tabId, opts) {
  // First try direct message (content script already loaded)
  const direct = await new Promise(res => {
    chrome.tabs.sendMessage(tabId, {type:'GX_GET_PAGE_DATA', opts}, r => {
      if (chrome.runtime.lastError) res(null);
      else res(r);
    });
  });
  if (direct) return direct;

  // Content script not loaded yet — inject it, then retry
  try {
    await chrome.scripting.executeScript({
      target: {tabId},
      files:  ['content/scanner.js'],
    });
    await new Promise(r => setTimeout(r, 300)); // let it initialise
    return await new Promise(res => {
      chrome.tabs.sendMessage(tabId, {type:'GX_GET_PAGE_DATA', opts}, r => {
        if (chrome.runtime.lastError) res(null);
        else res(r);
      });
    });
  } catch {
    return null;
  }
}

// Relay event to sidebar (via content script postMessage bridge)
function toSidebar(tabId, event, data) {
  chrome.tabs.sendMessage(tabId, {type:'GX_TO_SIDEBAR', event, data}, () => {
    void chrome.runtime.lastError;
  });
}

// API fetch
async function api(endpoint, body) {
  const base = await getApiBase();
  const ctrl = new AbortController();
  const tid  = setTimeout(() => ctrl.abort(), 15000);
  try {
    const res = await fetch(base + endpoint, {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify(body),
      signal: ctrl.signal,
    });
    clearTimeout(tid);
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return await res.json();
  } catch (e) {
    clearTimeout(tid);
    const msg = e.name === 'AbortError'
      ? 'Request timed out. Is backend running?'
      : 'Cannot connect to backend. Run: cd backend && npm run dev';
    return { error: msg };
  }
}

async function bulkScan(text, urls) {
  const jobs = [api('/analyze/message',{message:(text||'').slice(0,1500),source:'extension'})];
  (urls||[]).slice(0,6).forEach(u => jobs.push(api('/analyze/url',{url:u})));
  const s = await Promise.allSettled(jobs);
  return {
    messageResult: s[0].status==='fulfilled' ? s[0].value : null,
    urlResults: s.slice(1).filter(r=>r.status==='fulfilled'&&!r.value?.error).map(r=>r.value),
  };
}

async function healthCheck() {
  const base = await getApiBase();
  const ctrl = new AbortController();
  setTimeout(() => ctrl.abort(), 4000);
  try {
    const r = await fetch(base+'/health', {signal:ctrl.signal});
    const d = await r.json();
    return {ok:r.ok, base, status:d.status};
  } catch { return {ok:false, base}; }
}

function getApiBase() {
  return new Promise(r => chrome.storage.sync.get({apiBase:DEFAULT_API}, d=>r(d.apiBase)));
}

// Security: sanitize inputs
function clean(s) {
  if (typeof s !== 'string') return '';
  return s.replace(/<[^>]*>/g,'').replace(/<\|.*?\|>/g,'').replace(/\0/g,'').trim().slice(0,2000);
}

// Auto-threat handler
function handleThreat(msg, tab) {
  if (!tab?.id) return;
  const r = msg.result || {};
  const hot = r.classification==='fraud' || r.verdict==='phishing' || r.threat_level==='High';
  chrome.storage.sync.get({showBadge:true}, p => {
    if (p.showBadge && hot) {
      chrome.action.setBadgeText({text:'!', tabId:tab.id});
      chrome.action.setBadgeBackgroundColor({color:'#ff2d55', tabId:tab.id});
    }
  });
  toSidebar(tab.id, 'AUTO_THREAT', msg);
  if (hot) notif(msg.scanType||'message', r);
}

// Notifications
function notif(type, r) {
  if (!r || r.error) return;
  let title, message;
  if (type === 'url') {
    if (r.verdict==='safe') return;
    title   = r.verdict==='phishing' ? 'PHISHING LINK' : 'Suspicious Link';
    message = 'Risk: '+(r.risk_score||0)+'% — '+(r.reasons?.[0]||r.threat_level||'');
  } else {
    if (r.classification==='genuine') return;
    title   = r.classification==='fraud' ? 'FRAUD DETECTED' : 'Suspicious Message';
    message = (r.ai_explanation||'Confidence: '+(r.confidence||0)+'%').slice(0,120);
  }
  chrome.notifications.create({
    type:'basic', iconUrl:'icons/icon48.png',
    title:'GuardeX — '+title, message,
    priority: (r.classification==='fraud'||r.verdict==='phishing') ? 2 : 1,
  });
}

// Clear badge on tab switch
chrome.tabs.onActivated.addListener(({tabId}) => {
  chrome.action.setBadgeText({text:'', tabId});
});

// Tab update — notify content script so it can re-init
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.url?.startsWith('http')) {
    chrome.storage.sync.get({autoScan:true}, p => {
      if (p.autoScan) {
        setTimeout(() => {
          chrome.tabs.sendMessage(tabId, {type:'GX_TAB_READY'}, ()=>void chrome.runtime.lastError);
        }, 1000);
      }
    });
  }
});
