// ═══════════════════════════════════════════════════════════════════════
//  GuardeX — content/scanner.js
//  Injected into every http/https page.
//  Responsibilities:
//    1. Answer GET_PAGE_DATA requests from background
//    2. Auto-scan page on load + MutationObserver for dynamic content
//    3. Link hover tooltips
//    4. Form field warnings
//    5. Bridge sidebar ↔ background for live relay events
// ═══════════════════════════════════════════════════════════════════════
(function () {
  'use strict';
  if (window.__gxLoaded) return;
  window.__gxLoaded = true;

  // ── State ────────────────────────────────────────────────────────────
  let prefs       = { autoScan:true, hoverCheck:true, scanQR:true };
  let hoverTid    = null;
  let scanTid     = null;
  const urlCache  = new Map();   // url → {result, ts}
  const CACHE_TTL = 5 * 60 * 1000;
  const seenText  = new Set();

  // ── Fraud patterns (local pre-screen) ────────────────────────────────
  const RX_OTP         = /\b(otp|one.?time.?pass|verification.?code)\b.{0,30}\b\d{4,8}\b/i;
  const RX_FRAUD       = /(?:won|lottery|prize|claim|verify.{0,20}account|account.{0,20}blocked|urgent|suspended|click.{0,20}link).{0,80}(?:http|bit\.ly|\d{5,}|₹|rs\.?\s*\d)/i;
  const RX_TRANSACTION = /(?:₹|rs\.?\s*)[\d,]+(?:\.\d{2})?\s*(?:debit|credit|transfer|sent|receiv)/i;

  // ── Load prefs ────────────────────────────────────────────────────────
  chrome.storage.sync.get({autoScan:true, hoverCheck:true, scanQR:true}, p => {
    prefs = p;
    if (prefs.autoScan)   scheduleAutoScan();
    if (prefs.hoverCheck) initHover();
  });

  // ════════════════════════════════════════════════════════════════════
  //  Message listener — answer requests from background service worker
  // ════════════════════════════════════════════════════════════════════
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg?.type) return;

    // ── Background asks for page data ──────────────────────────────────
    if (msg.type === 'GX_GET_PAGE_DATA') {
      try {
        sendResponse(collectPageData(msg.opts || {}));
      } catch (e) {
        sendResponse({ error: e.message });
      }
      return true;
    }

    // ── Background relays event to sidebar (postMessage bridge) ────────
    // The sidebar is a separate HTML page — we bridge via window.postMessage
    if (msg.type === 'GX_TO_SIDEBAR') {
      window.postMessage({ __gx: true, event: msg.event, data: msg.data }, '*');
      return;
    }

    // ── Tab ready signal from background (re-init on navigation) ───────
    if (msg.type === 'GX_TAB_READY') {
      if (prefs.autoScan) scheduleAutoScan();
      return;
    }

    // ── Prefs updated from sidebar ─────────────────────────────────────
    if (msg.type === 'PREFS_UPDATED') {
      prefs[msg.key] = msg.val;
      if (msg.key === 'autoScan' && msg.val) scheduleAutoScan();
      return;
    }
  });

  // ════════════════════════════════════════════════════════════════════
  //  1. Auto page scan
  // ════════════════════════════════════════════════════════════════════
  function scheduleAutoScan() {
    clearTimeout(scanTid);
    scanTid = setTimeout(runAutoScan, 2500);
  }

  function runAutoScan() {
    const text  = extractText();
    const links = extractLinks();
    if (!text && !links.length) return;

    // Local pre-screen — avoid API call if page looks clean
    const textSuspect = RX_OTP.test(text) || RX_FRAUD.test(text) || RX_TRANSACTION.test(text);
    const linkSuspect = links.some(isSuspiciousUrl);
    if (!textSuspect && !linkSuspect) return;

    chrome.runtime.sendMessage(
      { type: 'BULK_SCAN', text: text.slice(0, 1500), urls: links.slice(0, 5) },
      result => {
        if (chrome.runtime.lastError || !result) return;
        const mr = result.messageResult;
        const ur = result.urlResults || [];
        if (mr && !mr.error && mr.classification !== 'genuine') {
          sendThreat(mr, text.slice(0, 80), 'message');
        }
        ur.filter(r => r.verdict !== 'safe').forEach(r => sendThreat(r, r.url, 'url'));
        // Mark links
        ur.forEach(r => { if (r.verdict !== 'safe') markLinks(r); });
      }
    );
  }

  // ════════════════════════════════════════════════════════════════════
  //  2. MutationObserver — catch dynamically injected content
  //     (works on Gmail, WhatsApp Web, Twitter, etc.)
  // ════════════════════════════════════════════════════════════════════
  const mo = new MutationObserver(mutations => {
    if (!prefs.autoScan) return;
    for (const m of mutations) {
      for (const node of m.addedNodes) {
        if (node.nodeType !== 1) continue;

        // New text block
        const txt = (node.textContent || '').trim();
        if (txt.length > 40 && !seenText.has(txt.slice(0, 80))) {
          if (RX_OTP.test(txt) || RX_FRAUD.test(txt) || RX_TRANSACTION.test(txt)) {
            seenText.add(txt.slice(0, 80));
            chrome.runtime.sendMessage(
              { type: 'ANALYZE_MESSAGE', text: txt.slice(0, 1500) },
              r => { if (r && !r.error && r.classification !== 'genuine') sendThreat(r, txt.slice(0,60), 'message'); }
            );
          }
        }

        // New links
        const newLinks = [...node.querySelectorAll('a[href]')]
          .map(a => a.href).filter(h => /^https?:\/\//.test(h) && isSuspiciousUrl(h));
        newLinks.slice(0, 3).forEach(scanUrlOnce);
      }
    }
  });
  if (document.body) mo.observe(document.body, { childList:true, subtree:true });
  else document.addEventListener('DOMContentLoaded', () => mo.observe(document.body, { childList:true, subtree:true }));

  // ════════════════════════════════════════════════════════════════════
  //  3. Hover tooltip on links
  // ════════════════════════════════════════════════════════════════════
  function initHover() {
    document.addEventListener('mouseover', onOver, { passive:true });
    document.addEventListener('mouseout',  onOut,  { passive:true });
  }

  function onOver(e) {
    const a = e.target.closest('a[href]');
    if (!a || !/^https?:\/\//.test(a.href)) return;
    clearTimeout(hoverTid);
    hoverTid = setTimeout(() => hoverScan(a), 700);
  }
  function onOut() { clearTimeout(hoverTid); removeTip(); }

  function hoverScan(anchor) {
    const url = anchor.href;
    const hit = urlCache.get(url);
    if (hit && Date.now() - hit.ts < CACHE_TTL) { showTip(anchor, hit.r); return; }
    chrome.runtime.sendMessage({ type:'ANALYZE_URL', url }, r => {
      if (!r || r.error) return;
      urlCache.set(url, { r, ts: Date.now() });
      showTip(anchor, r);
      if (r.verdict !== 'safe') markLink(anchor, r);
    });
  }

  function scanUrlOnce(url) {
    if (urlCache.has(url) && Date.now() - urlCache.get(url).ts < CACHE_TTL) return;
    chrome.runtime.sendMessage({ type:'ANALYZE_URL', url }, r => {
      if (!r || r.error) return;
      urlCache.set(url, { r, ts: Date.now() });
      if (r.verdict !== 'safe') {
        document.querySelectorAll(`a[href="${url}"]`).forEach(a => markLink(a, r));
        sendThreat(r, url, 'url');
      }
    });
  }

  // ════════════════════════════════════════════════════════════════════
  //  4. Form field warning (OTP / banking fields)
  // ════════════════════════════════════════════════════════════════════
  document.addEventListener('focusin', e => {
    const el = e.target;
    if (!['INPUT','TEXTAREA'].includes(el?.tagName)) return;
    const combined = ((el.name||'') + (el.id||'') + (el.closest('label')?.textContent||'')).toLowerCase();
    if (/otp|one.?time|pin|cvv|card.?num|account.?num|ifsc|bank/.test(combined)) {
      const action = el.closest('form')?.action || location.href;
      if (isSuspiciousUrl(action)) showFormWarning(el);
    }
  });

  // ════════════════════════════════════════════════════════════════════
  //  Collect page data — comprehensive extraction
  // ════════════════════════════════════════════════════════════════════
  function collectPageData(opts) {
    const data = {
      url:       location.href,
      domain:    location.hostname,
      title:     document.title,
      text:      '',
      urls:      [],
      emails:    [],
      phones:    [],
      forms:     [],
      formCount: 0,
      metaDesc:  '',
      ogTitle:   '',
      pageSize:  document.documentElement.outerHTML.length,
    };

    if (opts.scanText !== false) {
      data.text = extractText();
    }

    if (opts.scanLinks !== false) {
      data.urls = extractLinks();
    }

    if (opts.scanEmails) {
      const emailRx = /[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g;
      data.emails = [...new Set(document.body.innerText.match(emailRx) || [])].slice(0, 20);
    }

    if (opts.scanPhones) {
      const phoneRx = /(?:\+91[\s-]?)?[6-9]\d{9}|0\d{10}|\d{3}[\s-]\d{3}[\s-]\d{4}/g;
      data.phones = [...new Set(document.body.innerText.match(phoneRx) || [])].slice(0, 10);
    }

    if (opts.scanForms !== false) {
      const forms = [...document.querySelectorAll('form')];
      data.formCount = forms.length;
      data.forms = forms.map(f => ({
        action:    f.action,
        method:    f.method,
        fields:    [...f.querySelectorAll('input,textarea,select')]
          .map(i => ({ name: i.name, type: i.type, id: i.id }))
          .filter(i => i.name || i.id),
        suspicious: isSuspiciousUrl(f.action || location.href),
      })).slice(0, 10);
    }

    if (opts.scanMeta) {
      data.metaDesc = document.querySelector('meta[name="description"]')?.content || '';
      data.ogTitle  = document.querySelector('meta[property="og:title"]')?.content || '';
    }

    return data;
  }

  // ════════════════════════════════════════════════════════════════════
  //  Extraction utilities
  // ════════════════════════════════════════════════════════════════════
  function extractText() {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode(n) {
        const tag = n.parentElement?.tagName?.toUpperCase();
        if (['SCRIPT','STYLE','NOSCRIPT','HEAD'].includes(tag)) return NodeFilter.FILTER_REJECT;
        return n.textContent.trim().length > 2 ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
      }
    });
    const parts = [];
    while (walker.nextNode()) {
      parts.push(walker.currentNode.textContent.trim());
      if (parts.join(' ').length > 3000) break;
    }
    return parts.join(' ');
  }

  function extractLinks() {
    return [...new Set(
      [...document.querySelectorAll('a[href], link[href], [src]')]
        .map(el => el.href || el.src || '')
        .filter(h => /^https?:\/\//.test(h))
    )].slice(0, 20);
  }

  function isSuspiciousUrl(url) {
    const u = (url||'').toLowerCase();
    return /bit\.ly|tinyurl|\.xyz|\.tk|\.ml|\.ga|\.cf|\.gq|\.top/.test(u) ||
      (/(verify|secure|kyc|update|login|otp|reward|claim|winner)/.test(u) &&
       !/google\.|microsoft\.|apple\.|amazon\.|paytm\.|phonepe\./.test(u));
  }

  // ════════════════════════════════════════════════════════════════════
  //  DOM visual helpers
  // ════════════════════════════════════════════════════════════════════
  function markLink(anchor, result) {
    anchor.setAttribute('data-gx-verdict', result.verdict);
    anchor.style.outline = result.verdict === 'phishing'
      ? '2px solid #ff2d55' : '1px solid #ffb830';
    anchor.style.borderRadius = '2px';
  }

  function markLinks(result) {
    document.querySelectorAll(`a[href="${result.url}"]`).forEach(a => markLink(a, result));
  }

  function showTip(anchor, result) {
    removeTip();
    if (result.verdict === 'safe') return;
    const color = result.verdict === 'phishing' ? '#ff2d55' : '#ffb830';
    const tip = document.createElement('div');
    tip.id = 'gx-tip';
    tip.style.cssText =
      'position:fixed;z-index:2147483647;background:#07090f;border:1px solid ' + color +
      ';border-radius:8px;padding:8px 12px;font-size:12px;font-family:system-ui,sans-serif;' +
      'color:#e8eaf2;max-width:300px;box-shadow:0 8px 24px rgba(0,0,0,.7);pointer-events:none;';
    tip.innerHTML =
      '<div style="font-weight:700;color:' + color + ';margin-bottom:4px">' +
        (result.verdict === 'phishing' ? '🚨 PHISHING' : '⚠ SUSPICIOUS') +
        ' <span style="font-weight:400;font-family:monospace;font-size:11px;color:#8892a4">' +
        (result.risk_score||0) + '% risk</span></div>' +
      (result.reasons?.[0] ? '<div style="font-size:11px;color:#8892a4">' + result.reasons[0].slice(0,70) + '</div>' : '');
    const rect = anchor.getBoundingClientRect();
    tip.style.top  = Math.min(rect.bottom + 5, window.innerHeight - 80) + 'px';
    tip.style.left = Math.max(Math.min(rect.left, window.innerWidth - 310), 5) + 'px';
    document.body.appendChild(tip);
  }

  function removeTip() { document.getElementById('gx-tip')?.remove(); }

  function showFormWarning(input) {
    if (input.__gxW) return;
    input.__gxW = true;
    const warn = document.createElement('div');
    warn.style.cssText =
      'position:fixed;z-index:2147483647;bottom:20px;right:20px;' +
      'background:#ff2d55;color:#fff;font:600 12px/1.4 system-ui,sans-serif;' +
      'padding:10px 16px;border-radius:8px;max-width:320px;' +
      'box-shadow:0 8px 24px rgba(255,45,85,.4);';
    warn.textContent = '🛡 GuardeX: This form is asking for sensitive credentials on a suspicious page. Do NOT enter your OTP or bank details.';
    document.body.appendChild(warn);
    setTimeout(() => warn.remove(), 8000);
  }

  // ════════════════════════════════════════════════════════════════════
  //  Report threat to background
  // ════════════════════════════════════════════════════════════════════
  function sendThreat(result, input, scanType) {
    if (!result || result.error) return;
    chrome.runtime.sendMessage({ type:'THREAT_DETECTED', result, input, scanType });
  }

})();
