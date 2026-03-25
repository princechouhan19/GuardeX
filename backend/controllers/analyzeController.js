const axios   = require('axios');
const Scan    = require('../models/Scan');
const env     = require('../config/env');
const { sanitizeMessage } = require('../utils/textUtils');
const { analyzeUrlComprehensive, analyzeUrlFull, checkDomainIntelligence } = require('../utils/urlIntelligence');

// ── In-memory cache (5 min TTL) ───────────────────────────────────────────
const cache    = new Map();
const urlCache = new Map();
const CACHE_TTL = 5 * 60 * 1000;
function cacheKey(s) { return s.trim().toLowerCase().slice(0, 120); }

// ═══════════════════════════════════════════════════════════════════════════
//  LAYER 1 — Rule-based heuristic engine
//  Comprehensive keyword + pattern detection with proper benign scoring
// ═══════════════════════════════════════════════════════════════════════════
function ruleBasedScore(text) {
  const t = text.toLowerCase();
  let score = 0;
  const reasons = [];
  const keywords = [];

  // ── High-risk patterns (+20-35 each) ──────────────────────────────────
  const HIGH = [
    { p: /\b(click here|click now|click the link)\b/i,          s: 22, r: 'Action-forcing link text' },
    { p: /\b(verify now|verify your account|verify immediately)\b/i, s: 22, r: 'Account verification demand' },
    { p: /\b(account (blocked|suspended|frozen|restricted))\b/i, s: 25, r: 'Fake account threat' },
    { p: /\b(unauthorized (transaction|access|activity))\b/i,    s: 28, r: 'Fake unauthorized transaction alert' },
    { p: /\b(you (have |)won|lottery winner|prize winner)\b/i,   s: 30, r: 'Lottery/prize scam language' },
    { p: /\b(claim (your |the |)(prize|reward|bonus|cash))\b/i,  s: 28, r: 'Claim prize language' },
    { p: /\b(share (your |the |)otp)\b/i,                        s: 35, r: 'OTP sharing request' },
    { p: /\b(enter (your |)bank (detail|credential|info))\b/i,   s: 30, r: 'Bank credential harvesting' },
    { p: /\b(kyc (pending|update|expire|expir))\b/i,             s: 28, r: 'Fake KYC update demand' },
    { p: /\b(reactivate (your |)account)\b/i,                    s: 22, r: 'Fake reactivation scam' },
    { p: /\b(income tax|it department|gst|cbi|police)\b.{0,40}\b(arrest|penalty|fine|action)\b/i, s: 32, r: 'Government impersonation threat' },
    { p: /\b(investment|trading|crypto).{0,30}\b(\d{2,4}%|guaranteed|assured)\b/i, s: 30, r: 'Investment scam guarantee' },
    { p: /₹\s*[\d,]+\s*(lakh|crore|thousand)/i,                  s: 15, r: 'Large amount lure' },
    { p: /\b(free (iphone|laptop|car|gift|recharge))\b/i,        s: 28, r: 'Free gift scam' },
    { p: /\b(job offer|work from home).{0,40}(₹|\$|rs\.?\s*\d)/i, s: 25, r: 'Fake job offer with payment' },
  ];

  // ── Medium-risk patterns (+8-15 each) ─────────────────────────────────
  const MEDIUM = [
    { p: /\b(urgent|immediately|right now|asap)\b/i,             s: 10, r: 'Urgency language' },
    { p: /\b(limited (time|offer)|expires? (today|tonight|now))\b/i, s: 10, r: 'Artificial urgency' },
    { p: /\b(congratulations|you are (selected|chosen|winner))\b/i, s: 12, r: 'Social engineering hook' },
    { p: /\b(penalty|legal action|legal notice|court|lawsuit)\b/i, s: 12, r: 'Legal threat language' },
    { p: /\b(password|pin|cvv|card number).{0,20}(enter|provide|share|send)\b/i, s: 15, r: 'Credential request' },
    { p: /\b(refund|cashback|rebate).{0,30}(click|link|http)\b/i, s: 12, r: 'Fake refund with link' },
    { p: /\b(delivery|parcel|package).{0,30}(failed|pending|customs|fee)\b/i, s: 10, r: 'Delivery scam pattern' },
  ];

  // ── URL/link in message ────────────────────────────────────────────────
  const SUSPICIOUS_URL_IN_MSG = /https?:\/\/\S*(?:bit\.ly|tinyurl|\.xyz|\.tk|\.ml|\.ga|\.cf|\.gq)\S*|bit\.ly\/\S+/gi;
  const urlMatches = t.match(SUSPICIOUS_URL_IN_MSG) || [];
  if (urlMatches.length > 0) { score += 20; reasons.push('Shortened/suspicious URL in message'); }

  // ── OTP number pattern ─────────────────────────────────────────────────
  const hasOtpWord = /\botp\b|\bone.?time.?pass|\bverification code\b/i.test(t);
  const hasOtpNum  = /\b\d{4,8}\b/.test(t);
  if (hasOtpWord && hasOtpNum) { score += 8; reasons.push('OTP number pattern'); }

  // Apply high-risk rules
  for (const { p, s, r } of HIGH) {
    if (p.test(t)) { score += s; reasons.push(r); keywords.push(r.split(' ')[0]); }
  }
  // Apply medium-risk rules (cap contribution)
  let medScore = 0;
  for (const { p, s, r } of MEDIUM) {
    if (p.test(t) && medScore < 30) { score += s; medScore += s; reasons.push(r); }
  }

  // ── Benign signals (REDUCE score) ─────────────────────────────────────
  // Short message with no fraud signals → genuinely benign
  const wordCount = t.split(/\s+/).filter(Boolean).length;
  if (wordCount <= 8 && score === 0)  score -= 20; // "hi", "hello", "ok"
  if (wordCount <= 15 && score === 0) score -= 10; // "meeting at 5pm"

  // Known genuine patterns
  const GENUINE = [
    /\b(your (order|booking|flight|train|appointment|reservation))\b/i,
    /\b(delivered|dispatched|shipped|scheduled|confirmed)\b/i,
    /\bmeet(ing)? at \d/i,
    /\b(good (morning|afternoon|evening|night))\b/i,
    /\b(please (find|see|check|review|note))\b/i,
    /\b(thank you|thanks|regards|sincerely)\b/i,
  ];
  for (const p of GENUINE) {
    if (p.test(t) && score < 30) { score -= 8; }
  }

  score = Math.max(0, Math.min(100, score));
  return { score, reasons, keywords };
}

// ═══════════════════════════════════════════════════════════════════════════
//  LAYER 2 — OTP / Transaction pattern detector
// ═══════════════════════════════════════════════════════════════════════════
function analyzeOtpAndTransaction(text) {
  const t    = text.toLowerCase();
  const pats = [];
  let score  = 0;

  if (/\botp\b|\bone.?time.?pass\b/i.test(t) && /\b\d{4,8}\b/.test(t)) {
    pats.push('OTP number present');
    // Sharing OTP is high risk, receiving it is normal
    if (/share|send|give|tell|provide|divulge/i.test(t)) { score += 40; pats.push('OTP sharing request detected'); }
    else score += 5; // just informational OTP
  }

  if (/₹\s*[\d,]+/.test(t) && /(debit|credit|transfer|sent|receiv)/i.test(t)) {
    pats.push('Financial transaction amount');
    if (/(click|link|verify|http)/i.test(t)) { score += 30; pats.push('Transaction + link = high risk'); }
    else score += 3;
  }

  return { score, patterns: pats, keywords: [] };
}

// ═══════════════════════════════════════════════════════════════════════════
//  LAYER 3 — Email header / SPF/DKIM analysis
// ═══════════════════════════════════════════════════════════════════════════
function analyzeEmailStructure(text) {
  const findings = [];
  let score = 0;
  if (/from:.*@/i.test(text)) {
    const fromMatch = text.match(/from:\s*([^\n]+)/i);
    const fromAddr  = fromMatch ? fromMatch[1] : '';
    // Check for spoofing patterns
    if (/noreply|no-reply|donotreply/i.test(fromAddr)) {
      findings.push('No-reply sender (common in phishing)'); score += 5;
    }
    const suspDomains = /\.(xyz|tk|ml|ga|cf|gq|top|click|link)>?$/i;
    if (suspDomains.test(fromAddr)) { findings.push('Suspicious sender domain'); score += 20; }
  }
  if (/subject:.*(!{2,}|FREE|WIN|URGENT|WINNER)/i.test(text)) {
    findings.push('Suspicious email subject line'); score += 12;
  }
  return { findings, score };
}

// ═══════════════════════════════════════════════════════════════════════════
//  LAYER 4 — ML model (Python Flask)
// ═══════════════════════════════════════════════════════════════════════════
async function callML(message) {
  try {
    const { data } = await axios.post(env.ML_API_URL + '/predict', { message }, { timeout: 6000 });
    return data;
  } catch { return null; }
}

// ═══════════════════════════════════════════════════════════════════════════
//  LAYER 5 — Mistral AI reasoning
// ═══════════════════════════════════════════════════════════════════════════
async function callMistral(message) {
  if (!env.MISTRAL_API_KEY) return null;
  try {
    const { data } = await axios.post(
      'https://api.mistral.ai/v1/chat/completions',
      {
        model: 'mistral-small-latest',
        messages: [
          {
            role: 'system',
            content: `You are a senior cybersecurity analyst for India. Analyze the message.
Respond ONLY in valid JSON (no markdown):
{"explanation":"2-3 sentences why fraud or not","fraud_type":"OTP scam|fake transaction|phishing|lottery|job scam|investment scam|genuine","confidence_adjustment":-15,"safety_tip":"one tip"}
confidence_adjustment range: -20 (very safe) to +20 (very dangerous). Use negative for benign messages.`,
          },
          { role: 'user', content: `Analyze for fraud: "${message.slice(0, 500)}"` },
        ],
        max_tokens: 220,
        temperature: 0.1,
        response_format: { type: 'json_object' },
      },
      {
        headers: { Authorization: 'Bearer ' + env.MISTRAL_API_KEY, 'Content-Type': 'application/json' },
        timeout: 10000,
      }
    );
    const text = data.choices[0]?.message?.content;
    return text ? JSON.parse(text) : null;
  } catch { return null; }
}

// ═══════════════════════════════════════════════════════════════════════════
//  FUSION ENGINE — combine all 5 layers into final verdict
//  Fixes:
//    - "hi" → genuine (score ~2-5, well below 30 threshold)
//    - 'unknown' classification never reaches DB
//    - Proper benign bias for short/safe messages
// ═══════════════════════════════════════════════════════════════════════════
function fuseScores(ruleResult, otpResult, emailResult, mlResult, mistralResult, hasPhishUrls) {
  const rule   = ruleResult.score;
  const otp    = otpResult.score;
  const email  = emailResult.score;
  const ml     = mlResult ? (mlResult.confidence || 0) : null;
  const adj    = mistralResult?.confidence_adjustment || 0;

  let fused;

  if (ml !== null) {
    // ML available: weighted hybrid
    // Rule engine gets strong weight — it's calibrated with benign reduction
    fused = rule * 0.40 + ml * 0.40 + otp * 0.10 + email * 0.10;
  } else {
    // ML offline: rule + layers only
    fused = rule * 0.60 + otp * 0.25 + email * 0.15;
  }

  // Phishing URL boost
  if (hasPhishUrls) fused = Math.min(fused + 22, 100);

  // Mistral adjustment (capped to prevent overcorrection)
  fused = Math.max(0, Math.min(100, fused + adj));

  // ── Classification thresholds ──────────────────────────────────────────
  // Deliberately asymmetric — false negative (missing fraud) is worse
  // than false positive (marking benign as suspicious)
  // But "50 = suspicious" for benign messages is wrong, so we lower the threshold:
  //   genuine:    fused < 28
  //   suspicious: 28 ≤ fused < 62
  //   fraud:      fused ≥ 62
  const score = Math.round(fused);
  let classification;
  if (score >= 62)     classification = 'fraud';
  else if (score >= 28) classification = 'suspicious';
  else                  classification = 'genuine';

  const threat_level = classification === 'fraud' ? 'High'
    : classification === 'suspicious' ? 'Medium' : 'Low';

  return { score, classification, threat_level };
}

// ═══════════════════════════════════════════════════════════════════════════
//  MAIN: analyzeMessage
// ═══════════════════════════════════════════════════════════════════════════
exports.analyzeMessage = async (req, res, next) => {
  try {
    const { message, source = 'web' } = req.body;
    const clean = sanitizeMessage(message);
    const key   = cacheKey(clean);

    // Cache hit
    if (cache.has(key)) {
      const hit = cache.get(key);
      if (Date.now() - hit.ts < CACHE_TTL) return res.json({ ...hit.data, cached: true });
      cache.delete(key);
    }

    // ── Run all layers ──────────────────────────────────────────────────
    // Extract URLs from message for scanning
    const urlPattern = /https?:\/\/[^\s]+|bit\.ly\/[^\s]+|\S+\.(xyz|tk|ml|ga|cf|gq)[^\s]*/gi;
    const foundUrls  = [...new Set(clean.match(urlPattern) || [])].slice(0, 3);

    // Layers 1-3 are synchronous (instant)
    const ruleResult  = ruleBasedScore(clean);
    const otpResult   = analyzeOtpAndTransaction(clean);
    const emailResult = analyzeEmailStructure(clean);

    // Layers 4+5 and URL scans run in parallel
    const [mlResult, mistralResult, ...urlAnalyses] = await Promise.all([
      callML(clean),
      callMistral(clean),
      ...foundUrls.map(u => analyzeUrlComprehensive(u, {
        vtKey:        env.VIRUSTOTAL_API_KEY,
        phishTankKey: env.PHISHTANK_API_KEY,
      })),
    ]);

    const phishUrls = urlAnalyses.filter(u => u.verdict === 'phishing');
    const suspUrls  = urlAnalyses.filter(u => u.verdict === 'suspicious');

    // ── Fuse all layers ─────────────────────────────────────────────────
    const { score, classification, threat_level } = fuseScores(
      ruleResult, otpResult, emailResult, mlResult, mistralResult,
      phishUrls.length > 0
    );

    // Compile reasons
    const allReasons = [
      ...ruleResult.reasons,
      ...otpResult.patterns,
      ...emailResult.findings,
      ...(phishUrls.length > 0 ? ['Phishing URL embedded in message'] : []),
      ...(suspUrls.length > 0  ? ['Suspicious URL in message']        : []),
    ].filter(Boolean);

    const finalResult = {
      classification,
      confidence:   score,
      threat_level,
      reasons:      [...new Set(allReasons)].slice(0, 8),
      suspicious_keywords: [...new Set([...ruleResult.keywords, ...(mlResult?.suspicious_keywords || [])])].slice(0, 10),
      urls_analyzed:  urlAnalyses,
      otp_patterns:   otpResult.patterns,
      email_security: emailResult.findings,
      ai_explanation: mistralResult?.explanation  || '',
      fraud_type:     mistralResult?.fraud_type   || '',
      safety_tip:     mistralResult?.safety_tip   || '',
      model_used:     mlResult ? 'hybrid-5layer' : 'rule-based+ai',
      // Layer breakdown for interactive UI
      layer_scores: {
        rule:     ruleResult.score,
        otp:      otpResult.score,
        email:    emailResult.score,
        ml:       mlResult ? (mlResult.confidence || 0) : null,
        ai_adj:   mistralResult?.confidence_adjustment || 0,
        url:      phishUrls.length > 0 ? 85 : suspUrls.length > 0 ? 45 : 0,
      },
    };

    // ── Save to DB — ensure classification is always a valid enum value ──
    const validClass = ['fraud','suspicious','genuine'].includes(classification)
      ? classification : 'genuine';

    const scan = await Scan.create({
      message: clean, source,
      classification:      validClass,
      confidence:          score,
      threat_level,
      reasons:             finalResult.reasons,
      suspicious_keywords: finalResult.suspicious_keywords,
      urls_analyzed:       urlAnalyses.map(u => ({
        url: u.url, verdict: u.verdict,
        risk_score: u.risk_score, threat_level: u.threat_level, reasons: u.reasons,
      })),
      model_used:     finalResult.model_used,
      ai_explanation: finalResult.ai_explanation,
    });

    const response = { ...finalResult, scanId: scan._id };
    cache.set(key, { data: response, ts: Date.now() });
    return res.json(response);
  } catch (err) { next(err); }
};

// ── analyzeUrl ────────────────────────────────────────────────────────────
exports.analyzeUrl = async (req, res, next) => {
  try {
    const { url } = req.body;
    const key = cacheKey(url);
    if (urlCache.has(key)) {
      const hit = urlCache.get(key);
      if (Date.now() - hit.ts < CACHE_TTL) return res.json({ ...hit.data, cached: true });
      urlCache.delete(key);
    }
    const result = await analyzeUrlComprehensive(url, {
      vtKey:        env.VIRUSTOTAL_API_KEY,
      phishTankKey: env.PHISHTANK_API_KEY,
    });
    urlCache.set(key, { data: result, ts: Date.now() });
    return res.json(result);
  } catch (err) { next(err); }
};

// ── analyzeUrlDeep ────────────────────────────────────────────────────────
exports.analyzeUrlDeep = async (req, res, next) => {
  try {
    const { url } = req.body;
    const result = await analyzeUrlFull(url, {
      vtKey:        env.VIRUSTOTAL_API_KEY,
      phishTankKey: env.PHISHTANK_API_KEY,
      deepScan:     true,
    });
    return res.json(result);
  } catch (err) { next(err); }
};

// ── domainIntel ───────────────────────────────────────────────────────────
exports.domainIntel = async (req, res, next) => {
  try {
    const { url } = req.body;
    const intel = await checkDomainIntelligence(url, 50);
    if (!intel) return res.status(503).json({ error: 'Domain Intelligence server offline. Run: cd ml-model && python domain_intel.py' });
    return res.json(intel);
  } catch (err) { next(err); }
};
