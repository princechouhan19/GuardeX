const axios = require('axios');
const Scan = require('../models/Scan');
const env = require('../config/env');
const logger = require('../config/logger');
const { detectionRequests, mlCallDuration, mistralCallDuration, cacheHits, cacheMisses } = require('../config/metrics');
const { sanitizeMessage } = require('../utils/textUtils');
const { analyzeUrlComprehensive, analyzeUrlFull, checkDomainIntelligence } = require('../utils/urlIntelligence');
const rules = require('../config/rules');
const { DetectionError } = require('../middlewares/errorMiddleware');

// ═══════════════════════════════════════════════════════════════════════════════
//  Cache Configuration
// ═══════════════════════════════════════════════════════════════════════════════
const cache = new Map();
const urlCache = new Map();
const CACHE_TTL = rules.CACHE_TTL;

function cacheKey(s) {
  return s.trim().toLowerCase().slice(0, 120);
}

// ═══════════════════════════════════════════════════════════════════════════════
//  LAYER 1 — Rule-based heuristic engine
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Rule-based scoring with comprehensive keyword + pattern detection
 * @param {string} text - Text to analyze
 * @returns {Object} - Score, reasons, and keywords
 */
function ruleBasedScore(text) {
  const t = text.toLowerCase();
  let score = 0;
  const reasons = [];
  const keywords = [];

  // Apply high-risk patterns
  for (const { pattern, score: patternScore, reason, keyword } of rules.HIGH_RISK_PATTERNS) {
    if (pattern.test(t)) {
      score += patternScore;
      reasons.push(reason);
      if (keyword && !keywords.includes(keyword)) {
        keywords.push(keyword);
      }
    }
  }

  // Apply medium-risk patterns (cap contribution)
  let medScore = 0;
  for (const { pattern, score: patternScore, reason, keyword } of rules.MEDIUM_RISK_PATTERNS) {
    if (pattern.test(t) && medScore < 30) {
      score += patternScore;
      medScore += patternScore;
      reasons.push(reason);
      if (keyword && !keywords.includes(keyword)) {
        keywords.push(keyword);
      }
    }
  }

  // URL/link in message
  const urlMatches = t.match(rules.SUSPICIOUS_URL_PATTERN) || [];
  if (urlMatches.length > 0) {
    score += 20;
    reasons.push('Shortened/suspicious URL in message');
  }

  // OTP number pattern
  const hasOtpWord = rules.OTP_WORD_PATTERN.test(t);
  const hasOtpNum = rules.OTP_NUMBER_PATTERN.test(t);
  if (hasOtpWord && hasOtpNum) {
    score += 8;
    reasons.push('OTP number pattern');
  }

  // Benign signals (REDUCE score)
  const wordCount = t.split(/\s+/).filter(Boolean).length;
  if (wordCount <= 8 && score === 0) score -= 20; // "hi", "hello", "ok"
  if (wordCount <= 15 && score === 0) score -= 10; // "meeting at 5pm"

  // Known genuine patterns
  for (const pattern of rules.BENIGN_PATTERNS) {
    if (pattern.test(t) && score < 30) {
      score -= 8;
    }
  }

  score = Math.max(0, Math.min(100, score));
  return { score, reasons, keywords };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  LAYER 2 — OTP / Transaction pattern detector
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Analyze OTP and transaction patterns
 * @param {string} text - Text to analyze
 * @returns {Object} - Score, patterns, and keywords
 */
function analyzeOtpAndTransaction(text) {
  const t = text.toLowerCase();
  const pats = [];
  let score = 0;

  if (rules.OTP_WORD_PATTERN.test(t) && rules.OTP_NUMBER_PATTERN.test(t)) {
    pats.push('OTP number present');
    // Sharing OTP is high risk, receiving it is normal
    if (rules.OTP_SHARING_PATTERN.test(t)) {
      score += 40;
      pats.push('OTP sharing request detected');
    } else {
      score += 5; // just informational OTP
    }
  }

  if (rules.FINANCIAL_AMOUNT_PATTERN.test(t) && rules.FINANCIAL_KEYWORDS.test(t)) {
    pats.push('Financial transaction amount');
    if (/click|link|verify|http/i.test(t)) {
      score += 30;
      pats.push('Transaction + link = high risk');
    } else {
      score += 3;
    }
  }

  return { score, patterns: pats, keywords: [] };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  LAYER 3 — Email header / SPF/DKIM analysis
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Analyze email structure for phishing indicators
 * @param {string} text - Email text to analyze
 * @returns {Object} - Findings and score
 */
function analyzeEmailStructure(text) {
  const findings = [];
  let score = 0;

  if (/from:.*@/i.test(text)) {
    const fromMatch = text.match(/from:\s*([^\n]+)/i);
    const fromAddr = fromMatch ? fromMatch[1] : '';
    
    // Check for spoofing patterns
    if (/noreply|no-reply|donotreply/i.test(fromAddr)) {
      findings.push('No-reply sender (common in phishing)');
      score += 5;
    }

    const suspDomains = /\.(xyz|tk|ml|ga|cf|gq|top|click|link)>?$/i;
    if (suspDomains.test(fromAddr)) {
      findings.push('Suspicious sender domain');
      score += 20;
    }
  }

  if (/subject:.*(!{2,}|FREE|WIN|URGENT|WINNER)/i.test(text)) {
    findings.push('Suspicious email subject line');
    score += 12;
  }

  return { findings, score };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  LAYER 4 — ML model (Python Flask)
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Call ML model for prediction
 * @param {string} message - Message to analyze
 * @returns {Promise<Object|null>} - ML result or null
 */
async function callML(message) {
  const end = mlCallDuration.startTimer();
  
  try {
    const startTime = Date.now();
    const { data } = await axios.post(
      env.ML_API_URL + '/predict', 
      { message }, 
      { timeout: 6000 }
    );
    
    end({ endpoint: '/predict' });
    
    logger.debug(`ML call completed in ${Date.now() - startTime}ms`);
    return data;
  } catch (error) {
    end({ endpoint: '/predict' });
    logger.warn(`ML service call failed: ${error.message}`);
    return null;
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  LAYER 5 — Mistral AI reasoning
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Call Mistral AI for reasoning and explanation
 * @param {string} message - Message to analyze
 * @returns {Promise<Object|null>} - Mistral result or null
 */
async function callMistral(message) {
  if (!env.MISTRAL_API_KEY) {
    logger.debug('Mistral API key not configured, skipping AI analysis');
    return null;
  }

  const end = mistralCallDuration.startTimer();

  try {
    const startTime = Date.now();
    const { data } = await axios.post(
      env.MISTRAL_API_URL,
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
        headers: {
          Authorization: 'Bearer ' + env.MISTRAL_API_KEY,
          'Content-Type': 'application/json',
        },
        timeout: 10000,
      }
    );

    end();
    
    const text = data.choices[0]?.message?.content;
    
    if (text) {
      try {
        const result = JSON.parse(text);
        logger.debug(`Mistral call completed in ${Date.now() - startTime}ms`);
        return result;
      } catch (parseError) {
        logger.warn(`Failed to parse Mistral response: ${parseError.message}`);
        return null;
      }
    }
    
    return null;
  } catch (error) {
    end();
    logger.warn(`Mistral API call failed: ${error.message}`);
    return null;
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  FUSION ENGINE — combine all 5 layers into final verdict
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Fuse scores from all layers into final classification
 * @param {Object} ruleResult - Rule engine result
 * @param {Object} otpResult - OTP detector result
 * @param {Object} emailResult - Email analyzer result
 * @param {Object|null} mlResult - ML model result
 * @param {Object|null} mistralResult - Mistral AI result
 * @param {boolean} hasPhishUrls - Whether phishing URLs were found
 * @returns {Object} - Final score, classification, and threat level
 */
function fuseScores(ruleResult, otpResult, emailResult, mlResult, mistralResult, hasPhishUrls) {
  const rule = ruleResult.score;
  const otp = otpResult.score;
  const email = emailResult.score;
  const ml = mlResult ? (mlResult.confidence || 0) : null;
  const adj = mistralResult?.confidence_adjustment || 0;

  let fused;

  if (ml !== null) {
    // ML available: weighted hybrid
    fused = rule * rules.FUSION_WEIGHTS.withML.rule +
           ml * rules.FUSION_WEIGHTS.withML.ml +
           otp * rules.FUSION_WEIGHTS.withML.otp +
           email * rules.FUSION_WEIGHTS.withML.email;
  } else {
    // ML offline: rule + layers only
    fused = rule * rules.FUSION_WEIGHTS.withoutML.rule +
           otp * rules.FUSION_WEIGHTS.withoutML.otp +
           email * rules.FUSION_WEIGHTS.withoutML.email;
  }

  // Phishing URL boost
  if (hasPhishUrls) {
    fused = Math.min(fused + rules.PHISHING_URL_BOOST, 100);
  }

  // Mistral adjustment (capped to prevent overcorrection)
  fused = Math.max(0, Math.min(100, fused + adj));

  // Classification thresholds
  const score = Math.round(fused);
  let classification;
  if (score >= rules.CLASSIFICATION_THRESHOLDS.suspicious) {
    classification = 'fraud';
  } else if (score >= rules.CLASSIFICATION_THRESHOLDS.genuine) {
    classification = 'suspicious';
  } else {
    classification = 'genuine';
  }

  const threat_level = classification === 'fraud' ? 'High'
    : classification === 'suspicious' ? 'Medium' : 'Low';

  return { score, classification, threat_level };
}

// ═══════════════════════════════════════════════════════════════════════════════
//  MAIN: analyzeMessage
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Analyze a message for fraud using 5-layer detection pipeline
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 * @returns {Promise<void>}
 */
exports.analyzeMessage = async (req, res, next) => {
  const endTimer = req.metricsEnd;
  
  try {
    const { message, source = 'web' } = req.body;
    const clean = sanitizeMessage(message);
    const key = cacheKey(clean);

    // Cache hit
    if (cache.has(key)) {
      const hit = cache.get(key);
      if (Date.now() - hit.ts < CACHE_TTL) {
        cacheHits.inc({ cache_type: 'message' });
        const response = { ...hit.data, cached: true };
        if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 200 });
        return res.json(response);
      }
      cache.delete(key);
    } else {
      cacheMisses.inc({ cache_type: 'message' });
    }

    // Extract URLs from message for scanning
    const foundUrls = [...new Set(clean.match(rules.URL_EXTRACTION_PATTERN) || [])].slice(0, 3);

    // Layers 1-3 are synchronous (instant)
    const ruleResult = ruleBasedScore(clean);
    const otpResult = analyzeOtpAndTransaction(clean);
    const emailResult = analyzeEmailStructure(clean);

    // Layers 4+5 and URL scans run in parallel
    const [mlResult, mistralResult, ...urlAnalyses] = await Promise.all([
      callML(clean),
      callMistral(clean),
      ...foundUrls.map(u => analyzeUrlComprehensive(u, {
        vtKey: env.VIRUSTOTAL_API_KEY,
        phishTankKey: env.PHISHTANK_API_KEY,
      })),
    ]);

    const phishUrls = urlAnalyses.filter(u => u.verdict === 'phishing');
    const suspUrls = urlAnalyses.filter(u => u.verdict === 'suspicious');

    // Fuse all layers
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
      ...(suspUrls.length > 0 ? ['Suspicious URL in message'] : []),
    ].filter(Boolean);

    const finalResult = {
      classification,
      confidence: score,
      threat_level,
      reasons: [...new Set(allReasons)].slice(0, 8),
      suspicious_keywords: [...new Set([...ruleResult.keywords, ...(mlResult?.suspicious_keywords || [])])].slice(0, 10),
      urls_analyzed: urlAnalyses,
      otp_patterns: otpResult.patterns,
      email_security: emailResult.findings,
      ai_explanation: mistralResult?.explanation || '',
      fraud_type: mistralResult?.fraud_type || '',
      safety_tip: mistralResult?.safety_tip || '',
      model_used: mlResult ? 'hybrid-5layer' : 'rule-based+ai',
      // Layer breakdown for interactive UI
      layer_scores: {
        rule: ruleResult.score,
        otp: otpResult.score,
        email: emailResult.score,
        ml: mlResult ? (mlResult.confidence || 0) : null,
        ai_adj: mistralResult?.confidence_adjustment || 0,
        url: phishUrls.length > 0 ? 85 : suspUrls.length > 0 ? 45 : 0,
      },
    };

    // Save to DB — ensure classification is always a valid enum value
    const validClass = ['fraud', 'suspicious', 'genuine'].includes(classification)
      ? classification : 'genuine';

    const scan = await Scan.create({
      message: clean,
      source,
      classification: validClass,
      confidence: score,
      threat_level,
      reasons: finalResult.reasons,
      suspicious_keywords: finalResult.suspicious_keywords,
      urls_analyzed: urlAnalyses.map(u => ({
        url: u.url,
        verdict: u.verdict,
        risk_score: u.risk_score,
        threat_level: u.threat_level,
        reasons: u.reasons,
      })),
      model_used: finalResult.model_used,
      ai_explanation: finalResult.ai_explanation,
    });

    // Track detection request
    detectionRequests.inc({
      classification: validClass,
      source,
      model_used: finalResult.model_used,
    });

    const response = { ...finalResult, scanId: scan._id };
    cache.set(key, { data: response, ts: Date.now() });
    
    if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 200 });
    
    return res.json(response);
  } catch (err) {
    logger.error('Error in analyzeMessage:', {
      error: err.message,
      stack: env.NODE_ENV === 'development' ? err.stack : undefined,
    });
    
    if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 500 });
    
    next(new DetectionError('Error processing detection request', { 
      originalError: err.message 
    }));
  }
};

// ═══════════════════════════════════════════════════════════════════════════════
//  analyzeUrl
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Analyze a URL for threats
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 * @returns {Promise<void>}
 */
exports.analyzeUrl = async (req, res, next) => {
  const endTimer = req.metricsEnd;
  
  try {
    const { url } = req.body;
    const key = cacheKey(url);

    if (urlCache.has(key)) {
      const hit = urlCache.get(key);
      if (Date.now() - hit.ts < CACHE_TTL) {
        cacheHits.inc({ cache_type: 'url' });
        const response = { ...hit.data, cached: true };
        if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 200 });
        return res.json(response);
      }
      urlCache.delete(key);
    } else {
      cacheMisses.inc({ cache_type: 'url' });
    }

    const result = await analyzeUrlComprehensive(url, {
      vtKey: env.VIRUSTOTAL_API_KEY,
      phishTankKey: env.PHISHTANK_API_KEY,
    });

    urlCache.set(key, { data: result, ts: Date.now() });
    
    if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 200 });
    
    return res.json(result);
  } catch (err) {
    logger.error('Error in analyzeUrl:', {
      error: err.message,
      stack: env.NODE_ENV === 'development' ? err.stack : undefined,
    });
    
    if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 500 });
    
    next(new DetectionError('Error analyzing URL', {
      originalError: err.message,
    }));
  }
};

// ═══════════════════════════════════════════════════════════════════════════════
//  analyzeUrlDeep
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Perform deep URL analysis with all layers
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 * @returns {Promise<void>}
 */
exports.analyzeUrlDeep = async (req, res, next) => {
  const endTimer = req.metricsEnd;
  
  try {
    const { url } = req.body;
    const result = await analyzeUrlFull(url, {
      vtKey: env.VIRUSTOTAL_API_KEY,
      phishTankKey: env.PHISHTANK_API_KEY,
      deepScan: true,
    });
    
    if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 200 });
    
    return res.json(result);
  } catch (err) {
    logger.error('Error in analyzeUrlDeep:', {
      error: err.message,
      stack: env.NODE_ENV === 'development' ? err.stack : undefined,
    });
    
    if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 500 });
    
    next(new DetectionError('Error performing deep URL analysis', {
      originalError: err.message,
    }));
  }
};

// ═══════════════════════════════════════════════════════════════════════════════
//  domainIntel
// ═══════════════════════════════════════════════════════════════════════════════
/**
 * Get domain intelligence for a URL
 * @param {Object} req - Express request object
 * @param {Object} res - Express response object
 * @param {Function} next - Express next middleware function
 * @returns {Promise<void>}
 */
exports.domainIntel = async (req, res, next) => {
  const endTimer = req.metricsEnd;
  
  try {
    const { url } = req.body;
    const intel = await checkDomainIntelligence(url, 50);
    
    if (!intel) {
      if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 503 });
      return res.status(503).json({
        error: 'Domain Intelligence server offline. Run: cd ml-model && python domain_intel.py'
      });
    }
    
    if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 200 });
    
    return res.json(intel);
  } catch (err) {
    logger.error('Error in domainIntel:', {
      error: err.message,
      stack: env.NODE_ENV === 'development' ? err.stack : undefined,
    });
    
    if (endTimer) endTimer({ method: req.method, route: req.route?.path || req.path, status_code: 500 });
    
    next(new DetectionError('Error getting domain intelligence', {
      originalError: err.message,
    }));
  }
};
