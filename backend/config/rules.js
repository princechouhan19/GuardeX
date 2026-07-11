/**
 * Rule Configuration
 * Centralized rule definitions for the rule-based detection engine
 */

module.exports = {
  // High-risk patterns with scores and reasons
  HIGH_RISK_PATTERNS: [
    { pattern: /\b(click here|click now|click the link)\b/i, score: 22, reason: 'Action-forcing link text', keyword: 'click' },
    { pattern: /\b(verify now|verify your account|verify immediately)\b/i, score: 22, reason: 'Account verification demand', keyword: 'verify' },
    { pattern: /\b(account (blocked|suspended|frozen|restricted))\b/i, score: 25, reason: 'Fake account threat', keyword: 'account' },
    { pattern: /\b(unauthorized (transaction|access|activity))\b/i, score: 28, reason: 'Fake unauthorized transaction alert', keyword: 'unauthorized' },
    { pattern: /\b(you (have |)won|lottery winner|prize winner)\b/i, score: 30, reason: 'Lottery/prize scam language', keyword: 'won' },
    { pattern: /\b(claim (your |the |)(prize|reward|bonus|cash))\b/i, score: 28, reason: 'Claim prize language', keyword: 'claim' },
    { pattern: /\b(share (your |the |)otp)\b/i, score: 35, reason: 'OTP sharing request', keyword: 'otp' },
    { pattern: /\b(enter (your |)bank (detail|credential|info))\b/i, score: 30, reason: 'Bank credential harvesting', keyword: 'bank' },
    { pattern: /\b(kyc (pending|update|expire|expir))\b/i, score: 28, reason: 'Fake KYC update demand', keyword: 'kyc' },
    { pattern: /\b(reactivate (your |)account)\b/i, score: 22, reason: 'Fake reactivation scam', keyword: 'reactivate' },
    { pattern: /\b(income tax|it department|gst|cbi|police)\b.{0,40}\b(arrest|penalty|fine|action)\b/i, score: 32, reason: 'Government impersonation threat', keyword: 'government' },
    { pattern: /\b(investment|trading|crypto).{0,30}\b(\d{2,4}%|guaranteed|assured)\b/i, score: 30, reason: 'Investment scam guarantee', keyword: 'investment' },
    { pattern: /\u20b9\s*[\d,]+\s*(lakh|crore|thousand)/i, score: 15, reason: 'Large amount lure', keyword: 'amount' },
    { pattern: /\b(free (iphone|laptop|car|gift|recharge))\b/i, score: 28, reason: 'Free gift scam', keyword: 'free' },
    { pattern: /\b(job offer|work from home).{0,40}(\u20b9|\$|rs\.?\s*\d)/i, score: 25, reason: 'Fake job offer with payment', keyword: 'job' },
  ],

  // Medium-risk patterns
  MEDIUM_RISK_PATTERNS: [
    { pattern: /\b(urgent|immediately|right now|asap)\b/i, score: 10, reason: 'Urgency language', keyword: 'urgent' },
    { pattern: /\b(limited (time|offer)|expires? (today|tonight|now))\b/i, score: 10, reason: 'Artificial urgency', keyword: 'limited' },
    { pattern: /\b(congratulations|you are (selected|chosen|winner))\b/i, score: 12, reason: 'Social engineering hook', keyword: 'congratulations' },
    { pattern: /\b(penalty|legal action|legal notice|court|lawsuit)\b/i, score: 12, reason: 'Legal threat language', keyword: 'legal' },
    { pattern: /\b(password|pin|cvv|card number).{0,20}(enter|provide|share|send)\b/i, score: 15, reason: 'Credential request', keyword: 'password' },
    { pattern: /\b(refund|cashback|rebate).{0,30}(click|link|http)\b/i, score: 12, reason: 'Fake refund with link', keyword: 'refund' },
    { pattern: /\b(delivery|parcel|package).{0,30}(failed|pending|customs|fee)\b/i, score: 10, reason: 'Delivery scam pattern', keyword: 'delivery' },
  ],

  // Benign patterns that reduce score
  BENIGN_PATTERNS: [
    /\b(your (order|booking|flight|train|appointment|reservation))\b/i,
    /\b(delivered|dispatched|shipped|scheduled|confirmed)\b/i,
    /\bmeet(ing)? at \d/i,
    /\b(good (morning|afternoon|evening|night))\b/i,
    /\b(please (find|see|check|review|note))\b/i,
    /\b(thank you|thanks|regards|sincerely)\b/i,
  ],

  // Benign score reductions
  BENIGN_SCORE_REDUCTIONS: {
    shortMessage: -20,  // Very short messages (<= 8 words)
    mediumMessage: -10, // Medium short messages (<= 15 words)
    genuinePattern: -8,  // Matches benign patterns
  },

  // URL patterns
  SUSPICIOUS_URL_PATTERN: /https?:\/\/\S*(?:bit\.ly|tinyurl|\.xyz|\.tk|\.ml|\.ga|\.cf|\.gq)\S*|bit\.ly\/\S+/gi,
  URL_EXTRACTION_PATTERN: /https?:\/\/[^\s]+|bit\.ly\/[^\s]+|\S+\.(xyz|tk|ml|ga|cf|gq|top|net|com)\S*/gi,

  // OTP patterns
  OTP_WORD_PATTERN: /\botp\b|\bone.?time.?pass|\bverification code\b/i,
  OTP_NUMBER_PATTERN: /\b\d{4,8}\b/,
  OTP_SHARING_PATTERN: /share|send|give|tell|provide|divulge/i,

  // Financial patterns
  FINANCIAL_AMOUNT_PATTERN: /\u20b9\s*[\d,]+/,
  FINANCIAL_KEYWORDS: /(debit|credit|transfer|sent|receiv)/i,

  // Classification thresholds
  CLASSIFICATION_THRESHOLDS: {
    genuine: 28,
    suspicious: 62,
  },

  // Score weights for fusion
  FUSION_WEIGHTS: {
    withML: {
      rule: 0.40,
      ml: 0.40,
      otp: 0.10,
      email: 0.10,
    },
    withoutML: {
      rule: 0.60,
      otp: 0.25,
      email: 0.15,
    },
  },

  // Phishing URL boost
  PHISHING_URL_BOOST: 22,
  SUSPICIOUS_URL_BOOST: 10,

  // Cache configuration
  CACHE_TTL: 5 * 60 * 1000, // 5 minutes
  MAX_CACHE_SIZE: 1000,
};
