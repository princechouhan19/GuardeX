# GuardeX — Backend Documentation
**Version 2.1** | Node.js + Express + MongoDB | Last updated: 2026

---

## Stack
- **Runtime**: Node.js 18+
- **Framework**: Express 4
- **Database**: MongoDB Atlas (Mongoose)
- **AI**: Mistral API (`mistral-small-latest`)
- **HTTP Client**: Axios

---

## Folder Structure

```
backend/
├── server.js             → Entry point: middleware, routes, listen
├── config/
│   ├── env.js            → All env vars with defaults
│   └── db.js             → MongoDB Atlas connection
├── controllers/
│   ├── analyzeController.js  → Core detection logic (5 layers)
│   ├── historyController.js  → Scan history CRUD
│   └── statsController.js    → Dashboard aggregations
├── middlewares/
│   ├── validateMiddleware.js → Input validation + sanitization
│   └── errorMiddleware.js    → Global error handler
├── models/
│   └── Scan.js               → MongoDB schema
├── routes/
│   ├── analyzeRoutes.js      → /api/analyze/*
│   ├── historyRoutes.js      → /api/history
│   └── statsRoutes.js        → /api/stats
└── utils/
    ├── textUtils.js          → sanitizeMessage, extractUrls
    └── urlIntelligence.js    → 6-layer URL threat engine
```

---

## API Reference

### POST `/api/analyze/message`
Runs the 5-layer message detection pipeline.

**Request:**
```json
{ "message": "Your OTP is 123456 click here", "source": "web" }
```

**Response:**
```json
{
  "classification": "fraud",        // fraud | suspicious | genuine
  "confidence": 78,                  // 0-100
  "threat_level": "High",           // High | Medium | Low
  "reasons": ["OTP sharing request detected", "..."],
  "suspicious_keywords": ["otp", "click"],
  "urls_analyzed": [{ "url": "...", "verdict": "phishing", "risk_score": 82 }],
  "ai_explanation": "This message tries to...",
  "fraud_type": "OTP scam",
  "safety_tip": "Never share OTP with anyone",
  "model_used": "hybrid-5layer",
  "layer_scores": {
    "rule": 35,      // Rule engine score
    "otp": 40,       // OTP detector score
    "email": 0,      // Email analysis score
    "ml": 72,        // ML model confidence
    "ai_adj": 10,    // Mistral adjustment (-20 to +20)
    "url": 85        // URL scan score (0 if no URLs)
  },
  "scanId": "mongo_object_id"
}
```

### POST `/api/analyze/url`
Standard 5-layer URL analysis (fast, ~200ms).

### POST `/api/analyze/url/deep`
Full 6-layer analysis including nmap port scan, WHOIS age, LBP graph score.
⚠️ Slow (~5-15s) — requires domain_intel.py running on port 5002.

### POST `/api/analyze/domain`
Raw domain intelligence (nmap + WHOIS + SSL + DNS + LBP) pass-through.

### GET `/api/history?page=1&limit=20&classification=fraud`
Returns paginated scan history.

### DELETE `/api/history`
Clears all history.

### GET `/api/stats`
Returns: total, fraud count, suspicious count, genuine count, last 7 days, top keywords.

### GET `/api/health`
Returns `{ "status": "ok", "timestamp": "..." }`

---

## Detection Pipeline

### Layer 1 — Rule Engine (`ruleBasedScore`)
Regex-based scoring with proper benign reduction:
- High-risk patterns: +20-35 each (OTP sharing, fake transactions, brand impersonation)
- Medium patterns: +8-15 each (urgency, penalties, delivery scams)
- **Benign reduction**: Short messages with no signals get -10 to -20 (fixes "hi = 50%" bug)
- Genuine patterns (confirmed delivery, meeting reminders): -8 each

### Layer 2 — OTP & Transaction Detector
- OTP + sharing request = +40 (critical)
- OTP informational only = +5
- Transaction amount + link = +30

### Layer 3 — Email Structure Analyzer
- Suspicious sender domain = +20
- No-reply with spam pattern = +5
- Suspicious subject keywords = +12

### Layer 4 — ML Model (Python Flask, port 5001)
- TF-IDF + Voting Ensemble (NB + LR + RF)
- Returns: `confidence`, `classification`, `ml_score`
- Gracefully degraded if offline

### Layer 5 — Mistral AI
- `mistral-small-latest` model
- Returns: `explanation`, `fraud_type`, `confidence_adjustment` (-20 to +20), `safety_tip`
- `confidence_adjustment` allows AI to push score up or down
- Gracefully degraded if no API key

### Fusion Formula
```
With ML available:
  fused = rule×0.40 + ml×0.40 + otp×0.10 + email×0.10

Without ML:
  fused = rule×0.60 + otp×0.25 + email×0.15

Then:
  fused += hasPhishUrls ? 22 : 0
  fused += mistralAdjustment (±20 max)

Classification:
  fused < 28  → genuine
  fused 28-61 → suspicious
  fused ≥ 62  → fraud
```

---

## URL Intelligence Engine (`utils/urlIntelligence.js`)

6 layers for URL analysis:

| Layer | Method | Description |
|---|---|---|
| A | Heuristic | TLD, subdomain count, brand impersonation, @, double-slash |
| B | Backlink Trust | PageRank-inspired trust score, URLGBM token analysis |
| C | N-Map Topology | Shannon entropy, punycode, query param analysis, Levenshtein typosquat |
| D | VirusTotal | 70+ antivirus engines (requires free API key) |
| E | URLhaus | abuse.ch malware database (no key needed) |
| E2 | OpenPhish | Active phishing feed cached in memory (no key needed) |
| E3 | PhishTank | Community verified phishing (optional free key) |
| F | Domain Intel | nmap + WHOIS + LBP via Python port 5002 (deep scan only) |

---

## Environment Variables

```env
PORT=4000
MONGO_URI=mongodb+srv://...
MISTRAL_API_KEY=...          # console.mistral.ai — $100 free credits, email only
VIRUSTOTAL_API_KEY=           # virustotal.com — free, email only
PHISHTANK_API_KEY=            # phishtank.org — free, email only (optional)
ML_API_URL=http://localhost:5001
DOMAIN_INTEL_URL=http://localhost:5002
```

---

## Running the Backend

```bash
cd backend
cp .env.example .env
# Fill in MONGO_URI and MISTRAL_API_KEY
npm install
npm run dev     # nodemon, auto-restart
# → http://localhost:4000
```

---

## Security Measures
- **CORS**: Allows localhost + chrome-extension:// origins only
- **Helmet**: HTTP security headers
- **Rate limiting**: 200 req/15min per IP
- **Input sanitization**: strips HTML, null bytes, prompt injection tokens (`<|...|>`)
- **Input size limit**: 2000 chars max
- **DB validation**: classification enum enforced (fraud/suspicious/genuine only — 'unknown' never saved)
- **Cache**: 5-min in-memory cache prevents duplicate API calls
