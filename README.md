# GuardeX — Hybrid Fraud Detection System
### Techkriti 2026 · IIT Kanpur · Online Fraud & Spam Track

---

## 🏗 Architecture Overview

```
User (Web / Chrome Extension)
         │
         ▼
  Next.js Frontend (port 3000)
         │  /api/* proxy rewrites
         ▼
  Node.js / Express Backend (port 4000)
    ├── Rule Engine          → instant keyword/pattern detection
    ├── Python ML Server ──► Flask (port 5001)
    │     └── sklearn Ensemble (NB + LR + RF + TF-IDF)
    ├── Mistral AI API       → deep reasoning + explanation
    └── URL Analyzer         → domain/TLD/shortener heuristics
         │
         ▼
  MongoDB Atlas (M0 free tier)
    └── Scan history, stats, 30-day TTL
```

**Detection Pipeline (3 layers fused):**
1. **Rule Engine** (< 5ms) — catches obvious fraud instantly
2. **ML Model** (< 100ms) — sklearn TF-IDF ensemble, trained on Kaggle SMS Spam + custom OTP/transaction data
3. **Mistral AI** (< 3s) — explains *why* the message is fraud in plain English

Final confidence = `rule_score × 0.4 + ml_score × 0.6`, boosted if phishing URLs found.

---

## 📁 Folder Structure

```
guardex/
├── backend/                   # Node.js Express API
│   ├── config/
│   │   ├── db.js              # MongoDB connection
│   │   └── env.js             # Environment variables
│   ├── controllers/
│   │   ├── analyzeController.js  # Main detection logic
│   │   ├── historyController.js
│   │   └── statsController.js
│   ├── middlewares/
│   │   ├── validateMiddleware.js
│   │   └── errorMiddleware.js
│   ├── models/
│   │   └── Scan.js            # MongoDB schema
│   ├── routes/
│   │   ├── analyzeRoutes.js
│   │   ├── historyRoutes.js
│   │   └── statsRoutes.js
│   ├── utils/
│   │   └── textUtils.js
│   ├── .env.example
│   ├── package.json
│   └── server.js
│
├── frontend/                  # Next.js dashboard
│   ├── components/Layout/     # Sidebar, shell layout
│   ├── features/
│   │   ├── dashboard/         # StatCard, TrendChart, KeywordsPanel
│   │   ├── analyzer/          # Message scan UI + ResultCard
│   │   └── urlchecker/        # URL analysis UI
│   ├── pages/
│   │   ├── index.js           # Dashboard
│   │   ├── analyze.js         # Message scanner
│   │   ├── url-check.js       # URL checker
│   │   └── history.js         # Scan history
│   ├── services/api.js        # All API calls in one place
│   ├── styles/                # SCSS variables + global styles
│   ├── next.config.js
│   └── package.json
│
├── ml-model/                  # Python ML sidecar
│   ├── train_model.py         # Train + save model artifacts
│   ├── ml_server.py           # Flask API server (port 5001)
│   ├── requirements.txt
│   └── spam.csv               # ← Download from Kaggle (see below)
│
└── chrome-extension/          # MV3 Chrome Extension
    ├── manifest.json
    ├── background/
    │   └── background.js      # Service worker, context menus, notifications
    ├── content/
    │   ├── content.js         # DOM scanner, link hover, page banner
    │   └── content.css        # Injected styles for overlays
    ├── popup/
    │   ├── popup.html
    │   ├── popup.css
    │   └── popup.js
    └── icons/                 # Add your icon PNGs here
```

---

## 🚀 Setup Guide (Step by Step)

### Step 1 — MongoDB Atlas

1. Go to [mongodb.com/atlas](https://www.mongodb.com/atlas) → create free M0 cluster
2. Create a database user (username + password)
3. Whitelist IP: `0.0.0.0/0` (for hackathon demo)
4. Copy the connection string → you'll use it in Step 3

### Step 2 — Mistral API Key

1. Go to [console.mistral.ai](https://console.mistral.ai)
2. Create API key → copy it
3. Your $100 credits will be used for `mistral-small-latest` calls (~$0.0002/call = 500,000 calls!)

### Step 3 — Backend Setup

```bash
cd backend
cp .env.example .env
# Edit .env:
#   MONGO_URI=mongodb+srv://user:pass@cluster.mongodb.net/guardex
#   MISTRAL_API_KEY=your_key_here
#   ML_API_URL=http://localhost:5001

npm install
npm run dev
# ✓ API running on http://localhost:4000
```

### Step 4 — ML Model (Python sidecar)

```bash
cd ml-model

# Install Python dependencies
pip install -r requirements.txt

# Download Kaggle dataset (free):
# https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset
# → Download "spam.csv" → place it in ml-model/spam.csv

# Train the model (takes ~30 seconds)
python train_model.py
# Output:
#   ✓ Model saved → ml-model/model.pkl
#   ✓ Vectorizer saved → ml-model/vectorizer.pkl
#   Accuracy: 0.97xx  Precision: 0.97xx  F1: 0.97xx

# Start Flask ML server
python ml_server.py
# ✓ ML API running on http://localhost:5001
```

> **If you skip the Kaggle dataset:** The model still trains on the 30+ custom OTP/transaction fraud messages built into `train_model.py`. Results will be acceptable. For better accuracy, download the dataset.

### Step 5 — Frontend Setup

```bash
cd frontend
cp .env.local.example .env.local
# NEXT_PUBLIC_API_URL=http://localhost:4000

npm install
npm run dev
# ✓ Dashboard at http://localhost:3000
```

### Step 6 — Chrome Extension

1. Open Chrome → go to `chrome://extensions/`
2. Enable **Developer Mode** (top right toggle)
3. Click **Load unpacked**
4. Select the `chrome-extension/` folder
5. Extension is now installed — click the puzzle icon to pin it

> **Icons:** Add `icon16.png`, `icon48.png`, `icon128.png` to `chrome-extension/icons/`. Use any shield icon or generate from [favicon.io](https://favicon.io).

---

## 🔌 API Reference

### POST `/api/analyze/message`
```json
{ "message": "Your OTP is 492810 click here", "source": "web" }
```
Response:
```json
{
  "classification": "fraud",
  "confidence": 87,
  "threat_level": "High",
  "rule_score": 60,
  "ml_score": 91,
  "reasons": ["OTP sharing request detected", "Suspicious URL found"],
  "suspicious_keywords": ["otp", "click here"],
  "urls_analyzed": [{ "url": "...", "verdict": "phishing", "risk_score": 75 }],
  "ai_explanation": "This message tries to trick you into sharing your OTP...",
  "fraud_type": "OTP Scam",
  "safety_tip": "Never share your OTP with anyone, including bank representatives.",
  "model_used": "hybrid"
}
```

### POST `/api/analyze/url`
```json
{ "url": "bit.ly/secure-bank" }
```

### GET `/api/stats`
Returns dashboard statistics: totals, last 7 days, top keywords.

### GET `/api/history?page=1&limit=20&classification=fraud`
Returns paginated scan history.

---

## 🧩 Chrome Extension Features (Your Winning Edge)

| Feature | How it works |
|---|---|
| **Auto page scan** | Reads DOM text on page load, sends to backend for analysis |
| **Link hover tooltip** | Shows risk score when mouse hovers any link for 600ms |
| **Phishing link marker** | Outlines dangerous links in red with risk % badge |
| **Page threat banner** | Red full-width warning if fraud content detected on page |
| **Context menu scan** | Right-click selected text → "GuardeX: Scan selected text" |
| **Context menu URL** | Right-click any link → "GuardeX: Check this link" |
| **Popup analyzer** | Manual message scan + URL check inside popup |
| **Page scanner tab** | Full page scan with link analysis from popup |
| **Inline overlay** | Context scan shows floating result card on the page |
| **Push notifications** | Chrome notification when fraud is found |
| **Settings** | Toggle auto-scan and hover-check per user preference |

---

## 🎯 Deployment (Production)

### Backend → Railway (free)
```bash
# In backend/
# Set environment variables in Railway dashboard
# Deploy: connect GitHub repo → Railway auto-deploys
```

### ML Server → Render (free)
```bash
# In ml-model/
# Add render.yaml:
services:
  - type: web
    name: guardex-ml
    runtime: python
    buildCommand: pip install -r requirements.txt
    startCommand: python ml_server.py
    envVars:
      - key: PORT
        value: 5001
```

### Frontend → Vercel (free)
```bash
cd frontend
npx vercel deploy
# Set NEXT_PUBLIC_API_URL to your Railway backend URL
```

---

## 📊 For Your Presentation

**Detection accuracy claim:** "Our hybrid model achieves ~97% accuracy on standard SMS spam datasets, with additional OTP and transaction fraud patterns trained specifically for Indian financial fraud patterns."

**Innovation pitch:** "Unlike basic spam filters that rely on a single method, GuardeX uses a three-layer hybrid pipeline — rule-based detection for instant response, a trained ML ensemble for statistical classification, and Mistral AI for contextual reasoning and plain-English explanation. The Chrome extension extends this to the browser level, actively scanning every page the user visits."

**Architecture slide quote:** "Inspired by multi-layer detection architectures used by Google Gmail and Microsoft Defender — we combine speed (rule engine < 5ms), accuracy (ML < 100ms), and intelligence (AI explanation < 3s)."

---

## 🐛 Troubleshooting

| Problem | Fix |
|---|---|
| `Cannot reach server` in extension | Make sure backend runs on port 4000; check CORS config |
| ML model not found | Run `python train_model.py` first in ml-model/ |
| Mistral returns null | Check MISTRAL_API_KEY in backend .env |
| MongoDB connection failed | Check MONGO_URI, IP whitelist in Atlas |
| Extension can't scan page | chrome:// and file:// pages are blocked by Chrome security — test on real websites |
