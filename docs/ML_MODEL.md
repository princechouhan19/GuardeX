# GuardeX — ML Model Documentation
**Version 2.1** | Python + scikit-learn + Flask | Last updated: 2026

---

## Architecture Overview

Two Python servers:

| Server | Port | Purpose |
|---|---|---|
| `ml_server.py` | 5001 | Fraud/spam text classification |
| `domain_intel.py` | 5002 | Domain intel: nmap + WHOIS + SSL + LBP graph |

---

## ML Server (Port 5001)

### Model Pipeline

```
Input text
    ↓
Preprocessing
  - lowercase
  - URL → 'url' token
  - 4+ digit numbers → 'number' token
  - currency symbols → 'currency' token
  - remove special chars
  - stopword removal
  - Porter stemming
    ↓
TF-IDF Vectorizer (5000 features, unigrams + bigrams, sublinear_tf=True)
    ↓
Voting Ensemble (soft voting, weights [1, 2, 2])
  - Naive Bayes (alpha=0.1)
  - Logistic Regression (C=5, class_weight=balanced)
  - Random Forest (100 trees, class_weight=balanced)
    ↓
Probability of fraud (0.0 - 1.0)
    ↓
Rule-based fusion:
  - Keyword scoring (40% weight)
  - ML probability (60% weight)
  - URL boost (+25 if phishing URL in message)
    ↓
Final verdict: fraud / suspicious / genuine
```

### Rule-Based Layer (in ml_server.py)

High-risk keywords (+20 each): OTP sharing requests, account blocked, unauthorized transaction, lottery wins, etc.

Medium-risk keywords (+10 each): urgent, alert, verify, confirm, etc.

OTP patterns: regex matching `\bOTP\b.*\d{4,8}` — detected separately

Suspicious URL patterns: bit.ly, tinyurl, .xyz, .tk, .ml, .ga domains

### Training

Dataset: Kaggle SMS Spam Collection (5574 messages) + 30+ custom Indian OTP/transaction fraud samples.

```bash
# First time only — takes ~30 seconds
cd ml-model
python train_model.py
```

Artifacts saved: `model.pkl` + `vectorizer.pkl`

### Performance Metrics (on test set)

| Metric | Value |
|---|---|
| Accuracy | ~97% |
| Precision | ~97% |
| Recall | ~97% |
| F1 Score | ~97% |

### API Endpoint

**POST `/predict`**
```json
Request:  { "message": "Your OTP is 123456 share with agent" }
Response: {
  "classification": "fraud",
  "confidence": 89,
  "threat_level": "High",
  "rule_score": 35,
  "ml_score": 91,
  "reasons": ["OTP sharing request detected"],
  "suspicious_keywords": ["otp", "share"],
  "urls_analyzed": [],
  "model_used": "hybrid"
}
```

**POST `/analyze-url`**
```json
Request:  { "url": "bit.ly/secure-bank" }
Response: { "verdict": "phishing", "risk_score": 75, "reasons": [...] }
```

---

## Domain Intelligence Server (Port 5002)

### Capabilities

#### 1. Nmap Port Scan
- Scans top web + suspicious ports: 21, 22, 23, 25, 53, 80, 443, 3389, 4444, 5900, 6667, 8080, 8443, 8888, 9200, 27017
- Flags: FTP, Telnet, RDP, Metasploit default port, Elasticsearch, MongoDB
- Requires: `nmap` executable installed + `python-nmap` package

**Install nmap on Windows**: https://nmap.org/download.html

#### 2. WHOIS Domain Age
- Domains < 30 days old: +50 risk score (extremely suspicious)
- Domains < 90 days: +35
- Domains < 365 days: +10
- Requires: `python-whois` package

#### 3. DNS Analysis
- Resolves IPs, checks for CDN (Cloudflare, Akamai, etc.)
- Private IP detection (+40 score)

#### 4. SSL Certificate Analysis
- Validates certificate, checks issuer (Let's Encrypt → common in phishing)
- Detects self-signed certs
- Checks validity period (< 100 days → suspicious)

#### 5. LBP Graph Score (Loopy Belief Propagation)
Based on arxiv.org/abs/2501.06912 — efficient phishing detection using graph ML.

**4-node star graph:**
```
[URL node] ── [domain_node]
           ├── [network_node]  (nmap signals)
           ├── [age_node]      (WHOIS age)
           └── [ssl_node]      (certificate)
```

Each node sends belief messages to neighbors via min-sum algorithm (3 iterations). Final `lbp_probability` represents graph-level consensus that the URL is malicious.

### API Endpoint

**POST `/domain-intel`**
```json
Request:  { "url": "bit.ly/fake-sbi", "heuristic_score": 65 }
Response: {
  "hostname": "bit.ly",
  "intel_score": 72,
  "findings": ["URL shortener hides destination", "Domain 12 days old"],
  "layers": {
    "nmap":  { "open_ports": [...], "suspicious": [4444], "score": 30 },
    "whois": { "age_days": 12, "score": 50, "registrar": "..." },
    "dns":   { "ips": ["1.2.3.4"], "score": 0 },
    "ssl":   { "valid": true, "issuer": "Let's Encrypt", "score": 10 },
    "lbp":   { "lbp_probability": 0.84, "lbp_score": 84, "interpretation": "..." }
  }
}
```

---

## Quick Start

```bash
cd ml-model

# One command does everything:
python install_and_run.py
# → Installs packages
# → Downloads NLTK data
# → Trains model if needed
# → Starts ML server (5001) + Domain Intel server (5002)

# Or manually:
pip install -r requirements.txt
python train_model.py       # once
python ml_server.py         # port 5001
python domain_intel.py      # port 5002 (separate terminal)
```

---

## Requirements

```
scikit-learn>=1.3.0
pandas>=1.5.0
numpy>=1.24.0
nltk>=3.8.0
flask>=2.3.0
flask-cors>=4.0.0
python-nmap>=0.7.1     # also needs nmap binary
python-whois>=0.9.4
```

## Health Checks

- `GET http://localhost:5001/health` → ML server status + model loaded
- `GET http://localhost:5002/health` → Domain Intel status + nmap/whois availability
