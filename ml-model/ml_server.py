"""
GuardeX ML API Server
=====================
Serves the trained sklearn model via REST API.
Connect this with the Node.js backend via /api/ml/* proxy.

Start: python ml_server.py
Port:  5001 (Node backend calls this internally)
"""

import os
import re
import pickle
import nltk
from flask import Flask, request, jsonify
from flask_cors import CORS
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer

# ── NLTK setup ───────────────────────────────────────────────────────────────
nltk.download('stopwords', quiet=True)

# ── Load artifacts ────────────────────────────────────────────────────────────
MODEL_DIR = os.path.dirname(__file__)
MODEL_PATH = os.path.join(MODEL_DIR, 'model.pkl')
VEC_PATH   = os.path.join(MODEL_DIR, 'vectorizer.pkl')

model      = None
vectorizer = None

def load_artifacts():
    global model, vectorizer
    if os.path.exists(MODEL_PATH) and os.path.exists(VEC_PATH):
        with open(MODEL_PATH, 'rb') as f:
            model = pickle.load(f)
        with open(VEC_PATH, 'rb') as f:
            vectorizer = pickle.load(f)
        print("✓ Model + vectorizer loaded from disk")
    else:
        print("⚠ Model not found. Run train_model.py first.")

load_artifacts()

# ── Flask app ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app, origins=["http://localhost:3000", "https://your-vercel-app.vercel.app"])

# ── Text preprocessing (must mirror train_model.py) ───────────────────────────
stemmer    = PorterStemmer()
STOP_WORDS = set(stopwords.words('english'))

def preprocess(text: str) -> str:
    text = text.lower()
    text = re.sub(r'http\S+|www\S+', ' url ', text)
    text = re.sub(r'\b\d{4,}\b', ' number ', text)
    text = re.sub(r'[₹$€£]', ' currency ', text)
    text = re.sub(r'[^a-z\s]', ' ', text)
    tokens = text.split()
    tokens = [stemmer.stem(t) for t in tokens if t not in STOP_WORDS and len(t) > 2]
    return ' '.join(tokens)

# ── Rule-based OTP & keyword detection ───────────────────────────────────────
FRAUD_KEYWORDS = {
    'high': [
        'click here', 'verify now', 'account blocked', 'unauthorized transaction',
        'winner', 'won', 'lottery', 'claim prize', 'free iphone', 'limited offer',
        'otp scam', 'share your otp', 'enter bank details', 'reactivate account',
        'kyc pending', 'account suspended', 'immediate action', 'legal action',
    ],
    'medium': [
        'urgent', 'alert', 'verify', 'confirm', 'update now', 'expire',
        'discount', 'offer ends', 'congratulations', 'selected', 'penalty',
    ]
}

OTP_REQUEST_PATTERNS = [
    r'share\s+(your\s+)?otp',
    r'tell\s+(me|us)\s+(your\s+)?otp',
    r'provide\s+(your\s+)?otp',
    r'send\s+(your\s+)?otp',
    r'otp.*?(\d{4,8})',
]

SUSPICIOUS_URL_PATTERN = re.compile(
    r'(bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|cutt\.ly|'
    r'[a-z0-9-]+\.(xyz|tk|ml|ga|cf|gq|top|win|click|link|in(?!/)))',
    re.IGNORECASE
)

def rule_based_score(text: str) -> tuple[int, list[str]]:
    """Returns (0-100 risk score, list of reasons)."""
    text_lower = text.lower()
    score   = 0
    reasons = []

    for kw in FRAUD_KEYWORDS['high']:
        if kw in text_lower:
            score += 20
            reasons.append(f'High-risk keyword: "{kw}"')
            break

    for kw in FRAUD_KEYWORDS['medium']:
        if kw in text_lower:
            score += 10
            reasons.append(f'Suspicious word: "{kw}"')
            break

    for pattern in OTP_REQUEST_PATTERNS:
        if re.search(pattern, text_lower):
            score += 30
            reasons.append("OTP sharing request detected")
            break

    if SUSPICIOUS_URL_PATTERN.search(text_lower):
        score += 25
        reasons.append("Suspicious or shortened URL found")

    if re.search(r'₹\s*\d+.*?(click|link|verify|claim)', text_lower):
        score += 20
        reasons.append("Financial amount paired with action link")

    if re.search(r'(urgent|immediate|now|today|expire|block)', text_lower):
        score += 10
        reasons.append("Urgency/fear language used")

    return min(score, 100), reasons

# ── URL feature extraction ─────────────────────────────────────────────────
def extract_url_features(url: str) -> dict:
    from urllib.parse import urlparse
    suspicious_tlds   = {'.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.win', '.click', '.link'}
    shorteners        = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'adf.ly', 'cutt.ly'}
    phishing_keywords = ['secure', 'login', 'verify', 'update', 'bank', 'account', 'confirm', 'urgent', 'alert', 'claim', 'kyc']

    url_lower = url.lower()
    try:
        parsed = urlparse(url_lower if url_lower.startswith('http') else 'http://' + url_lower)
        domain = parsed.netloc or parsed.path.split('/')[0]
    except Exception:
        domain = url_lower

    risk_score = 0
    reasons    = []

    if any(url_lower.endswith(tld) or f'.{tld.strip(".")}/' in url_lower for tld in suspicious_tlds):
        risk_score += 30; reasons.append("Suspicious domain extension (.xyz, .tk, etc.)")

    if any(s in domain for s in shorteners):
        risk_score += 25; reasons.append("URL shortener hides real destination")

    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
        risk_score += 35; reasons.append("IP address used instead of a real domain")

    found_kw = [k for k in phishing_keywords if k in url_lower]
    if found_kw:
        risk_score += min(len(found_kw) * 8, 30)
        reasons.append(f"Phishing keywords in URL: {', '.join(found_kw)}")

    if url_lower.count('.') > 4:
        risk_score += 20; reasons.append("Too many subdomains (brand impersonation)")

    if not url_lower.startswith('https'):
        risk_score += 10; reasons.append("Not using HTTPS (insecure)")

    if len(url) > 75:
        risk_score += 10; reasons.append("Unusually long URL")

    if domain.count('-') > 2:
        risk_score += 15; reasons.append("Multiple hyphens (impersonation pattern)")

    risk_score = min(risk_score, 100)
    if risk_score >= 60:    verdict, threat = "phishing", "High"
    elif risk_score >= 35:  verdict, threat = "suspicious", "Medium"
    else:                   verdict, threat = "safe", "Low"

    return {"url": url, "verdict": verdict, "threat_level": threat,
            "risk_score": risk_score, "reasons": reasons}

# ── Routes ────────────────────────────────────────────────────────────────────
@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "model_loaded": model is not None})

@app.route('/predict', methods=['POST'])
def predict():
    data = request.get_json(silent=True)
    if not data or 'message' not in data:
        return jsonify({"error": "Missing 'message' field"}), 400

    message = str(data['message']).strip()
    if not message or len(message) < 5:
        return jsonify({"error": "Message too short"}), 400
    if len(message) > 2000:
        return jsonify({"error": "Message too long (max 2000 chars)"}), 400

    # 1. Rule-based layer
    rule_score, rule_reasons = rule_based_score(message)

    # 2. ML layer (if model available)
    ml_score    = 50  # neutral fallback
    ml_verdict  = "unknown"
    if model and vectorizer:
        clean      = preprocess(message)
        vec        = vectorizer.transform([clean])
        proba      = model.predict_proba(vec)[0]
        ml_score   = int(proba[1] * 100)   # fraud probability %
        ml_verdict = "fraud" if ml_score >= 50 else "genuine"

    # 3. Weighted fusion
    if model:
        fused_score = int(rule_score * 0.4 + ml_score * 0.6)
    else:
        fused_score = rule_score

    # 4. Extract URLs from message
    urls_found = re.findall(r'https?://\S+|www\.\S+|bit\.ly/\S+|\S+\.(xyz|tk|ml|ga|cf|gq|top|net|com)\S*', message)
    url_analyses = [extract_url_features(u) for u in urls_found[:3]]

    # Boost score if phishing URLs found
    if any(u['verdict'] == 'phishing' for u in url_analyses):
        fused_score = min(fused_score + 25, 100)
        rule_reasons.append("Phishing URL detected in message")
    elif any(u['verdict'] == 'suspicious' for u in url_analyses):
        fused_score = min(fused_score + 10, 100)

    # 5. Final classification
    if fused_score >= 65:
        classification = "fraud"
        threat_level   = "High"
    elif fused_score >= 40:
        classification = "suspicious"
        threat_level   = "Medium"
    else:
        classification = "genuine"
        threat_level   = "Low"

    # 6. Suspicious keyword highlights
    all_keywords = FRAUD_KEYWORDS['high'] + FRAUD_KEYWORDS['medium']
    msg_lower    = message.lower()
    highlighted  = [kw for kw in all_keywords if kw in msg_lower]

    return jsonify({
        "classification": classification,
        "confidence":     fused_score,
        "threat_level":   threat_level,
        "rule_score":     rule_score,
        "ml_score":       ml_score if model else None,
        "reasons":        rule_reasons,
        "suspicious_keywords": highlighted,
        "urls_analyzed":  url_analyses,
        "model_used":     "hybrid" if model else "rule-based",
    })

@app.route('/analyze-url', methods=['POST'])
def analyze_url():
    data = request.get_json(silent=True)
    if not data or 'url' not in data:
        return jsonify({"error": "Missing 'url' field"}), 400

    url = str(data['url']).strip()
    if not url:
        return jsonify({"error": "Empty URL"}), 400

    return jsonify(extract_url_features(url))

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=False)
