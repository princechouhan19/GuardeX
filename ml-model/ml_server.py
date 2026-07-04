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
import logging
import traceback
from datetime import datetime
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import nltk
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer

# ═══════════════════════════════════════════════════════════════════════════════
#  Logging Configuration
# ═══════════════════════════════════════════════════════════════════════════════
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('ml_server.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════════════════
#  Configuration
# ═══════════════════════════════════════════════════════════════════════════════
MODEL_VERSION = "1.0.0"
MODEL_DIR = os.path.dirname(__file__)
MODEL_PATH = os.path.join(MODEL_DIR, f'model_v{MODEL_VERSION}.pkl')
VEC_PATH = os.path.join(MODEL_DIR, f'vectorizer_v{MODEL_VERSION}.pkl')

# Allowed origins for CORS
ALLOWED_ORIGINS = [
    'http://localhost:3000',
    'http://localhost:4000',
    'http://127.0.0.1:3000',
    'http://127.0.0.1:4000',
]

# Rate limiting configuration
RATE_LIMIT = "200 per 15 minutes"

# ═══════════════════════════════════════════════════════════════════════════════
#  Model Loading
# ═══════════════════════════════════════════════════════════════════════════════
model = None
vectorizer = None

def load_artifacts():
    """Load and validate model artifacts"""
    global model, vectorizer
    
    try:
        if os.path.exists(MODEL_PATH) and os.path.exists(VEC_PATH):
            with open(MODEL_PATH, 'rb') as f:
                model = pickle.load(f)
                # Validate model has expected methods
                if not hasattr(model, 'predict_proba'):
                    logger.error("Invalid model format: missing predict_proba method")
                    model = None
                    return False
                
            with open(VEC_PATH, 'rb') as f:
                vectorizer = pickle.load(f)
                if not hasattr(vectorizer, 'transform'):
                    logger.error("Invalid vectorizer format: missing transform method")
                    vectorizer = None
                    return False
            
            logger.info(f"✅ Model v{MODEL_VERSION} + vectorizer loaded from disk")
            return True
        else:
            logger.warning(f"⚠️ Model files not found. Expected: {MODEL_PATH}, {VEC_PATH}")
            logger.warning("Run train_model.py first to generate model files")
            return False
    except Exception as e:
        logger.error(f"❌ Error loading model artifacts: {e}")
        logger.error(traceback.format_exc())
        model = None
        vectorizer = None
        return False

# Load artifacts at startup
load_artifacts()

# ═══════════════════════════════════════════════════════════════════════════════
#  NLTK Setup
# ═══════════════════════════════════════════════════════════════════════════════
nltk.download('stopwords', quiet=True)

# ═══════════════════════════════════════════════════════════════════════════════
#  Flask App Configuration
# ═══════════════════════════════════════════════════════════════════════════════
app = Flask(__name__)

# Configure CORS with strict origin validation
CORS(app, origins=ALLOWED_ORIGINS)

# Configure rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=[RATE_LIMIT],
    storage_uri="memory://"
)

# ═══════════════════════════════════════════════════════════════════════════════
#  Text Preprocessing (must mirror train_model.py)
# ═══════════════════════════════════════════════════════════════════════════════
stemmer = PorterStemmer()
STOP_WORDS = set(stopwords.words('english'))

# Compile regex patterns once for better performance
URL_PATTERN = re.compile(r'http\S+|www\S+')
NUMBER_PATTERN = re.compile(r'\b\d{4,}\b')
CURRENCY_PATTERN = re.compile(r'[\u20b9$\u20ac\u00a3]')
NON_ALPHA_PATTERN = re.compile(r'[^a-z\s]')

def preprocess(text: str) -> str:
    """Preprocess text for ML model input"""
    text = text.lower()
    text = URL_PATTERN.sub(' url ', text)
    text = NUMBER_PATTERN.sub(' number ', text)
    text = CURRENCY_PATTERN.sub(' currency ', text)
    text = NON_ALPHA_PATTERN.sub(' ', text)
    tokens = text.split()
    tokens = [stemmer.stem(t) for t in tokens if t not in STOP_WORDS and len(t) > 2]
    return ' '.join(tokens)

# ═══════════════════════════════════════════════════════════════════════════════
#  Input Sanitization
# ═══════════════════════════════════════════════════════════════════════════════
def sanitize_message(text: str) -> str:
    """Sanitize message input to prevent injection attacks"""
    if not isinstance(text, str):
        return ""
    
    # Remove potential prompt injection patterns
    text = re.sub(r'<\|.*?\|>', '', text)
    text = re.sub(r'<\|im_start\|>', '', text)
    text = re.sub(r'<\|im_end\|>', '', text)
    text = re.sub(r'<s>\s*[\s\S]*?\s*<\/s>', '', text)
    
    # Remove null bytes and control characters
    text = re.sub(r'[\x00-\x1F\x7F]', '', text)
    
    # Remove excessive whitespace
    text = re.sub(r'\s+', ' ', text).strip()
    
    return text

# ═══════════════════════════════════════════════════════════════════════════════
#  Rule-based OTP & keyword detection
# ═══════════════════════════════════════════════════════════════════════════════
FRAUD_KEYWORDS = {
    'high': [
        'click here', 'click now', 'click the link',
        'verify now', 'verify your account', 'verify immediately',
        'account blocked', 'account suspended', 'account frozen', 'account restricted',
        'unauthorized transaction', 'unauthorized access', 'unauthorized activity',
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

def rule_based_score(text: str) -> tuple:
    """Returns (0-100 risk score, list of reasons)."""
    text_lower = text.lower()
    score = 0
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

    if re.search(r'\u20b9\s*\d+.*?(click|link|verify|claim)', text_lower):
        score += 20
        reasons.append("Financial amount paired with action link")

    if re.search(r'(urgent|immediate|now|today|expire|block)', text_lower):
        score += 10
        reasons.append("Urgency/fear language used")

    return min(score, 100), reasons

# ═══════════════════════════════════════════════════════════════════════════════
#  URL feature extraction
# ═══════════════════════════════════════════════════════════════════════════════
def extract_url_features(url: str) -> dict:
    from urllib.parse import urlparse
    suspicious_tlds = {'.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.win', '.click', '.link'}
    shorteners = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'adf.ly', 'cutt.ly'}
    phishing_keywords = ['secure', 'login', 'verify', 'update', 'bank', 'account', 'confirm', 'urgent', 'alert', 'claim', 'kyc']

    url_lower = url.lower()
    try:
        parsed = urlparse(url_lower if url_lower.startswith('http') else 'http://' + url_lower)
        domain = parsed.netloc or parsed.path.split('/')[0]
    except Exception:
        domain = url_lower

    risk_score = 0
    reasons = []

    if any(url_lower.endswith(tld) or f'.{tld.strip(".")}/' in url_lower for tld in suspicious_tlds):
        risk_score += 30
        reasons.append("Suspicious domain extension (.xyz, .tk, etc.)")

    if any(s in domain for s in shorteners):
        risk_score += 25
        reasons.append("URL shortener hides real destination")

    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
        risk_score += 35
        reasons.append("IP address used instead of a real domain")

    found_kw = [k for k in phishing_keywords if k in url_lower]
    if found_kw:
        risk_score += min(len(found_kw) * 8, 30)
        reasons.append(f"Phishing keywords in URL: {', '.join(found_kw)}")

    if url_lower.count('.') > 4:
        risk_score += 20
        reasons.append("Too many subdomains (brand impersonation)")

    if not url_lower.startswith('https'):
        risk_score += 10
        reasons.append("Not using HTTPS (insecure)")

    if len(url) > 75:
        risk_score += 10
        reasons.append("Unusually long URL")

    if domain.count('-') > 2:
        risk_score += 15
        reasons.append("Multiple hyphens (impersonation pattern)")

    risk_score = min(risk_score, 100)
    if risk_score >= 60:
        verdict, threat = "phishing", "High"
    elif risk_score >= 35:
        verdict, threat = "suspicious", "Medium"
    else:
        verdict, threat = "safe", "Low"

    return {
        "url": url,
        "verdict": verdict,
        "threat_level": threat,
        "risk_score": risk_score,
        "reasons": reasons
    }

# ═══════════════════════════════════════════════════════════════════════════════
#  Routes
# ═══════════════════════════════════════════════════════════════════════════════

@app.route('/health', methods=['GET'])
@limiter.limit("60 per minute")
def health():
    """Health check endpoint"""
    return jsonify({
        "status": "ok",
        "model_loaded": model is not None,
        "version": MODEL_VERSION,
        "timestamp": datetime.utcnow().isoformat() + "Z"
    })

@app.route('/warmup', methods=['GET'])
@limiter.limit("10 per minute")
def warmup():
    """Warm up the model by making a test prediction"""
    if model and vectorizer:
        try:
            test_text = "This is a test message"
            clean = preprocess(test_text)
            vec = vectorizer.transform([clean])
            model.predict_proba(vec)
            logger.info("Model warmed up successfully")
            return jsonify({"status": "warmed up", "model": MODEL_VERSION})
        except Exception as e:
            logger.error(f"Warmup failed: {e}")
            return jsonify({"status": "error", "error": str(e)}), 500
    return jsonify({"status": "no model loaded", "version": MODEL_VERSION}), 503

@app.route('/predict', methods=['POST'])
@limiter.limit("100 per minute")
def predict():
    """Predict fraud probability for a message"""
    try:
        data = request.get_json(silent=True)
        if not data or 'message' not in data:
            return jsonify({"error": "Missing 'message' field"}), 400

        message = sanitize_message(str(data['message']).strip())
        
        if not message or len(message) < 5:
            return jsonify({"error": "Message too short (minimum 5 characters)"}), 400
        
        if len(message) > 2000:
            return jsonify({"error": "Message too long (max 2000 chars)"}), 400

        # 1. Rule-based layer
        rule_score, rule_reasons = rule_based_score(message)

        # 2. ML layer (if model available)
        ml_score = 50  # neutral fallback
        ml_verdict = "unknown"
        if model and vectorizer:
            try:
                clean = preprocess(message)
                vec = vectorizer.transform([clean])
                proba = model.predict_proba(vec)[0]
                ml_score = int(proba[1] * 100)   # fraud probability %
                ml_verdict = "fraud" if ml_score >= 50 else "genuine"
            except Exception as e:
                logger.error(f"ML prediction failed: {e}")
                ml_score = 50
                ml_verdict = "unknown"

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
            threat_level = "High"
        elif fused_score >= 40:
            classification = "suspicious"
            threat_level = "Medium"
        else:
            classification = "genuine"
            threat_level = "Low"

        # 6. Suspicious keyword highlights
        all_keywords = FRAUD_KEYWORDS['high'] + FRAUD_KEYWORDS['medium']
        msg_lower = message.lower()
        highlighted = [kw for kw in all_keywords if kw in msg_lower]

        return jsonify({
            "classification": classification,
            "confidence": fused_score,
            "threat_level": threat_level,
            "rule_score": rule_score,
            "ml_score": ml_score if model else None,
            "reasons": rule_reasons,
            "suspicious_keywords": highlighted,
            "urls_analyzed": url_analyses,
            "model_used": "hybrid" if model else "rule-based",
            "model_version": MODEL_VERSION,
        })

    except Exception as e:
        logger.error(f"Prediction error: {e}")
        logger.error(traceback.format_exc())
        return jsonify({"error": "Internal server error"}), 500

@app.route('/analyze-url', methods=['POST'])
@limiter.limit("100 per minute")
def analyze_url():
    """Analyze a URL for threats"""
    try:
        data = request.get_json(silent=True)
        if not data or 'url' not in data:
            return jsonify({"error": "Missing 'url' field"}), 400

        url = str(data['url']).strip()
        
        if not url:
            return jsonify({"error": "Empty URL"}), 400
        
        if len(url) > 500:
            return jsonify({"error": "URL too long (max 500 chars)"}), 400
        
        # Sanitize URL
        url = re.sub(r'[\s\x00-\x1F\x7F]', '', url)
        url = re.sub(r'^(javascript|data|vbscript):', '', url, flags=re.IGNORECASE)
        
        if not url:
            return jsonify({"error": "Invalid URL after sanitization"}), 400

        return jsonify(extract_url_features(url))

    except Exception as e:
        logger.error(f"URL analysis error: {e}")
        logger.error(traceback.format_exc())
        return jsonify({"error": "Internal server error"}), 500

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return jsonify({"error": "Endpoint not found"}), 404

@app.errorhandler(429)
def ratelimit_handler(error):
    """Handle rate limit errors"""
    return jsonify({"error": "Too many requests, please try again later"}), 429

@app.errorhandler(500)
def internal_error(error):
    """Handle internal server errors"""
    logger.error(f"Internal server error: {error}")
    return jsonify({"error": "Internal server error"}), 500

if __name__ == '__main__':
    # Check if model is loaded before starting
    if not load_artifacts():
        logger.warning("Starting server without model - rule-based detection only")
    
    app.run(host='0.0.0.0', port=5001, debug=False, threaded=True)
