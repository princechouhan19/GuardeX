"""
GuardeX - Fraud & Spam Detection ML Model
==========================================
Train this once, save with pickle, then serve via Flask.
Dataset: SMS Spam Collection from Kaggle + custom OTP/transaction fraud samples

Requirements:
    pip install scikit-learn pandas numpy flask pickle5 nltk

Run:
    python train_model.py
"""

import os
import re
import pickle
import numpy as np
import pandas as pd
import nltk
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix, classification_report
)

# ── Download NLTK data ──────────────────────────────────────────────────────
nltk.download('stopwords', quiet=True)
nltk.download('punkt', quiet=True)

# ── Custom fraud dataset (OTP / transaction scams) ──────────────────────────
CUSTOM_FRAUD_MESSAGES = [
    # Fake transaction alerts
    ("₹5000 has been debited from your account. If not done by you click: bit.ly/secure-bank", "fraud"),
    ("₹25000 credited to your account. To verify login now: secure-bonus-login.com", "fraud"),
    ("ALERT Unauthorized transaction of ₹9999 detected verify within 5 mins or account blocked: bank-verify-now.net", "fraud"),
    ("Your SBI account is temporarily suspended. Reactivate: sbi-secure-login.xyz", "fraud"),
    ("You received ₹1500 cashback. Claim now: reward-claim-india.com", "fraud"),
    ("₹10000 request received on Google Pay. Approve to avoid penalty.", "fraud"),
    ("Your electricity bill overdue. Pay ₹2350 or connection cut: powerbill-fastpay.com", "fraud"),
    ("Refund of ₹7850 initiated. Enter bank details: refund-process.in", "fraud"),
    ("I accidentally sent ₹5000 to your account. Return via: quick-return-pay.com", "fraud"),
    ("Income Tax Dept penalty ₹12000 detected. Pay now to avoid legal action: incometax-alert.in", "fraud"),
    ("Invoice #4589 pending ₹18750. Pay now to avoid late fee: invoice-pay-secure.com", "fraud"),
    ("Your order payment failed but amount deducted ₹2999. Claim refund: flipkart-refund-fast.net", "fraud"),
    ("Dear User ₹3200 debited via UPI. If not you report immediately: secure-bank-help.in", "fraud"),
    # OTP scams
    ("Your OTP for transaction is 483920. If not requested call urgently: 9876543210", "fraud"),
    ("Dear customer your KYC is pending account will be frozen today. Update: kyc-update-bank.in", "fraud"),
    ("URGENT Your bank OTP has expired please reverify account at: mybank-verify.com", "fraud"),
    ("You have won ₹25 lakh lottery. Click here to claim: lottery-india-win.com", "fraud"),
    ("Get iPhone for ₹5000 limited offer ends tonight: apple-india-sale.tk", "fraud"),
    ("Congratulations you won ₹25 lakh click here immediately", "fraud"),
    ("Your UPI PIN needs to be reset immediately: upi-reset-secure.net", "fraud"),
    # Phishing
    ("Verify your bank account now to prevent suspension", "fraud"),
    ("Click here to confirm your PayPal account information", "fraud"),
    ("Your credit card will be blocked. Update details: hdfc-update-card.com", "fraud"),
    ("FREE entry in 2 a weekly competition win a prize GUARANTEED Call 09061743806", "fraud"),
    # Genuine messages
    ("₹500 debited from your account via UPI. Available balance ₹12000 - SBI", "ham"),
    ("Your OTP is 123456 for login. Do not share it with anyone.", "ham"),
    ("Payment of ₹1200 successful on Amazon. Order will be delivered by Thursday.", "ham"),
    ("Your salary of ₹45000 has been credited to your account.", "ham"),
    ("Meeting at 5 PM in conference room B. Please be on time.", "ham"),
    ("Hi, can we reschedule our call to tomorrow morning?", "ham"),
    ("Your order #12345 has been shipped. Expected delivery: Monday.", "ham"),
    ("OTP for your HDFC Bank login is 789123. Valid for 10 minutes.", "ham"),
    ("Please find attached the invoice for last month services.", "ham"),
    ("Your flight PNR is AB1234. Check-in opens 24 hours before departure.", "ham"),
    ("Reminder: Your EMI of ₹8500 is due on 15th. Please ensure sufficient balance.", "ham"),
    ("Your electricity bill of ₹1200 is due. Pay via official UPPCL app or portal.", "ham"),
]

# ── Text preprocessing ───────────────────────────────────────────────────────
stemmer = PorterStemmer()
STOP_WORDS = set(stopwords.words('english'))

def preprocess(text: str) -> str:
    """Clean, stem, and remove stopwords from message text."""
    text = text.lower()
    text = re.sub(r'http\S+|www\S+', ' url ', text)            # URL placeholder
    text = re.sub(r'\b\d{4,}\b', ' number ', text)             # Long numbers
    text = re.sub(r'[₹$€£]', ' currency ', text)               # Currency symbols
    text = re.sub(r'[^a-z\s]', ' ', text)                      # Remove special chars
    tokens = text.split()
    tokens = [stemmer.stem(t) for t in tokens if t not in STOP_WORDS and len(t) > 2]
    return ' '.join(tokens)

# ── Load data ────────────────────────────────────────────────────────────────
def load_dataset():
    """Load SMS Spam dataset + custom fraud messages."""
    # Try to load from CSV if exists (download from Kaggle: SMS Spam Collection)
    sms_df = pd.DataFrame()
    csv_path = os.path.join(os.path.dirname(__file__), 'spam.csv')

    if os.path.exists(csv_path):
        print("✓ Loading Kaggle SMS Spam dataset...")
        sms_df = pd.read_csv(csv_path, encoding='latin-1')[['v1', 'v2']]
        sms_df.columns = ['label', 'message']
        sms_df['label'] = sms_df['label'].map({'spam': 'fraud', 'ham': 'ham'})
    else:
        print("⚠ spam.csv not found. Using custom dataset only.")
        print("  → Download from: https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset")

    # Add custom fraud messages
    custom_df = pd.DataFrame(CUSTOM_FRAUD_MESSAGES, columns=['message', 'label'])

    df = pd.concat([sms_df, custom_df], ignore_index=True)
    df.dropna(inplace=True)
    df.drop_duplicates(inplace=True)

    print(f"✓ Dataset size: {len(df)} messages")
    print(f"  → Fraud/Spam: {(df['label'] == 'fraud').sum()}")
    print(f"  → Genuine:    {(df['label'] == 'ham').sum()}")
    return df

# ── Train ────────────────────────────────────────────────────────────────────
def train():
    df = load_dataset()
    df['clean'] = df['message'].apply(preprocess)

    X = df['clean']
    y = df['label'].map({'fraud': 1, 'ham': 0})

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # TF-IDF vectorizer
    vectorizer = TfidfVectorizer(
        max_features=5000,
        ngram_range=(1, 2),   # Unigrams + bigrams for better context
        sublinear_tf=True,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    # Individual models
    nb  = MultinomialNB(alpha=0.1)
    lr  = LogisticRegression(C=5, max_iter=1000, class_weight='balanced')
    rf  = RandomForestClassifier(n_estimators=100, class_weight='balanced', random_state=42)

    # Voting ensemble (soft voting → confidence scores)
    ensemble = VotingClassifier(
        estimators=[('nb', nb), ('lr', lr), ('rf', rf)],
        voting='soft',
        weights=[1, 2, 2]   # LR and RF get more weight
    )
    ensemble.fit(X_train_vec, y_train)

    # Evaluation
    y_pred = ensemble.predict(X_test_vec)
    y_prob = ensemble.predict_proba(X_test_vec)[:, 1]

    print("\n══════════════════════════════════")
    print("     GuardeX ML Model Results     ")
    print("══════════════════════════════════")
    print(f"Accuracy:  {accuracy_score(y_test, y_pred):.4f}")
    print(f"Precision: {precision_score(y_test, y_pred):.4f}")
    print(f"Recall:    {recall_score(y_test, y_pred):.4f}")
    print(f"F1 Score:  {f1_score(y_test, y_pred):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Genuine', 'Fraud']))
    print("\nConfusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"  True Negative (Correct Genuine): {cm[0][0]}")
    print(f"  False Positive (False Alarm):    {cm[0][1]}")
    print(f"  False Negative (Missed Fraud):   {cm[1][0]}")
    print(f"  True Positive (Caught Fraud):    {cm[1][1]}")

    # Save model artifacts
    model_dir = os.path.dirname(__file__)
    with open(os.path.join(model_dir, 'model.pkl'), 'wb') as f:
        pickle.dump(ensemble, f)
    with open(os.path.join(model_dir, 'vectorizer.pkl'), 'wb') as f:
        pickle.dump(vectorizer, f)

    print("\n✓ Model saved → ml-model/model.pkl")
    print("✓ Vectorizer saved → ml-model/vectorizer.pkl")
    return ensemble, vectorizer

# ── URL feature extractor (standalone, no ML needed) ─────────────────────────
def extract_url_features(url: str) -> dict:
    """Extract heuristic features from a URL for risk scoring."""
    suspicious_tlds = {'.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.win', '.click', '.link'}
    shorteners = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'adf.ly', 'cutt.ly'}
    phishing_keywords = ['secure', 'login', 'verify', 'update', 'bank', 'account', 'confirm', 'urgent', 'alert', 'claim']

    url_lower = url.lower()
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url_lower if url_lower.startswith('http') else 'http://' + url_lower)
        domain = parsed.netloc or parsed.path.split('/')[0]
    except Exception:
        domain = url_lower

    # Feature scoring
    risk_score = 0
    reasons = []

    if any(url_lower.endswith(tld) or f'.{tld.strip(".")}/' in url_lower for tld in suspicious_tlds):
        risk_score += 30
        reasons.append("Suspicious top-level domain (.xyz, .tk, etc.)")

    if any(s in domain for s in shorteners):
        risk_score += 25
        reasons.append("URL shortener detected (hides destination)")

    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
        risk_score += 35
        reasons.append("IP address used instead of domain name")

    found_kw = [k for k in phishing_keywords if k in url_lower]
    if found_kw:
        risk_score += min(len(found_kw) * 8, 30)
        reasons.append(f"Phishing keywords: {', '.join(found_kw)}")

    if url_lower.count('.') > 4:
        risk_score += 20
        reasons.append("Excessive subdomains (impersonation pattern)")

    if not url_lower.startswith('https'):
        risk_score += 10
        reasons.append("Not using HTTPS (insecure connection)")

    if len(url) > 75:
        risk_score += 10
        reasons.append("Unusually long URL")

    if domain.count('-') > 2:
        risk_score += 15
        reasons.append("Multiple hyphens in domain (impersonation pattern)")

    risk_score = min(risk_score, 100)
    if risk_score >= 60:
        verdict = "phishing"
        threat = "High"
    elif risk_score >= 35:
        verdict = "suspicious"
        threat = "Medium"
    else:
        verdict = "safe"
        threat = "Low"

    return {
        "url": url,
        "verdict": verdict,
        "threat_level": threat,
        "risk_score": risk_score,
        "reasons": reasons
    }

if __name__ == '__main__':
    train()
