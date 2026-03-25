"""
GuardeX ML - Auto Setup + Start All ML Services
Run: python install_and_run.py
Starts both:
  - ML Server on port 5001 (fraud/spam detection)
  - Domain Intel Server on port 5002 (nmap + WHOIS + LBP)
"""
import subprocess, sys, os, threading

def run_cmd(cmd, check=True):
    print(f"\n> {' '.join(cmd)}")
    result = subprocess.run(cmd, check=False)
    return result.returncode == 0

print("=" * 55)
print("  GuardeX ML + Domain Intelligence — Auto Setup")
print("=" * 55)

# ── Step 1: Install packages ───────────────────────────────────────────
print("\n[1/4] Installing Python packages...")
packages = [
    "scikit-learn", "pandas", "numpy", "nltk",
    "flask", "flask-cors",
    "python-nmap", "python-whois",
]
run_cmd([sys.executable, "-m", "pip", "install", "--upgrade", "pip"], check=False)
ok = run_cmd([sys.executable, "-m", "pip", "install"] + packages)
if not ok:
    print("⚠ Some packages may have failed. Continuing anyway...")

# ── Step 2: NLTK data ──────────────────────────────────────────────────
print("\n[2/4] Downloading NLTK data...")
try:
    import nltk
    nltk.download("stopwords", quiet=True)
    nltk.download("punkt", quiet=True)
    print("[OK] NLTK data ready")
except Exception as e:
    print(f"⚠ NLTK: {e}")

# ── Step 3: Train model if needed ─────────────────────────────────────
print("\n[3/4] Checking ML model...")
model_path = os.path.join(os.path.dirname(__file__), "model.pkl")
if not os.path.exists(model_path):
    print("Model not found — training now (30-60 seconds)...")
    if not os.path.exists("spam.csv"):
        print("TIP: Download spam.csv from Kaggle for better accuracy:")
        print("     https://www.kaggle.com/datasets/uciml/sms-spam-collection-dataset")
    run_cmd([sys.executable, "train_model.py"])
else:
    print("[OK] Model found — skipping training")

# ── Step 4: Start both servers ─────────────────────────────────────────
print("\n[4/4] Starting ML servers...")
print("  Port 5001 — Fraud/Spam Detection (ML)")
print("  Port 5002 — Domain Intelligence (nmap + WHOIS + LBP)")
print("\nKeep this window OPEN while using GuardeX.\n")

def start_domain_intel():
    os.system(f'"{sys.executable}" domain_intel.py')

t = threading.Thread(target=start_domain_intel, daemon=True)
t.start()
print("[OK] Domain Intel Server starting on port 5002...")

# Start main ML server (blocking)
os.execv(sys.executable, [sys.executable, "ml_server.py"])
