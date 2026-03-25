# GuardeX — PPT Presentation Script
**Techkriti Innovation Challenge 2026 · IIT Kanpur**
**Track: Online Fraud & Spam Detection**

---

## Slide 1 — Title

**Headline:** GuardeX — Real-Time Fraud Detection System

**Subheadline:** 5-Layer Hybrid AI · Chrome Extension · LBP Graph Intelligence

**Team:** [Your names] | [Institute]

**Visual suggestion:** Dark background, blue shield icon, animated threat nodes in background

---

## Slide 2 — The Problem

**Headline:** 135 Million Cyber Complaints. India Can't Keep Up.

**Stats to show:**
- 🇮🇳 135M cybercrime complaints in India (2023)
- 💸 ₹1,127 crore lost to UPI/OTP fraud in 2024
- 📱 78% of fraud happens via SMS & messaging apps
- ❌ Existing tools only catch **known** bad phone numbers — not message content

**Quote to display:**
> "Your OTP is 483920. Share with our SBI agent to reverse ₹5000 unauthorized debit."

**Line:** *This message is not in any blacklist. A human reads it and panics.*

---

## Slide 3 — Why Existing Solutions Fail

| Solution | What it misses |
|---|---|
| Truecaller | Analyzes caller ID only, ignores message content |
| SMS spam filters | Keyword blocklists, defeated by new phrasing |
| Bank OTP SMS | No fraud detection on the message at all |
| VPN / antivirus | Network-level only, can't read message intent |

**Line:** *None of these understand what the message is actually saying.*

---

## Slide 4 — Our Solution

**Headline:** GuardeX: The First Explainable Multi-Layer Fraud Detector for India

**Three parts:**

```
┌─────────────────┐   ┌─────────────────────┐   ┌──────────────────┐
│  Chrome          │   │   Node.js Backend    │   │  Python ML       │
│  Extension       │◄──│   5-Layer Engine     │◄──│  + Domain Intel  │
│  (Sidebar Panel) │   │   + Mistral AI       │   │  + LBP Graph     │
└─────────────────┘   └─────────────────────┘   └──────────────────┘
         ↕                       ↕
  Real-time DOM scan      MongoDB Atlas
  QR code decoder         Scan history
  Link hover alerts       Statistics
```

---

## Slide 5 — The 5-Layer Detection Pipeline

**Visual:** Horizontal pipeline with each layer lighting up

```
Message Input
    │
    ▼
Layer 1: Rule Engine ──────── Keyword + regex + benign reduction
    │                         (instant, 0ms)
    ▼
Layer 2: OTP Detector ─────── OTP sharing + transaction patterns
    │                         (instant, 0ms)
    ▼
Layer 3: Email Analyzer ───── Header + SPF/DKIM structure
    │                         (instant, 0ms)
    ▼
Layer 4: ML Model ─────────── TF-IDF + Ensemble (NB + LR + RF)
    │                         (~100ms, sklearn)
    ▼
Layer 5: Mistral AI ───────── Contextual LLM reasoning + explanation
    │                         (~2s, mistral-small)
    ▼
Final Verdict: FRAUD / SUSPICIOUS / GENUINE + Confidence Score
```

**Fusion formula:**
```
With ML: score = rule×0.40 + ml×0.40 + otp×0.10 + email×0.10 ± AI_adjustment
```

---

## Slide 6 — URL Intelligence: 6 Layers

**Headline:** Not Just Heuristics — Real Graph Intelligence

| Layer | Method | Cost | Example catch |
|---|---|---|---|
| Heuristic | Regex + brand matching | Free | sbi-login-secure.xyz |
| Backlink Trust | PageRank-inspired URLGBM | Free | domain with 0 trust |
| N-Map Topology | Shannon entropy, Punycode, typosquat | Free | pаypal.com (Cyrillic a) |
| VirusTotal | 70+ AV engines | Free (email signup) | Known malware URL |
| URLhaus | abuse.ch real-time DB | **Free, no signup** | Active malware C&C |
| OpenPhish + PhishTank | Community phishing feeds | **Free, no signup** | Active phishing page |

**Key point:** *Three of six layers need zero registration or payment.*

---

## Slide 7 — LBP Graph Score (Innovation Highlight)

**Headline:** Loopy Belief Propagation: Graph AI for Domain Threats

**Visual:** 4-node graph diagram

```
      [Age: 5 days]
           │ belief=0.9
    ───────┤
[URL Node] ─── [SSL: Let's Encrypt, 90d cert]  belief=0.6
    ───────┤
           │ belief=0.7
    [Network: port 4444 open]
```

**How it works:**
1. Each node has a "malicious belief" from its feature
2. 3 iterations of min-sum message passing
3. Beliefs propagate — a URL with 3 suspicious neighbors has HIGH combined belief

**Result:** 87% accuracy vs 67% rule-based (arxiv.org/abs/2501.06912)

**Line:** *Even if no single signal is definitive, the graph finds the pattern.*

---

## Slide 8 — Chrome Extension: The Game Changer

**Headline:** Auto-Detection Without Asking the User to Do Anything

**Feature list:**
- 🔍 **Page auto-scan** — MutationObserver watches for dynamically injected content
- 🔗 **Link hover tooltips** — hover any link for 700ms → see risk score
- 🚨 **Phishing link marking** — dangerous links outlined red on page load
- 📱 **Form monitoring** — warns when suspicious forms ask for OTP/PIN/CVV
- 📷 **QR decoder** — drop/paste any QR image → decoded → analyzed (without following URL)
- 📄 **Sidebar panel** — always-visible, doesn't block the page
- 🖱️ **Context menus** — right-click any text or link

**Visual:** Screenshot of sidebar showing live threat feed

---

## Slide 9 — Live Demo (Show this slide during demo)

**Demo flow (3 minutes):**

1. Open sidebar (click toolbar icon)
2. Paste: `Your OTP is 483920. Share with our SBI agent to reverse ₹5000 unauthorized debit.`
   → Watch 5 layers animate → FRAUD 89%
3. Paste: `Meeting at 5 PM in conference room B.`
   → GENUINE (this was the bug we fixed — old system showed 50% suspicious!)
4. URL check: `bit.ly/secure-sbi-bank` → PHISHING, risk meter at 82%
5. Right-click text on any page → GuardeX scan
6. Deep Scan → show nmap ports, WHOIS age, LBP probability

---

## Slide 10 — Architecture

**Visual:** Full system diagram

```
┌────────────────────────────────────────────────────────┐
│                    User's Browser                       │
│  ┌──────────────┐    ┌─────────────────────────────┐   │
│  │ Web Dashboard│    │ Chrome Extension (Sidebar)   │   │
│  │ Next.js :3000│    │ MV3 · chrome.sidePanel API   │   │
│  └──────┬───────┘    └─────────────┬───────────────┘   │
└─────────┼───────────────────────────┼───────────────────┘
          │ HTTP                       │ chrome.runtime.sendMessage
          ▼                            ▼
┌─────────────────────────────────────────────────────────┐
│               Node.js Backend :4000                      │
│  Express · MongoDB · Mistral AI · 5-Layer Fusion Engine  │
└──────────────┬────────────────┬───────────────────────┬─┘
               │                │                        │
               ▼                ▼                        ▼
    ┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐
    │ ML Server :5001  │  │Domain Intel :5002 │  │  MongoDB Atlas   │
    │ sklearn ensemble │  │ nmap+WHOIS+LBP   │  │  M0 free tier    │
    │ TF-IDF vectors   │  │ SSL+DNS analysis  │  │  30-day TTL      │
    └──────────────────┘  └──────────────────┘  └──────────────────┘
               │                │
               ▼                ▼
    ┌──────────────────────────────────────┐
    │   Free Threat Intelligence Feeds    │
    │  URLhaus · OpenPhish · PhishTank     │
    │  VirusTotal (email signup, no card)  │
    └──────────────────────────────────────┘
```

---

## Slide 11 — Innovation Summary

**What makes GuardeX different from everything else:**

| Feature | GuardeX | Competitors |
|---|---|---|
| Explainable results | ✅ Shows WHY something is fraud | ❌ Black box |
| OTP-specific detection | ✅ Dedicated layer | ❌ Generic spam only |
| LBP graph scoring | ✅ Graph-level threat propagation | ❌ Not done |
| QR code analysis | ✅ Client-side decode + scan | ❌ Not available |
| Auto-page scanning | ✅ MutationObserver + DOM | ❌ Manual only |
| Free APIs | ✅ 3 feeds need zero signup | ❌ All paid |
| Indian fraud patterns | ✅ SBI, HDFC, UPI, IRCTC seeds | ❌ Generic |

---

## Slide 12 — Results & Validation

**ML Model Performance:**
| Metric | Value |
|---|---|
| Accuracy | ~97% |
| Precision | ~97% |
| F1 Score | ~97% |

**Test Cases:**
| Message | Expected | GuardeX |
|---|---|---|
| "hi" | Genuine | ✅ Genuine |
| "Meeting at 5 PM" | Genuine | ✅ Genuine |
| "Your OTP is 123456 share with agent" | Fraud | ✅ Fraud 89% |
| "Congratulations won ₹25 lakh lottery click here" | Fraud | ✅ Fraud 94% |
| "Your order has been shipped" | Genuine | ✅ Genuine |

---

## Slide 13 — Future Scope

- **Hindi + regional language support** — multilingual NLP model
- **Real-time bank API integration** — verify if a transaction actually happened
- **Mobile app** (React Native) — same backend, SMS monitoring
- **Browser extension for Firefox/Safari**
- **Enterprise API** — integrate into banking apps, messaging platforms
- **Fine-tuned Mistral** — train on labeled Indian fraud dataset
- **Federated detection** — crowdsource anonymous threat reports across users

---

## Slide 14 — Call to Action

**"We built GuardeX because ₹1,127 crore was stolen from Indians last year — one OTP at a time."**

**What we're asking for:**
- Mentorship from cybersecurity/AI industry experts
- Access to larger Indian fraud SMS datasets
- Opportunity to pilot with a bank or fintech partner

**Try it yourself:**
```
git clone [repo]
python install_and_run.py   # one command
npm run dev                  # frontend
Load chrome-extension/       # Chrome Developer Mode
```

> "Detect fraud before it harms. Empower users to stay one step ahead of scammers."

---

## Speaker Notes

**Slide 5 (pipeline):** Emphasize that layers 1-3 are instant (synchronous) and the visual animation shows real data from the actual API response — not a mock.

**Slide 7 (LBP):** If judges ask for the paper: arxiv.org/abs/2501.06912. Our implementation is a simplified 4-node version. The key insight is that threat signals compound across graph neighbors.

**Slide 9 (demo):** Have all services running before the presentation. Test with "Meeting at 5 PM" first to show the bug fix — judges will specifically test benign messages after seeing fraud demos.

**Slide 12 (results):** If asked about dataset size: 5574 Kaggle SMS + 30 custom Indian samples. Acknowledge limitation — production needs 100k+ samples. But for demonstrating the architecture, it's sufficient.

**General:** If Wi-Fi is unreliable at the venue, demo can run 100% offline — the rule engine and local ML model don't need internet. Only Mistral and the free feeds need connectivity.
