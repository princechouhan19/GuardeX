# GuardeX — Frontend Documentation
**Version 2.1** | Next.js 14 | Last updated: 2026

---

## Stack
- **Framework**: Next.js 14 (Pages Router)
- **Styling**: SCSS Modules + CSS Variables
- **Charts**: Recharts
- **HTTP**: Axios via `/services/api.js`
- **Fonts**: Space Grotesk, DM Sans, JetBrains Mono (Google Fonts via `_document.js`)

---

## Folder Structure

```
frontend/
├── pages/
│   ├── _app.js          → Global layout (Sidebar wrapper), SCSS import
│   ├── _document.js     → Font preloading, custom <head>
│   ├── index.js         → Dashboard (stats + charts)
│   ├── analyze.js       → 5-layer interactive message scanner ← MAIN FEATURE
│   ├── url-check.js     → URL threat analyzer
│   └── history.js       → Scan history with pagination + filter
│
├── components/Layout/
│   ├── Sidebar.jsx      → Navigation sidebar (fixed left)
│   ├── Sidebar.module.scss
│   └── Layout.module.scss
│
├── features/
│   ├── analyzer/
│   │   ├── components/ResultCard.jsx      → Full scan result display
│   │   ├── components/ResultCard.module.scss
│   │   └── styles/analyzer.module.scss    → Layer animation styles
│   ├── dashboard/
│   │   ├── components/StatCard.jsx        → Metric card widget
│   │   ├── components/TrendChart.jsx      → 7-day area chart (Recharts)
│   │   ├── components/KeywordsPanel.jsx   → Top threat keywords bar chart
│   │   └── styles/
│   └── urlchecker/
│       └── styles/urlchecker.module.scss
│
├── hooks/
│   └── useApi.js        → Generic async hook with loading/error state
│
├── services/
│   └── api.js           → All API calls (analyzeMessage, analyzeUrl, getStats, etc.)
│
└── styles/
    ├── _variables.scss  → Color palette, fonts, spacing, shadows
    └── global.scss      → CSS reset, body styles, scrollbar, utility classes
```

---

## Key Pages

### `/analyze` — Interactive 5-Layer Scanner
The signature feature. Shows each detection layer animating in real time:

1. **Rule Engine** — instant regex/keyword analysis
2. **OTP Detector** — OTP sharing requests, transaction patterns
3. **Email Analyzer** — header/sender structure analysis
4. **ML Model** — sklearn TF-IDF ensemble (requires ml-model running)
5. **Mistral AI** — LLM contextual reasoning + explanation
6. **URL Scanner** — URLhaus + PhishTank + heuristics on embedded links

Each layer gets a score bar animated via CSS transition. The `layer_scores` object from the API drives the display.

**Scoring thresholds** (fixed from old "always 50%" bug):
- `< 28` → Genuine (green)
- `28–61` → Suspicious (amber)
- `≥ 62` → Fraud (red)

### `/` — Dashboard
- 4 StatCards (total/fraud/suspicious/genuine)
- TrendChart: last 7 days scan activity
- KeywordsPanel: top threat keywords from DB aggregation

### `/url-check`
- URL input + risk meter SVG gauge
- Shows individual layer breakdown (heuristic, trust, nmap, VirusTotal, URLhaus, OpenPhish, PhishTank)
- Deep Scan button triggers `/api/analyze/url/deep` (includes nmap + WHOIS + LBP — takes ~10s)

### `/history`
- Paginated scan history (20/page)
- Filter by classification
- Delete all button

---

## API Layer (`services/api.js`)

```js
analyzeMessage(message, source?)   → POST /api/analyze/message
analyzeUrl(url)                     → POST /api/analyze/url
getHistory(params)                  → GET  /api/history
deleteHistory()                     → DELETE /api/history
getStats()                          → GET  /api/stats
```

All calls proxy through `next.config.js` rewrites to `http://localhost:4000`.

---

## SCSS Design System

### Color Variables (`styles/_variables.scss`)
| Variable         | Value       | Use                        |
|-----------------|-------------|----------------------------|
| `$bg-void`      | `#05060a`   | Page background            |
| `$bg-card`      | `#131825`   | Card surfaces              |
| `$accent-blue`  | `#00b4ff`   | Primary accent             |
| `$accent-red`   | `#ff2d55`   | Fraud / high risk          |
| `$accent-amber` | `#ffb830`   | Suspicious / medium risk   |
| `$accent-green` | `#00e676`   | Genuine / safe             |
| `$font-mono`    | JetBrains Mono | Scores, codes, labels   |
| `$font-display` | Space Grotesk | Headings, verdicts       |

---

## Running the Frontend

```bash
cd frontend
cp .env.local.example .env.local
# Edit: NEXT_PUBLIC_API_URL=http://localhost:4000
npm install
npm run dev
# → http://localhost:3000
```

---

## Common Issues

| Issue | Fix |
|---|---|
| SCSS compile error | Run `npm install sass` |
| API calls fail | Check backend is on port 4000, check `.env.local` |
| Fonts not loading | Check network, Google Fonts CDN |
| Charts blank | Check Recharts is installed, data format must have `date` + `count` fields |
