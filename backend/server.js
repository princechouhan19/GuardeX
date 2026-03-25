const express   = require('express');
const cors      = require('cors');
const helmet    = require('helmet');
const rateLimit = require('express-rate-limit');
const connectDB = require('./config/db');
const env       = require('./config/env');

const analyzeRoutes = require('./routes/analyzeRoutes');
const historyRoutes = require('./routes/historyRoutes');
const statsRoutes   = require('./routes/statsRoutes');

const app = express();
connectDB();

// ── CORS — allow web frontend + any Chrome extension ───────────────────────
app.use(cors({
  origin: (origin, cb) => {
    // Allow: no origin (curl/postman), localhost frontend, chrome-extension://
    if (!origin) return cb(null, true);
    if (
      origin.startsWith('chrome-extension://') ||
      origin.startsWith('http://localhost') ||
      origin.startsWith('http://127.0.0.1') ||
      origin === env.FRONTEND_URL
    ) return cb(null, true);
    cb(new Error('CORS: origin not allowed'));
  },
  credentials: true,
}));

app.use(helmet({ contentSecurityPolicy: false })); // disable CSP for API
app.use(express.json({ limit: '10kb' }));

// ── Rate limiting ─────────────────────────────────────────────────────────
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  message: { error: 'Too many requests. Please slow down.' },
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api', limiter);

// ── Routes ────────────────────────────────────────────────────────────────
app.use('/api/analyze', analyzeRoutes);
app.use('/api/history', historyRoutes);
app.use('/api/stats',   statsRoutes);
app.get('/api/health',  (req, res) => res.json({ status: 'ok', timestamp: new Date() }));

app.use(require('./middlewares/errorMiddleware'));

const PORT = env.PORT || 4000;
app.listen(PORT, () => console.log('GuardeX API → http://localhost:' + PORT));

module.exports = app;
