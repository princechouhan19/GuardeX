const express   = require('express');
const cors      = require('cors');
const helmet    = require('helmet');
const rateLimit = require('express-rate-limit');
const connectDB = require('./config/db');
const env       = require('./config/env');
const requestLogger = require('./middlewares/requestLogger');
const { httpRequestDuration } = require('./config/metrics');

const analyzeRoutes = require('./routes/analyzeRoutes');
const historyRoutes = require('./routes/historyRoutes');
const statsRoutes   = require('./routes/statsRoutes');

const app = express();

// Skip database connection in test environment
if (process.env.NODE_ENV !== 'test') {
  connectDB();
}

// ═══════════════════════════════════════════════════════════════════════════════
//  CORS Configuration - Secure origin validation
// ═══════════════════════════════════════════════════════════════════════════════
const allowedOrigins = [
  'http://localhost:3000',
  'http://127.0.0.1:3000',
  env.FRONTEND_URL,
  ...env.ALLOWED_ORIGINS.filter(origin => origin !== 'chrome-extension://*')
];

// Chrome extension origins need special handling (can't use wildcard in array)
const isChromeExtension = (origin) => origin && origin.startsWith('chrome-extension://');

app.use(cors({
  origin: (origin, cb) => {
    // Reject requests without origin (POSTMAN, curl, etc.) for security
    if (!origin) return cb(new Error('CORS: origin header required'));
    
    // Allow Chrome extensions
    if (isChromeExtension(origin)) return cb(null, true);
    
    // Allow localhost and configured origins
    if (allowedOrigins.includes(origin)) return cb(null, true);
    
    cb(new Error('CORS: origin not allowed'));
  },
  credentials: true,
}));

// ═══════════════════════════════════════════════════════════════════════════════
//  Security Headers
// ═══════════════════════════════════════════════════════════════════════════════
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'", "http://localhost:5001", "https://api.mistral.ai"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameSrc: ["'none'"],
    },
  },
  crossOriginEmbedderPolicy: false,
}));

app.use(express.json({ limit: '10kb' }));

// ═══════════════════════════════════════════════════════════════════════════════
//  Request Logging
// ═══════════════════════════════════════════════════════════════════════════════
app.use(requestLogger);

// ═══════════════════════════════════════════════════════════════════════════════
//  Rate Limiting - Separate limits for different endpoints
// ═══════════════════════════════════════════════════════════════════════════════
const externalLimiter = rateLimit({
  windowMs: env.RATE_LIMIT_WINDOW_MS,
  max: env.RATE_LIMIT_MAX,
  message: { error: 'Too many requests. Please slow down.' },
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => req.path.startsWith('/api/health'), // Skip health checks
});

// Apply rate limiting to external endpoints
app.use('/api/analyze', externalLimiter);
app.use('/api/history', externalLimiter);
app.use('/api/stats', externalLimiter);

// ═══════════════════════════════════════════════════════════════════════════════
//  Routes
// ═══════════════════════════════════════════════════════════════════════════════
app.use('/api/analyze', analyzeRoutes);
app.use('/api/history', historyRoutes);
app.use('/api/stats',   statsRoutes);

// ═══════════════════════════════════════════════════════════════════════════════
//  Health Check Endpoint - Enhanced with dependency checks
// ═══════════════════════════════════════════════════════════════════════════════
app.get('/api/health', async (req, res) => {
  try {
    const end = httpRequestDuration.startTimer();
    
    // Check MongoDB connection
    let dbStatus = 'error';
    try {
      await req.db.connection.db.command({ ping: 1 });
      dbStatus = 'ok';
    } catch (e) {
      dbStatus = 'error';
    }

    // Check ML server
    let mlStatus = 'unavailable';
    try {
      const axios = require('axios');
      await axios.get(env.ML_API_URL + '/health', { timeout: 2000 });
      mlStatus = 'ok';
    } catch (e) {
      mlStatus = 'unavailable';
    }

    const response = {
      status: dbStatus === 'ok' ? 'ok' : 'degraded',
      timestamp: new Date().toISOString(),
      version: '2.0.0',
      services: {
        database: dbStatus,
        ml_server: mlStatus,
      },
      uptime: process.uptime(),
    };
    
    end({ method: 'GET', route: '/api/health', status_code: 200 });
    res.json(response);
  } catch (err) {
    const end = httpRequestDuration.startTimer();
    end({ method: 'GET', route: '/api/health', status_code: 503 });
    res.status(503).json({
      status: 'error',
      timestamp: new Date().toISOString(),
      error: err.message,
    });
  }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  Error Handling
// ═══════════════════════════════════════════════════════════════════════════════
app.use(require('./middlewares/errorMiddleware'));

// ═══════════════════════════════════════════════════════════════════════════════
//  Metrics Endpoint
// ═══════════════════════════════════════════════════════════════════════════════
const { register } = require('./config/metrics');
app.get('/metrics', async (req, res) => {
  try {
    res.set('Content-Type', register.contentType);
    const metrics = await register.metrics();
    res.end(metrics);
  } catch (ex) {
    res.status(500).end(ex);
  }
});

const PORT = env.PORT || 4000;
app.listen(PORT, () => console.log('GuardeX API → http://localhost:' + PORT));

module.exports = app;
