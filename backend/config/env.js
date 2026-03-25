require('dotenv').config();

module.exports = {
  PORT:               process.env.PORT               || 4000,
  MONGO_URI:          process.env.MONGO_URI          || 'mongodb+srv://user:pass@cluster.mongodb.net/guardex',
  MISTRAL_API_KEY:    process.env.MISTRAL_API_KEY    || '',
  ML_API_URL:         process.env.ML_API_URL         || 'http://localhost:5001',
  DOMAIN_INTEL_URL:   process.env.DOMAIN_INTEL_URL   || 'http://localhost:5002',
  FRONTEND_URL:       process.env.FRONTEND_URL       || 'http://localhost:3000',
  NODE_ENV:           process.env.NODE_ENV           || 'development',
  VIRUSTOTAL_API_KEY:        process.env.VIRUSTOTAL_API_KEY        || '',
  PHISHTANK_API_KEY:  process.env.PHISHTANK_API_KEY  || '',  // optional — free at phishtank.org
};
