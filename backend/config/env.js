/**
 * Environment Configuration
 * Centralized environment variable management with validation
 */

require('dotenv').config();

const requiredEnvVars = [
  'MONGO_URI',
  'PORT',
];

// Validate required environment variables
const missingVars = requiredEnvVars.filter(varName => !process.env[varName]);
if (missingVars.length > 0) {
  console.error(`❌ Missing required environment variables: ${missingVars.join(', ')}`);
  process.exit(1);
}

module.exports = {
  // Server Configuration
  PORT: process.env.PORT || 4000,
  NODE_ENV: process.env.NODE_ENV || 'development',
  
  // Database Configuration
  MONGO_URI: process.env.MONGO_URI,
  
  // External API Configuration
  MISTRAL_API_KEY: process.env.MISTRAL_API_KEY || '',
  MISTRAL_API_URL: process.env.MISTRAL_API_URL || 'https://api.mistral.ai/v1/chat/completions',
  VIRUSTOTAL_API_KEY: process.env.VIRUSTOTAL_API_KEY || '',
  PHISHTANK_API_KEY: process.env.PHISHTANK_API_KEY || '',
  
  // Internal Service URLs
  ML_API_URL: process.env.ML_API_URL || 'http://localhost:5001',
  DOMAIN_INTEL_URL: process.env.DOMAIN_INTEL_URL || 'http://localhost:5002',
  FRONTEND_URL: process.env.FRONTEND_URL || 'http://localhost:3000',
  
  // Security Configuration
  ALLOWED_ORIGINS: process.env.ALLOWED_ORIGINS ? 
    process.env.ALLOWED_ORIGINS.split(',') : [
      'http://localhost:3000',
      'http://127.0.0.1:3000',
      'chrome-extension://*'
    ],
  
  // Rate Limiting
  RATE_LIMIT_WINDOW_MS: parseInt(process.env.RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
  RATE_LIMIT_MAX: parseInt(process.env.RATE_LIMIT_MAX) || 200,
  
  // Cache Configuration
  CACHE_TTL: parseInt(process.env.CACHE_TTL) || 5 * 60 * 1000,
  
  // Logging
  LOG_LEVEL: process.env.LOG_LEVEL || 'info',
};
