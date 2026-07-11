/**
 * Global Error Middleware
 * Handles all unhandled errors and provides consistent error responses
 */

const logger = require('../config/logger');

// Custom error classes
class ValidationError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'ValidationError';
    this.status = 400;
    this.code = 'VALIDATION_ERROR';
    this.details = details;
    this.isOperational = true;
  }
}

class DetectionError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'DetectionError';
    this.status = 422;
    this.code = 'DETECTION_ERROR';
    this.details = details;
    this.isOperational = true;
  }
}

class AuthenticationError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'AuthenticationError';
    this.status = 401;
    this.code = 'AUTHENTICATION_ERROR';
    this.details = details;
    this.isOperational = true;
  }
}

class RateLimitError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'RateLimitError';
    this.status = 429;
    this.code = 'RATE_LIMIT_ERROR';
    this.details = details;
    this.isOperational = true;
  }
}

class NotFoundError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'NotFoundError';
    this.status = 404;
    this.code = 'NOT_FOUND_ERROR';
    this.details = details;
    this.isOperational = true;
  }
}

// Export custom error classes
module.exports.ValidationError = ValidationError;
module.exports.DetectionError = DetectionError;
module.exports.AuthenticationError = AuthenticationError;
module.exports.RateLimitError = RateLimitError;
module.exports.NotFoundError = NotFoundError;

// Global error handler middleware
module.exports = (err, req, res, next) => {
  // Log the error with full details
  logger.error('API Error:', {
    error: err.message,
    stack: env.NODE_ENV === 'development' ? err.stack : undefined,
    path: req.path,
    method: req.method,
    ip: req.ip,
    userAgent: req.get('User-Agent'),
    status: err.status || 500,
    isOperational: err.isOperational,
  });

  // Determine error details
  const status = err.status || 500;
  const code = err.code || 'INTERNAL_ERROR';
  const message = env.NODE_ENV === 'development' 
    ? err.message 
    : getUserFriendlyMessage(code, err.message);

  // Build error response
  const errorResponse = {
    error: {
      code,
      message,
      ...(env.NODE_ENV === 'development' && { details: err.details }),
      ...(env.NODE_ENV === 'development' && err.stack && { stack: err.stack.split('\n') }),
    },
    timestamp: new Date().toISOString(),
    path: req.path,
  };

  // End metrics timer if it exists
  if (req.metricsEnd) {
    req.metricsEnd({ method: req.method, route: req.route?.path || req.path, status_code: status });
  }

  // Send error response
  res.status(status).json(errorResponse);
};

/**
 * Get user-friendly error message based on error code
 */
function getUserFriendlyMessage(code, defaultMessage) {
  const messages = {
    'VALIDATION_ERROR': 'Invalid request data',
    'DETECTION_ERROR': 'Error processing detection request',
    'AUTHENTICATION_ERROR': 'Authentication failed',
    'RATE_LIMIT_ERROR': 'Too many requests, please try again later',
    'NOT_FOUND_ERROR': 'Resource not found',
    'INTERNAL_ERROR': 'An unexpected error occurred',
    'CORS_ERROR': 'Cross-origin request not allowed',
    'DATABASE_ERROR': 'Database operation failed',
    'ML_SERVICE_ERROR': 'Machine learning service unavailable',
    'AI_SERVICE_ERROR': 'AI service unavailable',
  };

  return messages[code] || defaultMessage || 'An error occurred';
}
