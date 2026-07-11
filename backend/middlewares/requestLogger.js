/**
 * Request Logger Middleware
 * Logs all incoming requests with structured data
 */

const logger = require('../config/logger');
const { httpRequestDuration } = require('../config/metrics');

module.exports = (req, res, next) => {
  const start = Date.now();
  const end = httpRequestDuration.startTimer();

  // Store the end function in the request for later use
  req.metricsEnd = end;

  res.on('finish', () => {
    const duration = Date.now() - start;
    
    end({ 
      method: req.method, 
      route: req.route ? req.route.path : req.path, 
      status_code: res.statusCode 
    });

    logger.info({
      timestamp: new Date().toISOString(),
      method: req.method,
      path: req.path,
      status: res.statusCode,
      duration: `${duration}ms`,
      ip: req.ip || req.connection.remoteAddress,
      userAgent: req.get('User-Agent') || 'unknown',
      source: req.get('Origin') || 'direct',
    });
  });

  next();
};
