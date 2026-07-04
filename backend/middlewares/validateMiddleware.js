/**
 * Validation Middleware
 * Validates and sanitizes incoming request data
 */

const { ValidationError } = require('./errorMiddleware');

/**
 * Sanitize text input to prevent injection attacks
 */
function sanitizeText(text) {
  if (typeof text !== 'string') {
    return '';
  }
  
  // Remove potential prompt injection patterns
  text = text.replace(/<\|.*?\|>/g, '');
  text = text.replace(/<\|im_start\|>/g, '');
  text = text.replace(/<\|im_end\|>/g, '');
  text = text.replace(/<s>\s*[\s\S]*?\s*<\/s>/g, '');
  
  // Remove null bytes and control characters
  text = text.replace(/[\x00-\x1F\x7F]/g, '');
  
  // Remove excessive whitespace
  text = text.replace(/\s+/g, ' ').trim();
  
  return text;
}

/**
 * Sanitize URL input
 */
function sanitizeUrl(url) {
  if (typeof url !== 'string') {
    return '';
  }
  
  // Remove potential injection patterns
  url = sanitizeText(url);
  
  // Ensure URL doesn't contain spaces or control characters
  url = url.replace(/[\s\x00-\x1F\x7F]/g, '');
  
  // Remove javascript: and data: protocols
  url = url.replace(/^(javascript|data|vbscript):/i, '');
  
  return url.trim();
}

/**
 * Validate and sanitize message analysis request
 */
exports.validateAnalyze = (req, res, next) => {
  try {
    const { message, source } = req.body;
    
    // Validate message
    if (!message || typeof message !== 'string') {
      throw new ValidationError('Message must be a non-empty string', {
        field: 'message',
        expected: 'string',
        received: typeof message,
      });
    }
    
    const sanitizedMessage = sanitizeText(message);
    
    if (sanitizedMessage.length < 3) {
      throw new ValidationError('Message too short (minimum 3 characters)', {
        field: 'message',
        length: sanitizedMessage.length,
      });
    }
    
    if (sanitizedMessage.length > 2000) {
      throw new ValidationError('Message exceeds 2000 characters', {
        field: 'message',
        length: sanitizedMessage.length,
      });
    }
    
    // Validate source
    const validSources = ['web', 'extension', 'api', 'mobile', 'chrome-extension'];
    if (source && !validSources.includes(source)) {
      throw new ValidationError(`Invalid source. Must be one of: ${validSources.join(', ')}`, {
        field: 'source',
        expected: validSources,
        received: source,
      });
    }
    
    // Attach sanitized data to request
    req.body.message = sanitizedMessage;
    req.body.source = source || 'web';
    
    next();
  } catch (err) {
    next(err);
  }
};

/**
 * Validate and sanitize URL analysis request
 */
exports.validateUrl = (req, res, next) => {
  try {
    const { url } = req.body;
    
    if (!url || typeof url !== 'string') {
      throw new ValidationError('URL is required and must be a string', {
        field: 'url',
        expected: 'string',
        received: typeof url,
      });
    }
    
    const sanitizedUrl = sanitizeUrl(url);
    
    if (sanitizedUrl.length === 0) {
      throw new ValidationError('URL cannot be empty after sanitization', {
        field: 'url',
      });
    }
    
    if (sanitizedUrl.length > 500) {
      throw new ValidationError('URL too long (maximum 500 characters)', {
        field: 'url',
        length: sanitizedUrl.length,
      });
    }
    
    // Validate URL format
    try {
      // Basic URL validation - allow relative URLs and various protocols
      const urlPattern = /^(https?|ftp|file):\/\/[^\s]+$|^[^\s:]+$/i;
      if (!urlPattern.test(sanitizedUrl)) {
        throw new ValidationError('Invalid URL format', {
          field: 'url',
          url: sanitizedUrl,
        });
      }
    } catch (e) {
      throw new ValidationError('Invalid URL format', {
        field: 'url',
        url: sanitizedUrl,
      });
    }
    
    // Attach sanitized URL to request
    req.body.url = sanitizedUrl;
    
    next();
  } catch (err) {
    next(err);
  }
};

/**
 * Validate pagination parameters
 */
exports.validatePagination = (req, res, next) => {
  try {
    const { page = 1, limit = 20, classification } = req.query;
    
    // Validate page
    const pageNum = parseInt(page);
    if (isNaN(pageNum) || pageNum < 1) {
      throw new ValidationError('Page must be a positive integer', {
        field: 'page',
        received: page,
      });
    }
    
    // Validate limit
    const limitNum = parseInt(limit);
    if (isNaN(limitNum) || limitNum < 1 || limitNum > 100) {
      throw new ValidationError('Limit must be between 1 and 100', {
        field: 'limit',
        received: limit,
      });
    }
    
    // Validate classification
    const validClassifications = ['fraud', 'suspicious', 'genuine', 'all'];
    if (classification && !validClassifications.includes(classification)) {
      throw new ValidationError(`Invalid classification. Must be one of: ${validClassifications.join(', ')}`, {
        field: 'classification',
        expected: validClassifications,
        received: classification,
      });
    }
    
    // Attach validated parameters to request
    req.pagination = {
      page: pageNum,
      limit: limitNum,
      skip: (pageNum - 1) * limitNum,
      classification: classification || 'all',
    };
    
    next();
  } catch (err) {
    next(err);
  }
};
