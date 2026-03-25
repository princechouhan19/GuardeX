// middlewares/validateMiddleware.js
exports.validateAnalyze = (req, res, next) => {
  const { message } = req.body;
  if (!message || typeof message !== 'string')
    return res.status(400).json({ error: 'message must be a non-empty string' });
  if (message.trim().length < 3)
    return res.status(400).json({ error: 'message too short' });
  if (message.length > 2000)
    return res.status(400).json({ error: 'message exceeds 2000 characters' });
  // Strip potential prompt injection patterns
  req.body.message = message.replace(/<\|.*?\|>/g, '').trim();
  next();
};

exports.validateUrl = (req, res, next) => {
  const { url } = req.body;
  if (!url || typeof url !== 'string')
    return res.status(400).json({ error: 'url is required' });
  if (url.length > 500)
    return res.status(400).json({ error: 'url too long' });
  next();
};
