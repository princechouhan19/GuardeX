// utils/textUtils.js
exports.sanitizeMessage = (text) => {
  return text
    .replace(/<[^>]*>/g, '')            // strip HTML tags
    .replace(/<\|.*?\|>/g, '')          // strip prompt injection tokens
    .replace(/\0/g, '')                 // strip null bytes
    .trim()
    .substring(0, 2000);
};

exports.extractUrls = (text) => {
  const urlPattern = /https?:\/\/[^\s]+|www\.[^\s]+/gi;
  return [...new Set(text.match(urlPattern) || [])];
};
