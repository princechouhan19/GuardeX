// routes/analyzeRoutes.js
const router = require('express').Router();
const {
  analyzeMessage,
  analyzeUrl,
  analyzeUrlDeep,
  domainIntel,
} = require('../controllers/analyzeController');
const { validateAnalyze, validateUrl } = require('../middlewares/validateMiddleware');

router.post('/message',    validateAnalyze, analyzeMessage);
router.post('/url',        validateUrl,     analyzeUrl);
router.post('/url/deep',   validateUrl,     analyzeUrlDeep);   // NEW: full 6-layer analysis
router.post('/domain',     validateUrl,     domainIntel);      // NEW: nmap+whois+LBP directly

module.exports = router;
