// routes/historyRoutes.js
const router = require('express').Router();
const { getHistory, deleteHistory } = require('../controllers/historyController');

router.get('/',    getHistory);
router.delete('/', deleteHistory);

module.exports = router;
