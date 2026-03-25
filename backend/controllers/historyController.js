const Scan = require('../models/Scan');

exports.getHistory = async (req, res, next) => {
  try {
    const page  = Math.max(parseInt(req.query.page)  || 1, 1);
    const limit = Math.min(parseInt(req.query.limit) || 20, 100);
    const skip  = (page - 1) * limit;

    const filter = {};
    if (req.query.classification) filter.classification = req.query.classification;
    if (req.query.source)         filter.source         = req.query.source;

    const [scans, total] = await Promise.all([
      Scan.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).lean(),
      Scan.countDocuments(filter),
    ]);

    res.json({
      scans,
      pagination: { page, limit, total, pages: Math.ceil(total / limit) },
    });
  } catch (err) {
    next(err);
  }
};

exports.deleteHistory = async (req, res, next) => {
  try {
    await Scan.deleteMany({});
    res.json({ message: 'History cleared' });
  } catch (err) {
    next(err);
  }
};
