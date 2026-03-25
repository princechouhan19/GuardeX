const Scan = require('../models/Scan');

exports.getStats = async (req, res, next) => {
  try {
    const [totals, byClassification, last7Days, topKeywords] = await Promise.all([
      Scan.countDocuments(),
      Scan.aggregate([
        { $group: { _id: '$classification', count: { $sum: 1 } } },
      ]),
      // Daily counts for last 7 days
      Scan.aggregate([
        {
          $match: {
            createdAt: { $gte: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000) },
          },
        },
        {
          $group: {
            _id: { $dateToString: { format: '%Y-%m-%d', date: '$createdAt' } },
            count: { $sum: 1 },
            fraud: { $sum: { $cond: [{ $eq: ['$classification', 'fraud'] }, 1, 0] } },
          },
        },
        { $sort: { _id: 1 } },
      ]),
      // Top suspicious keywords
      Scan.aggregate([
        { $unwind: '$suspicious_keywords' },
        { $group: { _id: '$suspicious_keywords', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 },
      ]),
    ]);

    const classMap = {};
    byClassification.forEach(c => { classMap[c._id] = c.count; });

    res.json({
      total:      totals,
      fraud:      classMap.fraud      || 0,
      suspicious: classMap.suspicious || 0,
      genuine:    classMap.genuine    || 0,
      last7Days,
      topKeywords: topKeywords.map(k => ({ keyword: k._id, count: k.count })),
    });
  } catch (err) {
    next(err);
  }
};
