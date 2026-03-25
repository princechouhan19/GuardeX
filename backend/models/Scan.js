const mongoose = require('mongoose');

const urlAnalysisSchema = new mongoose.Schema({
  url:         String,
  verdict:     String,
  risk_score:  Number,
  threat_level: String,
  reasons:     [String],
}, { _id: false });

const scanSchema = new mongoose.Schema({
  message:     { type: String, required: true, maxlength: 2000 },
  source:      { type: String, enum: ['web', 'extension', 'api'], default: 'web' },
  classification: { type: String, enum: ['fraud', 'suspicious', 'genuine'], required: true },
  confidence:  { type: Number, min: 0, max: 100 },
  threat_level: { type: String, enum: ['High', 'Medium', 'Low'] },
  reasons:     [String],
  suspicious_keywords: [String],
  urls_analyzed: [urlAnalysisSchema],
  model_used:  { type: String, default: 'hybrid' },
  // AI explanation from Mistral
  ai_explanation: { type: String, default: '' },
  createdAt:   { type: Date, default: Date.now, expires: 60 * 60 * 24 * 30 }, // 30 day TTL
}, { timestamps: true });

scanSchema.index({ createdAt: -1 });
scanSchema.index({ classification: 1 });

module.exports = mongoose.model('Scan', scanSchema);
