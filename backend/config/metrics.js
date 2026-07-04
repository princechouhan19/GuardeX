/**
 * Prometheus Metrics Configuration
 * Collects and exposes application metrics
 */

const client = require('prom-client');

// Enable collection of default metrics (CPU, memory, etc.)
client.collectDefaultMetrics({
  timeout: 5000,
  prefix: 'guardex_',
});

// Custom metrics
const httpRequestDuration = new client.Histogram({
  name: 'guardex_http_request_duration_seconds',
  help: 'Duration of HTTP requests in seconds',
  labelNames: ['method', 'route', 'status_code'],
  buckets: [0.001, 0.01, 0.1, 0.5, 1, 2, 5, 10],
});

const detectionRequests = new client.Counter({
  name: 'guardex_detection_requests_total',
  help: 'Total number of detection requests',
  labelNames: ['classification', 'source', 'model_used'],
});

const mlCallDuration = new client.Histogram({
  name: 'guardex_ml_call_duration_seconds',
  help: 'Duration of ML API calls in seconds',
  labelNames: ['endpoint'],
  buckets: [0.001, 0.01, 0.1, 0.5, 1, 2, 5],
});

const mistralCallDuration = new client.Histogram({
  name: 'guardex_mistral_call_duration_seconds',
  help: 'Duration of Mistral AI API calls in seconds',
  buckets: [0.1, 0.5, 1, 2, 5, 10],
});

const cacheHits = new client.Counter({
  name: 'guardex_cache_hits_total',
  help: 'Total number of cache hits',
  labelNames: ['cache_type'],
});

const cacheMisses = new client.Counter({
  name: 'guardex_cache_misses_total',
  help: 'Total number of cache misses',
  labelNames: ['cache_type'],
});

const activeConnections = new client.Gauge({
  name: 'guardex_active_connections',
  help: 'Number of active database connections',
});

const memoryUsage = new client.Gauge({
  name: 'guardex_memory_usage_bytes',
  help: 'Current memory usage in bytes',
});

// Update memory usage periodically
setInterval(() => {
  const memUsage = process.memoryUsage();
  memoryUsage.set(memUsage.heapUsed);
}, 5000);

module.exports = {
  httpRequestDuration,
  detectionRequests,
  mlCallDuration,
  mistralCallDuration,
  cacheHits,
  cacheMisses,
  activeConnections,
  memoryUsage,
  register: client.register,
};
