// services/api.js
import axios from 'axios';

const api = axios.create({
  baseURL: '/api',
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
});

export const analyzeMessage = (message, source = 'web') =>
  api.post('/analyze/message', { message, source }).then(r => r.data);

export const analyzeUrl = (url) =>
  api.post('/analyze/url', { url }).then(r => r.data);

export const getHistory = (params = {}) =>
  api.get('/history', { params }).then(r => r.data);

export const deleteHistory = () =>
  api.delete('/history').then(r => r.data);

export const getStats = () =>
  api.get('/stats').then(r => r.data);

export default api;
