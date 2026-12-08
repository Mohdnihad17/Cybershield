// Single place to point the frontend at the Flask backend.
// Served by Flask on port 5000 -> same-origin. Opened from another server (e.g. port 8000) -> call Flask directly.
export const API_BASE = location.port === '5000' ? '/api' : 'http://localhost:5000/api';
export const ENDPOINTS = {
  health: '/health', message: '/analyze/message', url: '/analyze/url',
  website: '/analyze/website', password: '/analyze/password',
  history: '/history', stats: '/stats'
};
export const REQUEST_TIMEOUT_MS = 15000;
