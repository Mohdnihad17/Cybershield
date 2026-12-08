import { API_BASE, ENDPOINTS, REQUEST_TIMEOUT_MS } from './config.js';
export class ApiError extends Error { constructor(msg, status = 0) { super(msg); this.status = status; } }

async function request(path, options = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(API_BASE + path, { headers: { 'Content-Type': 'application/json' }, signal: ctrl.signal, ...options });
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new ApiError(data?.error || `Server returned ${res.status}.`, res.status);
    return data;
  } catch (e) {
    if (e instanceof ApiError) throw e;
    throw new ApiError('Cannot reach the CyberShield backend. Start the Flask server and check API_BASE in js/config.js.');
  } finally { clearTimeout(timer); }
}
const post = (path, body) => request(path, { method: 'POST', body: JSON.stringify(body) });

export const checkHealth = () => request(ENDPOINTS.health).then(() => true, () => false);
export const analyze = (type, payload) => post(ENDPOINTS[type], payload);
export const getHistory = () => request(ENDPOINTS.history);
export const getStats = () => request(ENDPOINTS.stats);
