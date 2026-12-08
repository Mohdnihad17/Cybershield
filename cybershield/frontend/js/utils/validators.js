// Input validation only. No detection logic lives in the frontend.
export const validators = {
  message: v => !v.trim() ? 'Paste a message to analyze.' : v.trim().length < 10 ? 'Message is too short to analyze.' : v.length > 5000 ? 'Message is over 5,000 characters.' : '',
  url: v => { try { const u = new URL(v.trim()); return ['http:', 'https:'].includes(u.protocol) ? '' : 'URL must start with http:// or https://'; } catch { return 'Enter a full URL, e.g. https://example.com'; } },
  website: v => /^(https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}(\/.*)?$/i.test(v.trim()) ? '' : 'Enter a domain or URL, e.g. example.com',
  password: v => v ? '' : 'Enter a password to check.'
};
export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const fmtDate = iso => { const d = new Date(iso); return isNaN(d) ? '' : d.toLocaleString(); };
