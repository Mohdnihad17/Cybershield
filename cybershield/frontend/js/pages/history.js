import { initLayout } from '../layout.js';
import { getHistory, getStats } from '../api.js';
import { esc } from '../utils/validators.js';
import { scanTable, bindViews, errorBox, NOT_CONNECTED, emptyState } from '../ui.js';
initLayout();
const body = document.getElementById('history'), q = document.getElementById('q'), type = document.getElementById('filter'), risk = document.getElementById('risk');
const selectedRisk = new URLSearchParams(location.search).get('risk');
if ([...risk.options].some(option => option.value === selectedRisk)) risk.value = selectedRisk;
let items = [];
const draw = () => {
  const t = q.value.trim().toLowerCase();
  const rows = items.filter(i => (!type.value || i.type === type.value) && (!risk.value || i.risk_level === risk.value) && (!t || String(i.input_preview).toLowerCase().includes(t)));
  body.innerHTML = items.length && !rows.length ? emptyState('No matching scans', 'Change the search or filters.') : scanTable(rows); bindViews(body, rows);
};
[q, type, risk].forEach(el => el.addEventListener('input', draw));
getStats().then(s => {
  for (const k of ['total', 'threats', 'safe']) document.getElementById('s-' + k).textContent = s[k] ?? '—';
  document.getElementById('s-last').textContent = s.last_scan ? new Date(s.last_scan).toLocaleString() : '—';
  if (s.by_risk) { const max = Math.max(1, ...Object.values(s.by_risk)); document.getElementById('dist').innerHTML = `<div class="bars">${Object.entries(s.by_risk).map(([k, v]) => `<div><span>${esc(k)}</span><i><u style="width:${v / max * 100}%"></u></i><span>${esc(v)}</span></div>`).join('')}</div>`; }
}).catch(() => {});
getHistory().then(r => { items = r.items || []; draw(); }).catch(ex => { body.innerHTML = NOT_CONNECTED + errorBox(ex.message); });
