import { initLayout } from '../layout.js';
import { getStats, getHistory } from '../api.js';
import { scanTable, bindViews, NOT_CONNECTED } from '../ui.js';
initLayout();
const recent = document.getElementById('recent');
getStats().then(s => { for (const k of ['total', 'threats', 'safe']) document.getElementById('s-' + k).textContent = s[k] ?? '—'; document.getElementById('s-last').textContent = s.last_scan ? new Date(s.last_scan).toLocaleString() : '—'; }).catch(() => {});
const chart = document.getElementById('risk-chart');
getHistory().then(({ items = [] }) => {
  const latest = items.slice(0, 5);
  recent.innerHTML = scanTable(latest);
  bindViews(recent, latest);
  if (!items.length) {
    chart.textContent = 'Run a scan to see the risk breakdown here.';
    return;
  }
  const levels = ['low', 'medium', 'high', 'critical'];
  const counts = levels.map(level => items.filter(scan => scan.risk_level === level).length);
  chart.innerHTML = `<p>Latest ${items.length} scans · Select a risk level to view its records.</p>` +
    levels.map((level, index) => `<a class="risk-row" href="history.html?risk=${level}"><span>${level}</span>
      <i aria-hidden="true"><b style="width:${100 * counts[index] / items.length}%"></b></i>
      <strong>${counts[index]}</strong></a>`).join('');
}).catch(() => { recent.innerHTML = NOT_CONNECTED; chart.innerHTML = NOT_CONNECTED; });
