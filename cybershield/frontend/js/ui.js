import { esc, fmtDate } from './utils/validators.js';
export const emptyState = (title, text) => `<div class="empty"><b>${esc(title)}</b>${esc(text)}</div>`;
export const errorBox = msg => `<div class="error-box" role="alert">${esc(msg)}</div>`;
export const NOT_CONNECTED = emptyState('No data yet', 'Connect the CyberShield backend to see results here.');
const cap = s => String(s ?? '').charAt(0).toUpperCase() + String(s ?? '').slice(1);
const TYPE = { message: 'Message', url: 'URL', website: 'Website', password: 'Password' };
const SRC = { listed: 'Listed', clean: 'Not listed', unavailable: 'Unavailable', not_configured: 'Not configured' };
const WEIGHT = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const PAGE = { message: 'message-analyzer.html', url: 'url-checker.html', website: 'website-checker.html', password: 'password-checker.html' };
export const levelPill = (lvl, score) => `<span class="level level--${esc(lvl)}">${esc(cap(lvl))}${score != null ? ' · ' + esc(score) : ''}</span>`;

export function scanTable(items) {
  if (!items.length) return emptyState('No scans yet', 'Completed scans will be listed here.');
  return `<div class="table-wrap"><table class="table"><thead><tr><th>Scan type</th><th>Input preview</th><th>Risk level</th><th>Scan date</th><th>Action</th></tr></thead><tbody>${items.map((i, n) =>
    `<tr><td>${esc(TYPE[i.type] || cap(i.type))}</td><td class="cell-preview">${esc(i.input_preview)}</td><td>${levelPill(i.risk_level, i.risk_score)}</td><td>${esc(fmtDate(i.scanned_at))}</td>
    <td><button class="btn btn--ghost btn--sm" data-view="${n}" ${i.findings ? '' : 'disabled title="The backend did not include scan details"'}>View report</button></td></tr>`).join('')}</tbody></table></div>`;
}
export function bindViews(el, items) {
  el.querySelectorAll('[data-view]').forEach(b => b.onclick = () => { sessionStorage.setItem('cybershield:last', JSON.stringify(items[b.dataset.view])); location.href = 'results.html'; });
}
export function fillSections(d) {
  for (const k of ['ssl', 'headers', 'domain', 'reputation']) {
    const el = document.getElementById('sec-' + k), rows = d.sections?.[k]; if (!el) continue;
    el.innerHTML = Array.isArray(rows) && rows.length ? `<dl class="kv">${rows.map(r => `<dt>${esc(r.label)}</dt><dd>${esc(r.value)}</dd>`).join('')}</dl>` : '<p class="hint">The backend did not return this section.</p>';
  }
}
export function renderResult(el, d) {
  if (typeof d?.risk_score !== 'number') { el.innerHTML = errorBox('The backend sent a response in an unexpected format.'); return; }
  const c = 2 * Math.PI * 54, lvl = esc(d.risk_level), fs = [...(d.findings || [])].sort((a, b) => (WEIGHT[a.severity] ?? 9) - (WEIGHT[b.severity] ?? 9));
  const counts = ['critical', 'high', 'medium', 'low'].map(s => [s, fs.filter(f => f.severity === s).length]).filter(x => x[1]).map(([s, n]) => `${n} ${s}`).join(', ');
  el.innerHTML = `<section class="panel"><div class="panel__head"><h2>Risk assessment</h2>${levelPill(d.risk_level)}</div>
    <div class="summary"><svg class="gauge" viewBox="0 0 140 140" data-level="${lvl}" role="img" aria-label="Risk score ${d.risk_score} out of 100">
      <circle class="gauge__track" cx="70" cy="70" r="54"/><circle class="gauge__fill" cx="70" cy="70" r="54" transform="rotate(-90 70 70)" stroke-dasharray="${c}" stroke-dashoffset="${c}"/>
      <text class="gauge__num" x="70" y="76" text-anchor="middle">${d.risk_score}</text><text class="gauge__sub" x="70" y="92" text-anchor="middle">out of 100</text></svg>
    <dl class="kv"><dt>Scan type</dt><dd>${esc(TYPE[d.type] || cap(d.type))}</dd><dt>Scanned at</dt><dd>${esc(fmtDate(d.scanned_at))}</dd><dt>Scan ID</dt><dd>${esc(d.scan_id)}</dd>
    <dt>Input summary</dt><dd>${d.input_preview ? esc(d.input_preview) : 'Not provided by the backend'}</dd><dt>Findings</dt><dd>${counts || 'None reported'}</dd></dl></div></section>
    <div class="grid-2"><section class="panel"><div class="panel__head"><h2>Findings</h2></div>${fs.length ? `<ul class="findings">${fs.map(f => `<li class="finding finding--${esc(f.severity)}"><div><span class="sev sev--${esc(f.severity)}">${esc(cap(f.severity))}</span></div><div><b>${esc(f.title)}</b><span>${esc(f.description)}</span>${Array.isArray(f.phrases) ? `<div class="phrase-list">${f.phrases.map(p => `<mark>${esc(p)}</mark>`).join('')}</div>` : ''}</div></li>`).join('')}</ul>` : emptyState('No findings', 'The backend reported no findings for this scan.')}</section>
    <section class="panel"><div class="panel__head"><h2>Recommendations</h2></div><div class="panel__body">${(d.recommendations || []).length ? `<ul class="recs">${d.recommendations.map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : '<p>No recommendations were reported.</p>'}</div></section></div>
    ${sourcesPanel(d.sources)}
    <div><a class="btn btn--primary" href="${PAGE[d.type] || 'index.html'}">Scan again</a></div>`;
  const ring = el.querySelector('.gauge__fill');
  requestAnimationFrame(() => requestAnimationFrame(() => ring.style.strokeDashoffset = c * (1 - d.risk_score / 100)));
}

function sourcesPanel(sources) {
  if (!Array.isArray(sources) || !sources.length) return '';
  return `<section class="panel"><div class="panel__head"><h2>Sources checked</h2><span class="hint">Known-bad lists we asked about this link</span></div>
    <div class="table-wrap"><table class="table"><thead><tr><th>Source</th><th>Result</th><th>Detail</th></tr></thead><tbody>${sources.map(s =>
    `<tr><td>${esc(s.name)}</td><td><span class="src src--${esc(s.status)}">${esc(SRC[s.status] || s.status)}</span></td><td class="cell-wrap">${esc(s.detail)}</td></tr>`).join('')}</tbody></table></div></section>`;
}
