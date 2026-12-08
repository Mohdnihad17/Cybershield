import { initLayout } from '../layout.js';
import { analyze } from '../api.js';
import { validators, esc } from '../utils/validators.js';
import { errorBox, renderResult } from '../ui.js';
initLayout();
const formNode = document.getElementById('scan-form');
const input = document.getElementById('pw'), out = document.getElementById('state'), err = document.getElementById('field-error');
const meter = document.getElementById('meter'), checks = document.getElementById('criteria'), label = document.getElementById('strength-label');
const FILLED = { critical: 1, high: 2, medium: 3, low: 5 };   // strength bar mirrors the backend's risk_level
document.getElementById('toggle').onclick = e => { const show = input.type === 'password'; input.type = show ? 'text' : 'password'; e.target.textContent = show ? 'Hide' : 'Show'; };
document.getElementById('scan-form').addEventListener('submit', async e => {
  e.preventDefault(); err.textContent = validators.password(input.value); if (err.textContent) return;
  out.innerHTML = '<p class="hint">Checking…</p>';
  formNode.setAttribute('aria-busy', 'true');
  try {
    const d = await analyze('password', { password: input.value });   // password is never persisted
    meter.dataset.level = d.risk_level; label.textContent = `Risk level: ${d.risk_level}`;
    meter.querySelectorAll('span').forEach((s, i) => s.classList.toggle('on', i < (FILLED[d.risk_level] || 0)));
    checks.innerHTML = Array.isArray(d.criteria) && d.criteria.length ? d.criteria.map(c => `<li><span>${esc(c.label)}</span><span class="${c.passed ? 'pass' : 'fail'}">${c.passed ? 'Met' : 'Not met'}</span></li>`).join('') : '<li class="hint">The backend did not return criteria.</li>';
    renderResult(out, d);
  } catch (ex) { out.innerHTML = errorBox(ex.message); } finally { formNode.removeAttribute('aria-busy'); }
});
