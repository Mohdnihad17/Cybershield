// Shared by message, URL and website pages. Configured via data-* on the form.
import { initLayout } from '../layout.js';
import { analyze } from '../api.js';
import { validators } from '../utils/validators.js';
import { errorBox, fillSections } from '../ui.js';
initLayout();
const formNode = document.getElementById('scan-form');
const form = document.getElementById('scan-form'), input = form.elements.input;
const err = document.getElementById('field-error'), out = document.getElementById('state'), btn = form.querySelector('[type=submit]');
const { type, field } = form.dataset, counter = document.getElementById('counter');
form.querySelectorAll('[data-example]').forEach(button => {
  button.addEventListener('click', () => {
    input.value = button.dataset.example;
    input.dispatchEvent(new Event('input'));
    err.textContent = '';
    out.innerHTML = '';
    input.focus();
  });
});
if (counter) input.addEventListener('input', () => counter.textContent = `${input.value.length} / 5000`);
form.addEventListener('reset', () => { err.textContent = ''; out.innerHTML = ''; if (counter) counter.textContent = '0 / 5000'; });
form.addEventListener('submit', async e => {
  e.preventDefault(); out.innerHTML = '';
  err.textContent = validators[type](input.value); if (err.textContent) return;
  btn.disabled = true; btn.textContent = 'Analyzing…';
  formNode.setAttribute('aria-busy', 'true');
  try {
    const data = await analyze(type, { [field]: input.value.trim() });
    sessionStorage.setItem('cybershield:last', JSON.stringify(data));
    if (type === 'website') {   // website results fill the panels on this page
      fillSections(data);
      out.innerHTML = '<div class="notice">Scan complete. <a href="results.html">Open the full report</a></div>';
      btn.disabled = false; btn.textContent = 'Analyze';
    } else location.href = 'results.html';
  } catch (ex) { out.innerHTML = errorBox(ex.message); btn.disabled = false; btn.textContent = 'Analyze'; } finally { formNode.removeAttribute('aria-busy'); }
});
