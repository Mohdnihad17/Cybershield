import { initLayout } from '../layout.js';
import { renderResult, emptyState } from '../ui.js';
initLayout();
const out = document.getElementById('state');
let data = null; try { data = JSON.parse(sessionStorage.getItem('cybershield:last')); } catch {}
if (data) renderResult(out, data); else out.innerHTML = emptyState('No analysis yet', 'Run a scan from the message, URL or website checker and the result will appear here.');
