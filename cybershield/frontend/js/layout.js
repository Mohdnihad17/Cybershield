import { icon } from './icons.js';
import { checkHealth } from './api.js';
const SHIELD = 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z';
// [label, [[href|null, text], ...]]  — href null = visual placeholder
export const NAV = [
  ['Overview', [['index.html', 'Dashboard']]],
  ['Security analysis', [['message-analyzer.html', 'Scam Message Analyzer'], ['url-checker.html', 'URL Safety Checker'], ['website-checker.html', 'Website Security Checker'], ['password-checker.html', 'Password Strength Checker']]],
  ['Monitoring', [['history.html', 'Scan History'], ['results.html', 'Latest Analysis'], [null, 'Security Reports']]],
  ['Settings', [[null, 'Settings']]]
];
export function initLayout() {
  const page = location.pathname.split('/').pop() || 'index.html', d = document.body.dataset;
  document.getElementById('sidebar').innerHTML = NAV.filter(([, items]) => items.some(([href]) => href)).map(([label, items]) => `<div class="nav__label">${label}</div>` + items.filter(([href]) => href).map(([h, t]) =>
    h ? `<a class="nav__item" href="${h}" ${h === page ? 'aria-current="page"' : ''}>${icon(h)}${t}</a>` : `<span class="nav__item is-soon" aria-disabled="true">${t}<em>Soon</em></span>`).join('')).join('');
  const top = document.getElementById('topbar'), side = document.getElementById('sidebar');
  top.innerHTML = `<button class="menu-btn" aria-label="Toggle navigation" aria-controls="sidebar">☰</button>
    <a class="logo" href="index.html"><svg viewBox="0 0 24 24"><path d="${SHIELD}"/></svg>CyberShield</a>
    <nav class="crumbs" aria-label="Breadcrumb"><span>${d.section}</span><span>/</span><b>${d.nav || d.title}</b></nav><span class="topbar__spacer"></span>
    <span class="badge" id="status" data-state="checking"><i></i><span>Checking backend…</span></span>`;
  top.querySelector('.menu-btn').onclick = () => side.classList.toggle('open');
  document.querySelector('.scrim').onclick = () => side.classList.remove('open');
  const head = document.createElement('header');
  head.className = 'pagehead' + ('hero' in d ? ' pagehead--hero' : '');
  head.innerHTML = `<h1>${d.title}</h1><p>${d.desc}</p>`;
  document.getElementById('content').prepend(head);
  const hero = 'hero' in d;
  if (hero) {
    head.querySelector('h1').textContent = 'Scan workspace';
    head.querySelector('p').textContent = 'Choose what to inspect, then review the evidence behind each result.';
    document.querySelector('.tools').parentElement.id = 'analysis-tools';
    document.querySelectorAll('.tool').forEach(link => link.insertAdjacentHTML('afterbegin', icon(link.getAttribute('href'))));
  }
  const dock = document.createElement('nav');
  dock.className = 'dock';
  dock.setAttribute('aria-label', 'Workspace');
  const names = ['Overview','Message','URL','Website','Password','History','Results'];
  NAV.flatMap(([,items]) => items).filter(([href]) => href).forEach(([href],i) => {
    dock.insertAdjacentHTML('beforeend', `<a href="${href}" ${href===page?'aria-current="page"':''}>${icon(href)}<span>${names[i]}</span></a>`);
  });
  top.after(dock);
  dock.querySelector('[aria-current]')?.scrollIntoView({block:'nearest', inline:'nearest'});
  const badge = document.getElementById('status');
  checkHealth().then(ok => { badge.dataset.state = ok ? 'online' : 'offline'; badge.lastChild.textContent = ok ? 'Backend connected' : 'Backend not connected'; badge.setAttribute('aria-label', badge.lastChild.textContent); badge.title = badge.lastChild.textContent; });
}
