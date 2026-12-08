const paths = {
  'index.html': 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  'message-analyzer.html': 'M3 4h18v13H9l-6 4z M7 8h10 M7 12h6',
  'url-checker.html': 'M9 15l6-6 M8 11l-3 3a4 4 0 005 6l4-4 M16 13l3-3a4 4 0 00-5-6l-4 4',
  'website-checker.html': 'M3 4h18v16H3z M3 9h18 M6 6.5h1 M9 6.5h1 M9 14l2 2 4-4',
  'password-checker.html': 'M5 10h14v11H5z M8 10V7a4 4 0 018 0v3 M12 14v3',
  'history.html': 'M4 9a8 8 0 118 11 M3 4v6h6 M12 7v6l4 2',
  'results.html': 'M5 3h14v18H5z M8 8h8 M8 12h8 M8 16h5'
};
export function icon(page) {
  return `<svg class="module-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"><path d="${paths[page]}"/></svg>`;
}
