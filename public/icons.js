/** Lunicons (https://lunicons.app) — see NOTICE-ICONS.md */

const PATHS = {
  eye: '<path d="M3 12c2-4.3 5.3-7 9-7s7 2.7 9 7c-2 4.3-5.3 7-9 7s-7-2.7-9-7Z"/><circle cx="12" cy="12" r="3"/>',
  'eye-off':
    '<path d="M13.24 18.9C12.83 18.97 12.42 19 12 19C8.3 19 5 16.3 3 12C3.36 11.23 3.76 10.51 4.19 9.85M4.19 9.85C4.77 8.97 5.42 8.19 6.12 7.53M10.76 5.1C11.17 5.03 11.58 5 12 5C15.7 5 19 7.7 21 12C20.64 12.77 20.24 13.49 19.81 14.15M16.3 17.71C15.34 18.31 14.31 18.72 13.24 18.9"/><path d="M10.07 11.48C10.02 11.65 10 11.82 10 12C10 13.1 10.9 14 12 14C12.18 14 12.35 13.98 12.52 13.93"/><path d="M3 3L21 21"/>',
  x: '<path d="M6 6L18 18"/><path d="M18 6L6 18"/>',
  check: '<path d="M4 12L9 17L20 6"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="1.5"/><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3"/>',
  'arrow-right': '<path d="M4 12H20"/><path d="M14 6L20 12L14 18"/>',
  'alert-triangle':
    '<path d="M13.33 4.01L20.75 18.07A2 2 0 0 1 18.98 21H5.02A2 2 0 0 1 3.25 18.07L10.67 4.01A1.5 1.5 0 0 1 13.33 4.01Z"/><path d="M12 10V13"/><path d="M12 17h0"/>',
  refresh: '<path d="M20.49 15A9 9 0 1 1 20.49 9"/><path d="M14 9H20V3"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 7h0"/><path d="M12 11V17"/>',
  'shield-check':
    '<path d="M10.9 3.4a3 3 0 0 1 2.2 0l5 1.9A3 3 0 0 1 20 8.1V11c0 4.8-3.2 8.4-7.3 9.8a2 2 0 0 1-1.4 0C7.2 19.4 4 15.8 4 11V8.1a3 3 0 0 1 1.9-2.8Z"/><path d="M9 12L11 14L15 10"/>',
};

/** @param {keyof typeof PATHS} name */
export function iconSvg(name, size = 16, className = '') {
  const inner = PATHS[name];
  if (!inner) return '';
  const cls = className ? ` class="${className}"` : '';
  return `<svg${cls} width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" xmlns="http://www.w3.org/2000/svg">${inner}</svg>`;
}

/** @param {keyof typeof PATHS} name */
export function iconEl(name, size = 16, className = '') {
  const wrap = document.createElement('span');
  wrap.className = className ? `ui-icon ${className}` : 'ui-icon';
  wrap.innerHTML = iconSvg(name, size);
  return wrap.firstElementChild || wrap;
}
