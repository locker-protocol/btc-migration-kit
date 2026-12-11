// Lucide icons (https://lucide.dev, ISC license, see LICENSE-Lucide.txt), embedded: each
// icon's SVG elements as Lucide draws them on its 24 by 24 grid, stroke 2, round caps and joins.
// No package and no CDN: the icons the page shows are written here.

const p = (d) => ({ tag: 'path', attrs: { d } });
const c = (cx, cy, r) => ({ tag: 'circle', attrs: { cx, cy, r } });
const r = (x, y, width, height, rx) => ({ tag: 'rect', attrs: { x, y, width, height, rx } });

export const LUCIDE = {
    'rotate-ccw': [p('M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8'), p('M3 3v5h5')],
    bitcoin: [p('M11.767 19.089c4.924.868 6.14-6.025 1.216-6.894m-1.216 6.894L5.86 18.047m5.908 1.042-.347 1.97m1.563-8.864c4.924.869 6.14-6.025 1.215-6.893m-1.215 6.893-3.94-.694m5.155-6.2L8.29 4.26m5.908 1.042.348-1.97M7.48 20.364l3.126-17.727')],
    loader: [p('M12 2v4'), p('m16.2 7.8 2.9-2.9'), p('M18 12h4'), p('m16.2 16.2 2.9 2.9'), p('M12 18v4'), p('m4.9 19.1 2.9-2.9'), p('M2 12h4'), p('m4.9 4.9 2.9 2.9')],
    search: [c('11', '11', '8'), p('m21 21-4.3-4.3')],
    'triangle-alert': [p('m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3'), p('M12 9v4'), p('M12 17h.01')],
    eye: [p('M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0'), c('12', '12', '3')],
    lock: [{ tag: 'rect', attrs: { width: '18', height: '11', x: '3', y: '11', rx: '2', ry: '2' } }, p('M7 11V7a5 5 0 0 1 10 0v4')],
    'circle-help': [c('12', '12', '10'), p('M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3'), p('M12 17h.01')],
    copy: [{ tag: 'rect', attrs: { width: '14', height: '14', x: '8', y: '8', rx: '2', ry: '2' } }, p('M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2')],
    download: [p('M12 15V3'), p('M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4'), p('m7 10 5 5 5-5')],
    'chevron-down': [p('m6 9 6 6 6-6')],
    globe: [c('12', '12', '10'), p('M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20'), p('M2 12h20')],
    check: [p('M20 6 9 17l-5-5')],
    x: [p('M18 6 6 18'), p('m6 6 12 12')],
    server: [{ tag: 'rect', attrs: { width: '20', height: '8', x: '2', y: '2', rx: '2', ry: '2' } }, { tag: 'rect', attrs: { width: '20', height: '8', x: '2', y: '14', rx: '2', ry: '2' } }, { tag: 'line', attrs: { x1: '6', x2: '6.01', y1: '6', y2: '6' } }, { tag: 'line', attrs: { x1: '6', x2: '6.01', y1: '18', y2: '18' } }],
    'cloud-off': [p('m2 2 20 20'), p('M5.782 5.782A7 7 0 0 0 9 19h8.5a4.5 4.5 0 0 0 1.307-.193'), p('M21.532 16.5A4.5 4.5 0 0 0 17.5 10h-1.79A7.008 7.008 0 0 0 10 5.07')],
    'clipboard-paste': [p('M11 14h10'), p('M16 4h2a2 2 0 0 1 2 2v1.344'), p('m17 18 4-4-4-4'), p('M8 4H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 1.793-1.113'), r('8', '2', '8', '4', '1')],
    'arrow-right': [p('M5 12h14'), p('m12 5 7 7-7 7')],
    monitor: [r('2', '3', '20', '14', '2'), { tag: 'line', attrs: { x1: '8', x2: '16', y1: '21', y2: '21' } }, { tag: 'line', attrs: { x1: '12', x2: '12', y1: '17', y2: '21' } }],
    languages: [p('m5 8 6 6'), p('m4 14 6-6 2-3'), p('M2 5h12'), p('M7 2h1'), p('m22 22-5-10-5 10'), p('M14 18h6')],
    sparkles: [p('M11.017 2.814a1 1 0 0 1 1.966 0l1.051 5.558a2 2 0 0 0 1.594 1.594l5.558 1.051a1 1 0 0 1 0 1.966l-5.558 1.051a2 2 0 0 0-1.594 1.594l-1.051 5.558a1 1 0 0 1-1.966 0l-1.051-5.558a2 2 0 0 0-1.594-1.594l-5.558-1.051a1 1 0 0 1 0-1.966l5.558-1.051a2 2 0 0 0 1.594-1.594z'), p('M20 2v4'), p('M22 4h-4'), c('4', '20', '2')],
    'code-xml': [p('m18 16 4-4-4-4'), p('m6 8-4 4 4 4'), p('m14.5 4-5 16')],
    'badge-check': [p('M3.85 8.62a4 4 0 0 1 4.78-4.77 4 4 0 0 1 6.74 0 4 4 0 0 1 4.78 4.78 4 4 0 0 1 0 6.74 4 4 0 0 1-4.77 4.78 4 4 0 0 1-6.75 0 4 4 0 0 1-4.78-4.77 4 4 0 0 1 0-6.76Z'), p('m9 12 2 2 4-4')],
    'arrow-left': [p('m12 19-7-7 7-7'), p('M19 12H5')],
    github: [
      p('M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4'),
      p('M9 18c-4.51 2-5-2-7-2'),
    ],
};

/** The SVG markup of an icon, as a string the page builder writes and the page script inserts. */
export function iconSvg(name, size = 20) {
  const parts = LUCIDE[name];
  if (!parts) throw new Error(`no icon ${name}`);
  const inner = parts.map((e) => `<${e.tag} ${Object.entries(e.attrs).map(([k, v]) => `${k}="${v}"`).join(' ')}/>`).join('');
  return `<svg class="ic" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${inner}</svg>`;
}
