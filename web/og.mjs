// Draws web/og.png, the 1200 by 630 picture that a link to the page shows on a social network or in
// a chat, and web/touch-icon.png, the 180 by 180 mark a phone puts on its home screen (the logo's
// square without its rounded corners, which the phone draws itself). The picture It holds no sentence, so that one picture serves the 16 languages: the kit's mark and name,
// the three levels the page gives, each beside the start of an address type and no real address
// (a real one beside a level would say something of it), the three steps, and BIP 362.
//
// Both are committed, and the build copies them: a browser's rendering differs from one machine to
// the next, so they are drawn again only when their design changes, on a developer's machine:
//
//   CHROME_BIN=/path/to/chrome node web/og.mjs
//
// Chrome runs headless with a throwaway profile and never asks the system keychain.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { iconSvg } from './icons.js';

const WEB = import.meta.dirname;
const chrome = process.env.CHROME_BIN;
if (!chrome) {
  console.error('og: CHROME_BIN must name a Chrome or Chromium executable');
  process.exit(2);
}

const font = pathToFileURL(join(WEB, 'fonts', 'inter-latin.woff2')).href;
const logo = readFileSync(join(WEB, 'logo.svg'), 'utf8').replace('width="64" height="64"', 'width="76" height="76"');

// The start of a Taproot, a SegWit and a legacy address; the rest is drawn as blank bars.
const rows = [
  ['eye', 'visible', 'bc1p', [150, 96]],
  ['lock', 'spend', 'bc1q', [120, 132]],
  ['circle-help', 'unknown', '1', [176, 70]],
];

const html = `<!doctype html>
<html><head><meta charset="utf-8"><style>
@font-face { font-family: 'Inter'; font-weight: 300 900; src: url('${font}') format('woff2'); }
* { box-sizing: border-box; margin: 0; }
html, body { width: 1200px; height: 630px; overflow: hidden; }
body { font-family: 'Inter', sans-serif; color: #f3f5fa; background:
  radial-gradient(640px 420px at 92% -6%, rgba(247, 147, 26, 0.30), transparent 70%),
  radial-gradient(520px 380px at -8% 112%, rgba(247, 147, 26, 0.12), transparent 70%), #0a0d14;
  display: grid; grid-template-columns: 500px 1fr; gap: 48px; padding: 72px 72px 64px; }
.brand { display: flex; flex-direction: column; justify-content: space-between; }
.mark { display: flex; align-items: center; gap: 18px; }
h1 { font-weight: 850; font-size: 66px; line-height: 1.02; letter-spacing: -0.045em; }
h1 em { font-style: normal; color: #f7931a; }
.steps { display: flex; align-items: center; gap: 12px; }
.dot { width: 40px; height: 40px; border-radius: 50%; display: grid; place-items: center; font-weight: 800; font-size: 17px;
  border: 2px solid #323a52; color: #a3abc0; }
.dot.on { background: #f7931a; border-color: #f7931a; color: #1a1206; }
.bar { width: 42px; height: 2px; background: #323a52; }
.bip { margin-inline-start: 14px; font: 700 15px ui-monospace, Menlo, monospace; letter-spacing: 0.04em; color: #ffc27a;
  border: 1px solid rgba(247, 147, 26, 0.45); border-radius: 999px; padding: 9px 16px; }
.card { align-self: center; background: #10141f; border: 1px solid #242a3c; border-radius: 26px; padding: 26px;
  box-shadow: 0 40px 80px rgba(0, 0, 0, 0.45); display: grid; gap: 14px; }
.row { display: flex; align-items: center; gap: 16px; padding: 18px 20px; border-radius: 16px; border: 1px solid; }
.row .b { width: 46px; height: 46px; border-radius: 13px; display: grid; place-items: center; flex: none; }
.row code { font: 600 21px ui-monospace, Menlo, monospace; letter-spacing: -0.01em; color: #f3f5fa; }
.row i { height: 12px; border-radius: 6px; background: rgba(243, 245, 250, 0.16); }
.visible { background: rgba(244, 63, 94, 0.10); border-color: rgba(244, 63, 94, 0.36); }
.visible .b { background: rgba(244, 63, 94, 0.18); color: #fb7185; }
.spend { background: rgba(16, 185, 129, 0.10); border-color: rgba(16, 185, 129, 0.36); }
.spend .b { background: rgba(16, 185, 129, 0.18); color: #34d399; }
.unknown { background: rgba(148, 163, 204, 0.10); border-color: rgba(148, 163, 204, 0.34); }
.unknown .b { background: rgba(148, 163, 204, 0.18); color: #a5b4d4; }
</style></head><body>
<div class="brand">
  <div class="mark">${logo}</div>
  <h1>BTC<br><em>Migration</em><br>Kit</h1>
  <div class="steps"><span class="dot on">1</span><span class="bar"></span><span class="dot on">2</span><span class="bar"></span><span class="dot on">3</span><span class="bip">BIP 362</span></div>
</div>
<div class="card">
${rows.map(([name, tone, start, bars]) => `  <div class="row ${tone}"><span class="b">${iconSvg(name, 24)}</span><code>${start}</code>${bars.map((w) => `<i style="width:${w}px"></i>`).join('')}</div>`).join('\n')}
</div>
</body></html>
`;

const touch = `<!doctype html>
<html><head><meta charset="utf-8"><style>* { margin: 0; } html, body { width: 180px; height: 180px; overflow: hidden; }</style></head>
<body>${readFileSync(join(WEB, 'logo.svg'), 'utf8')
  .replace('width="64" height="64"', 'width="180" height="180" style="display:block"')
  .replace('<rect x="2" y="2" width="60" height="60" rx="16"', '<rect x="0" y="0" width="64" height="64"')}</body></html>
`;
if (!touch.includes('width="64" height="64" fill=')) throw new Error('og: logo.svg changed, the touch icon cannot be drawn from it');

const dir = mkdtempSync(join(tmpdir(), 'bmk-og-'));
function draw(name, markup, width, height) {
  const page = join(dir, `${name}.html`);
  writeFileSync(page, markup);
  execFileSync(chrome, [
    '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', '--no-default-browser-check',
    '--use-mock-keychain', '--password-store=basic', `--user-data-dir=${join(dir, 'profile')}`,
    '--force-device-scale-factor=1', `--window-size=${width},${height}`, '--virtual-time-budget=2000',
    `--screenshot=${join(WEB, `${name}.png`)}`, pathToFileURL(page).href,
  ], { stdio: 'ignore' });
  console.log(`og: wrote web/${name}.png`);
}
draw('og', html, 1200, 630);
draw('touch-icon', touch, 180, 180);
