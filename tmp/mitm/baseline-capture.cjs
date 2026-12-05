// P0-2: drive a REAL Chromium browser through the same TLS-interception rig
// used for the C2 production capture, so the "what would a browser look like"
// baseline can be recomputed with the same c2-analyze.py口径.
//
//   Edge --TLS--> tee :8443 --TCP--> mitm :8444 --TLS--> real Hub
//
// The tee sees the genuine Chrome ClientHello and TLS record cadence; the mitm
// sees the decrypted HTTP. No product code is involved. Run with:
//   NODE_PATH=... node baseline-capture.cjs <gate-key> <out-dir>
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('../e2e-deps/node_modules/playwright-core');

const GATE_KEY = process.env.GATE_KEY || process.argv[2];
const OUT = process.argv[3] || 'out-baseline-20261105';
const HERE = __dirname;
const OUT_DIR = path.join(HERE, OUT);
fs.mkdirSync(OUT_DIR, { recursive: true });

const EDGE = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const BASE = 'https://wsnet.thas.cc:8443';
const IDLE_MS = Number(process.env.BASELINE_IDLE_MS || 95000);

if (!GATE_KEY) {
  console.error('usage: GATE_KEY=... node baseline-capture.cjs <out-dir>');
  process.exit(2);
}

const t0 = Date.now();
const mark = (label, extra = {}) => {
  const row = { t_ms: Date.now() - t0, label, ...extra };
  fs.appendFileSync(path.join(OUT_DIR, 'baseline-events.jsonl'), JSON.stringify(row) + '\n');
  console.log(`[${String(row.t_ms).padStart(7)} ms] ${label}`, extra);
};

(async () => {
  const browser = await chromium.launch({
    executablePath: EDGE,
    // HEADFUL=1 gives the unmodified retail UA (no HeadlessChrome token).
    headless: process.env.HEADFUL !== '1',
    args: [
      '--ignore-certificate-errors',
      '--no-proxy-server',
      '--disable-quic',
      '--disable-background-networking',
      '--no-first-run',
      '--no-default-browser-check',
    ],
  });
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1440, height: 900 },
  });
  const page = await context.newPage();
  const version = browser.version();
  const ua = await page.evaluate(() => navigator.userAgent);
  mark('browser_started', { version, ua });
  fs.writeFileSync(
    path.join(OUT_DIR, 'baseline-meta.json'),
    JSON.stringify({ browser: 'Microsoft Edge (Chromium)', mode: process.env.HEADFUL === '1' ? 'headful' : 'headless', version, ua, base: BASE, idle_ms: IDLE_MS }, null, 2),
  );

  // 1) A normal navigation: Chrome fetches the decoy shell plus CSS/JS/favicon,
  //    with its genuine header order, sec-ch-ua*, accept-encoding and conn pool.
  await page.goto(`${BASE}/`, { waitUntil: 'domcontentloaded', timeout: 30000 });
  mark('navigation_done', { url: page.url() });
  await page.waitForTimeout(2500);
  mark('subresources_settled');

  // 2) A >=100 KiB response from the very same site. The download route lives
  //    behind the gate, so inject Basic ONLY on this one request; every other
  //    request in the capture stays a clean, unmodified Chrome request.
  const dl = await page.evaluate(async (auth) => {
    const r = await fetch('/download/wsnet', { headers: { Authorization: 'Basic ' + btoa(auth) } });
    const buf = await r.arrayBuffer();
    return { status: r.status, bytes: buf.byteLength, type: r.headers.get('content-type') };
  }, ':' + GATE_KEY);
  mark('bulk_response_done', dl);
  if (dl.status !== 200 || dl.bytes < 100 * 1024) {
    throw new Error(`bulk response not usable: ${JSON.stringify(dl)}`);
  }

  // 3) Keep the page idle so the passive observer can measure Chrome's real
  //    keep-alive silence instead of assuming it. Same >90 s window as P0-3.
  await page.waitForTimeout(IDLE_MS);
  mark('idle_window_done');

  // 4) A conditional GET, to record how Chrome actually handles ETag/304.
  await page.reload({ waitUntil: 'domcontentloaded', timeout: 30000 });
  mark('reload_done');
  await page.waitForTimeout(2000);

  await context.close();
  await browser.close();
  mark('browser_closed');
})().catch((err) => {
  mark('ERROR', { message: String(err && err.message ? err.message : err) });
  console.error(err);
  process.exitCode = 1;
});
