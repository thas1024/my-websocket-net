// Drives the real browser client against the production Hub so the Hub-side
// capture shows exactly what a browser's traffic looks like: the page load, the
// carrier-token mint, the WebSocket handshake, and the frames.
const { chromium } = require('playwright');

const HUB = 'https://wsnet.thas.cc:8443';
const GATE = '59b3bb0af98f0ed271d00ca66ba3d5811549c3cc17374a0dfefd3af12ee030e3';
const PSK = '3b7d41655f4808c5b8ba737f7531f857dc2fbb25e5641e6ee1ada7081fe7726a';

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  // `/portal/` is behind the gate and the gate answers 404 (not 401), so a
  // browser never gets a credential prompt. Inject the header the way the
  // operator's own browser does after `/enter` taught it the realm.
  const basic = 'Basic ' + Buffer.from(':' + GATE).toString('base64');
  await ctx.route('**/*', (route) =>
    route.continue({ headers: { ...route.request().headers(), authorization: basic } }),
  );

  const page = await ctx.newPage();
  const seen = [];
  page.on('request', (r) => seen.push(r.method() + ' ' + r.url().replace(HUB, '')));
  page.on('console', (m) => m.type() === 'error' && seen.push('console-error: ' + m.text()));

  const hash = `#node=browser-1&key=b-1&psk=${PSK}&gate=${GATE}`;
  const response = await page.goto(`${HUB}/portal/${hash}`, { waitUntil: 'load' });
  console.log('document   :', response.status(), (await page.title()).slice(0, 40));

  await page
    .waitForFunction(() => document.getElementById('conn-state').dataset.state === 'ready', null, {
      timeout: 25000,
    })
    .catch(() => {});

  const state = await page.evaluate(() => {
    const el = document.getElementById('conn-state');
    return { text: el.textContent, state: el.dataset.state };
  });
  console.log('conn-state :', JSON.stringify(state));
  console.log('log tail   :', (await page.evaluate(() =>
    document.getElementById('driver-log').textContent)).trim().split('\n').slice(-6).join(' | '));
  console.log('requests   :');
  for (const line of seen) console.log('   ', line);

  // Stay connected so the capture shows the steady state, not just the setup.
  await page.waitForTimeout(9000);
  console.log('after 9s   :', JSON.stringify(await page.evaluate(() => {
    const el = document.getElementById('conn-state');
    return { text: el.textContent, state: el.dataset.state };
  })));

  await page.screenshot({ path: 'tmp/browser-live.png', fullPage: false });
  await browser.close();
})();
