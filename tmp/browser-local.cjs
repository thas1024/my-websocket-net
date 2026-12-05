// Drives the real browser client against a LOCAL Hub (no gate, plain http) so a
// rebuilt wasm core can be checked in seconds instead of a deploy cycle.
const { chromium } = require('playwright');

const HUB = 'http://127.0.0.1:18445';
const PSK = '3b7d41655f4808c5b8ba737f7531f857dc2fbb25e5641e6ee1ada7081fe7726a';

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const seen = [];
  page.on('request', (r) => seen.push(r.method() + ' ' + r.url().replace(HUB, '')));
  page.on('console', (m) => m.type() === 'error' && seen.push('console-error: ' + m.text()));

  const hash = `#node=browser-1&key=b-1&psk=${PSK}`;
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

  await page.waitForTimeout(6000);
  console.log('after 6s   :', JSON.stringify(await page.evaluate(() => {
    const el = document.getElementById('conn-state');
    return { text: el.textContent, state: el.dataset.state };
  })));

  await page.screenshot({ path: 'tmp/browser-local.png', fullPage: false });
  await browser.close();
})();
