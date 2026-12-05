// Live check against the deployed Hub: `/enter` → `/portal/` → reload.
// Env: GATE (the deployment gate key), HUB (base URL), PLAYWRIGHT via NODE_PATH.
const { chromium } = require('playwright-core');

const HUB = process.env.HUB || 'https://wsnet.thas.cc:8443';
const GATE = process.env.GATE;

(async () => {
  if (!GATE) throw new Error('GATE is required');
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const ctx = await browser.newContext({ httpCredentials: { username: 'x', password: GATE } });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));

  await page.goto(`${HUB}/enter`, { waitUntil: 'load' });
  console.log('after /enter :', page.url());

  const filled = await page
    .waitForFunction((g) => document.getElementById('gate-key')?.value === g, GATE, { timeout: 15000 })
    .then(() => true)
    .catch(() => false);
  console.log('first load   :', filled ? 'gate key filled' : 'gate key EMPTY');

  const stored = await page.evaluate(() => JSON.parse(localStorage.getItem('wsnet-conn') || 'null'));
  console.log('storage      :', JSON.stringify(stored && { ...stored, gateKey: stored.gateKey ? '<set>' : '<empty>', psk: stored.psk ? '<set>' : '<empty>' }));

  await page.reload({ waitUntil: 'load' });
  console.log('after reload :', page.url());
  const refilled = await page
    .waitForFunction((g) => document.getElementById('gate-key')?.value === g, GATE, { timeout: 15000 })
    .then(() => true)
    .catch(() => false);
  console.log('reload       :', refilled ? 'gate key refilled' : 'gate key EMPTY');
  const peers = await page.evaluate(() => document.getElementById('peers-state')?.textContent ?? '');
  console.log('peers line   :', peers.trim());
  await page.waitForTimeout(2000);
  const peersLater = await page.evaluate(() => document.getElementById('peers-state')?.textContent ?? '');
  console.log('peers settled:', peersLater.trim());
  console.log('page errors  :', errors.length ? errors.slice(0, 3) : 'none');

  await browser.close();
  process.exitCode = filled && refilled ? 0 : 1;
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
