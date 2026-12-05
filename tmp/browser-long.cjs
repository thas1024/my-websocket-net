// Holds the portal open on the production Hub and reports the state every 10 s,
// so "it reaches ready" and "it stays ready" are two separate observations.
const { chromium } = require('playwright');

const HUB = 'https://wsnet.thas.cc:8443';
const GATE = '59b3bb0af98f0ed271d00ca66ba3d5811549c3cc17374a0dfefd3af12ee030e3';
const PSK = '3b7d41655f4808c5b8ba737f7531f857dc2fbb25e5641e6ee1ada7081fe7726a';

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const basic = 'Basic ' + Buffer.from(':' + GATE).toString('base64');
  await ctx.route('**/*', (route) =>
    route.continue({ headers: { ...route.request().headers(), authorization: basic } }),
  );
  const page = await ctx.newPage();
  const hash = `#node=browser-1&key=b-1&psk=${PSK}&gate=${GATE}`;
  await page.goto(`${HUB}/portal/${hash}`, { waitUntil: 'load' });

  const read = () =>
    page.evaluate(() => ({
      state: document.getElementById('conn-state').dataset.state,
      text: document.getElementById('conn-state').textContent,
      log: document.getElementById('driver-log').textContent.trim().split('\n').length,
    }));

  for (let i = 0; i <= 18; i++) {
    if (i) await page.waitForTimeout(10000);
    const now = await read();
    console.log(`t+${String(i * 10).padStart(2)}s  ${now.state.padEnd(14)} ${now.text}  (log lines: ${now.log})`);
  }
  await page.screenshot({ path: 'tmp/browser-long.png' });
  await browser.close();
})();
