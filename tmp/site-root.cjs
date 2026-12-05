// #38 item 1: the deployment's public face, read by a real browser.
const { chromium } = require('playwright');

const HUB = 'https://wsnet.thas.cc';

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  const res = await page.goto(`${HUB}/`, { waitUntil: 'load' });
  console.log('status :', res.status(), res.headers()['content-type']);
  console.log('title  :', await page.title());
  console.log('h1/h2  :', await page.evaluate(() =>
    [...document.querySelectorAll('h1,h2')].map((n) => n.textContent.trim()).join(' | ')));
  console.log('links  :', await page.evaluate(() =>
    [...document.querySelectorAll('a[href]')].map((n) => n.getAttribute('href')).join(' ')));
  console.log('console:', await page.evaluate(() => document.body.innerText.slice(0, 200).replace(/\n+/g, ' / ')));
  await page.screenshot({ path: 'tmp/site-root.png', fullPage: true });
  await browser.close();
})();
