// Verify a real browser reaches the internet through the local wsnet SOCKS5
// (the full client's ingress), then leave the screenshot as evidence.
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({
    channel: 'msedge',
    proxy: { server: 'socks5://127.0.0.1:11080' },
    headless: true,
  });
  const page = await browser.newPage();
  try {
    await page.goto('https://www.google.com', { timeout: 40000, waitUntil: 'domcontentloaded' });
    console.log('TITLE:', await page.title());
    console.log('URL:', page.url());
    await page.screenshot({ path: 'web/portal/browser-via-tunnel.png', fullPage: false });
    console.log('OK: browser reached Google through the wsnet tunnel');
  } catch (e) {
    console.log('FAIL:', e.message.split('\n')[0]);
  } finally {
    await browser.close();
  }
})();
