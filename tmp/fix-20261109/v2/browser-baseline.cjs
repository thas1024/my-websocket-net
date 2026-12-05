const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('../../e2e-deps/node_modules/playwright-core');
const out = __dirname;
const sleep = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  let browser;
  const result = {kind:'real-Edge-direct-production-TLS-baseline', started:Date.now()/1000,
    responses:[], failures:[], note:'Headless default UA, no MITM, no certificate bypass, no synthetic POST'};
  try {
    browser = await chromium.launch({channel:'msedge', headless:true,
      args:['--no-proxy-server','--disable-quic','--disable-background-networking','--no-first-run']});
    result.version = browser.version();
    const page = await browser.newPage();
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Network.enable');
    cdp.on('Network.responseReceived', ({response:r}) => result.responses.push({
      at:Date.now()/1000, url:r.url, status:r.status, protocol:r.protocol,
      tls:r.securityDetails?.protocol, cipher:r.securityDetails?.cipher}));
    page.on('requestfailed', r => result.failures.push({url:r.url(), error:r.failure()?.errorText}));
    await page.goto('https://wsnet.thas.cc:8443/', {waitUntil:'networkidle'});
    result.ua = await page.evaluate(() => navigator.userAgent);
    const start = Date.now();
    let action = 0;
    while (Date.now()-start < 40000) {
      await sleep([3100,5700,4200,6900][action++%4]);
      await page.reload({waitUntil:'networkidle'});
    }
  } catch (e) { result.error=String(e); process.exitCode=1; }
  finally {
    if(browser) await browser.close();
    result.ended=Date.now()/1000;
    fs.writeFileSync(path.join(out,'browser-baseline.json'),JSON.stringify(result,null,2));
    console.log(JSON.stringify({responses:result.responses.length, failures:result.failures.length,
      protocols:[...new Set(result.responses.map(r=>r.protocol))], error:result.error}));
  }
})();
