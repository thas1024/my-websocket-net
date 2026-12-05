// `wsnet portal --config` bootstrap: the page must open ALREADY CONNECTED.
//
// This is the release-facing property that replaces "paste a 64-character key":
// the binary serves `/bootstrap.json` from `client.toml`, the page reads it,
// derives the WebSocket URL from the Hub's https URL, and connects without a
// single keystroke.
//
// Run:
//   NODE_PATH=<playwright-core> node web/e2e/test-portal-bootstrap.cjs
// Env:
//   WSNET_CONFIG   client.toml for a node that IS registered on the Hub
//   PORT           portal port (default 8090)
const path = require('node:path');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright-core');

const ROOT = path.resolve(__dirname, '../..');
const CONFIG = process.env.WSNET_CONFIG;
const PORT = Number(process.env.PORT ?? 8090);
const BINARY = process.env.WSNET_BIN ?? path.join(ROOT, 'target/debug/wsnet.exe');

if (!CONFIG) {
  console.error('WSNET_CONFIG is required (a client.toml registered on the Hub)');
  process.exit(2);
}

function waitForLine(child, pattern, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    let buffer = '';
    const timer = setTimeout(() => reject(new Error(`timed out waiting for ${pattern}`)), timeoutMs);
    const onData = (chunk) => {
      buffer += chunk.toString();
      if (pattern.test(buffer)) {
        clearTimeout(timer);
        child.stdout.off('data', onData);
        resolve(buffer);
      }
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
  });
}

(async () => {
  const portal = spawn(
    BINARY,
    ['portal', '--config', CONFIG, '--listen', `127.0.0.1:${PORT}`, '--no-open'],
    { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  const exited = new Promise((resolve) => portal.on('exit', resolve));

  let browser;
  try {
    const banner = await waitForLine(portal, /portal\s+: http/);
    console.log(banner.trim().split('\n').join('\n'));
    if (!/bootstrap\s+: \/bootstrap\.json/.test(banner)) {
      throw new Error('the portal did not advertise a bootstrap route');
    }

    browser = await chromium.launch({ channel: 'msedge', headless: false });
    const page = await browser.newPage();
    const errors = [];
    page.on('console', (message) => message.type() === 'error' && errors.push(message.text()));

    await page.goto(`http://127.0.0.1:${PORT}/`);
    // No clicks, no typing: the bootstrap is the whole point.
    await page.waitForFunction(
      () => /^(ready|error|closed|gate-needed)$/.test(
        document.getElementById('conn-state').dataset.state ?? '',
      ),
      null,
      { timeout: 20000 },
    );

    const state = await page.evaluate(() => document.getElementById('conn-state').dataset.state);
    const hubField = await page.evaluate(() => document.getElementById('hub-url').value);
    const nodeField = await page.evaluate(() => document.getElementById('node-id').value);
    const pskField = await page.evaluate(() => document.getElementById('psk').value.length);
    const log = await page.evaluate(() => document.getElementById('driver-log').textContent);

    console.log('state      :', state);
    console.log('hub field  :', hubField, '(derived from the https URL in client.toml)');
    console.log('node field :', nodeField);
    console.log('psk length :', pskField);
    console.log('log tail   :', log.trim().split('\n').slice(-4).join(' | '));

    await page.screenshot({ path: 'web/portal/portal-bootstrap.png', fullPage: true });

    // `wss://` for a TLS Hub, `ws://` for a plaintext one (a local test Hub, or
    // nginx terminating TLS and proxying to the loopback backend). Both are the
    // same derivation from the `https://`/`http://` base in `client.toml`.
    const ok =
      state === 'ready' &&
      /^wss?:\/\//.test(hubField) &&
      hubField.endsWith('/ws') &&
      pskField === 64 &&
      log.includes('连接参数来自 wsnet 门户');
    console.log(ok ? 'E2E OK: portal opened already connected from /bootstrap.json' : 'E2E FAIL');
    if (errors.length) console.log('console errors:', errors.slice(0, 4));
    await browser.close();
    portal.kill();
    await exited;
    process.exit(ok ? 0 : 1);
  } catch (error) {
    console.error('E2E FAIL:', error.message);
    await browser?.close();
    portal.kill();
    await exited;
    process.exit(1);
  }
})();
