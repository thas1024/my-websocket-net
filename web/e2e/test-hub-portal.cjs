// The Hub as the ONLY distribution point.
//
// The property under test is the release model, not a code path: a machine with
// nothing but a browser points at `http://<hub>/portal/`, gets the page, the
// wasm core and the downloads from the Hub itself, and reaches `ready` — no
// local binary, no `dist/` directory, no second artifact to keep in sync.
//
// What it checks, in order:
//
//   1. `/portal/` is the page, and `/portal` redirects to it (relative URLs in
//      the page only resolve under the trailing slash);
//   2. the wasm core is served as `application/wasm` and the browser compiles it;
//   3. `#node=…&key=…&psk=…` in the fragment is enough to connect — the page
//      derives `ws://<origin>/ws` from where it was served;
//   4. `/download/wsnet` is a real executable (this very binary) and
//      `/download/extension.zip` is a valid ZIP;
//   5. the session stays `ready` after an idle period, i.e. the liability loop
//      survives without anyone touching the page.
//
// Run:
//   NODE_PATH=<playwright-core> node web/e2e/test-hub-portal.cjs
// Env:
//   HUB_CONFIG   server.toml (default web/e2e/hub.toml)
//   HUB_PORT     Hub port (default 18701)
//   NODE_ID      registered node (default browser-1)
//   KEY_ID       its key id (default b-1)
//   KEY_FILE     its key file (default web/e2e/browser-1.key)
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright-core');
// Opt in to an installed Chromium for headless Linux runs. Keep the Edge default.
const browserOptions = process.env.WSNET_CHROMIUM
  ? { executablePath: process.env.WSNET_CHROMIUM, headless: true }
  : { channel: 'msedge', headless: false };

const ROOT = path.resolve(__dirname, '../..');
const CONFIG = process.env.HUB_CONFIG ?? path.join(ROOT, 'web/e2e/hub.toml');
const PORT = Number(process.env.HUB_PORT ?? 18701);
const NODE_ID = process.env.NODE_ID ?? 'browser-1';
const KEY_ID = process.env.KEY_ID ?? 'b-1';
const KEY_FILE = process.env.KEY_FILE ?? path.join(ROOT, 'web/e2e/browser-1.key');
const BINARY = process.env.WSNET_BIN ?? path.join(ROOT, 'target/debug', process.platform === 'win32' ? 'wsnet.exe' : 'wsnet');

const ORIGIN = `http://127.0.0.1:${PORT}`;

/// A plain GET that bypasses any proxy the shell may have exported: this is a
/// loopback request, and the sandbox's `http_proxy` would otherwise answer it
/// with its own 502 instead of the Hub's bytes.
function get(urlPath) {
  return new Promise((resolve, reject) => {
    const request = http.get(
      { host: '127.0.0.1', port: PORT, path: urlPath, timeout: 15000 },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () =>
          resolve({
            status: response.statusCode,
            headers: response.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    request.on('timeout', () => request.destroy(new Error('timeout')));
    request.on('error', reject);
  });
}

function waitForLine(child, pattern, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    let buffer = '';
    const timer = setTimeout(() => reject(new Error(`timed out waiting for ${pattern}`)), timeoutMs);
    const onData = (chunk) => {
      buffer += chunk.toString();
      if (pattern.test(buffer)) {
        clearTimeout(timer);
        child.stdout.off('data', onData);
        child.stderr.off('data', onData);
        resolve(buffer);
      }
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
  });
}

(async () => {
  const key = fs.readFileSync(KEY_FILE, 'utf8').trim();
  const hub = spawn(BINARY, ['hub', 'serve', '--config', CONFIG], {
    env: { ...process.env, RUST_LOG: 'info' },
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const exited = new Promise((resolve) => hub.on('exit', resolve));

  let browser;
  const problems = [];
  const check = (condition, label, detail = '') => {
    console.log(`${condition ? 'ok  ' : 'FAIL'} ${label}${detail ? ` — ${detail}` : ''}`);
    if (!condition) problems.push(label);
  };

  try {
    await waitForLine(hub, /Hub listening/);

    // ---- 1. the page, at both spellings of the mount ----------------------
    const index = await get('/portal/');
    check(index.status === 200, '/portal/ is served', `status ${index.status}`);
    check(
      String(index.headers['content-type']).startsWith('text/html'),
      '/portal/ is HTML',
      index.headers['content-type'],
    );
    check(
      index.body.includes('./main.js'),
      'the page loads its driver relatively',
    );

    const redirect = await new Promise((resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port: PORT, path: '/portal', timeout: 10000 }, (response) => {
          response.resume();
          resolve({ status: response.statusCode, location: response.headers.location });
        })
        .on('error', reject);
    });
    check(
      [301, 302, 307, 308].includes(redirect.status) && redirect.location === '/portal/',
      '/portal redirects to /portal/',
      `${redirect.status} → ${redirect.location}`,
    );

    // ---- 2. the wasm core -------------------------------------------------
    const wasm = await get('/portal/pkg-web/wsnet_web_bg.wasm');
    check(wasm.status === 200, 'the wasm core is served', `status ${wasm.status}`);
    check(
      wasm.headers['content-type'] === 'application/wasm',
      'the wasm core is typed application/wasm',
      wasm.headers['content-type'],
    );
    check(wasm.body.subarray(0, 4).equals(Buffer.from([0, 0x61, 0x73, 0x6d])), 'the core is a wasm module');

    // ---- 3. traversal is unrepresentable ---------------------------------
    for (const attempt of ['/portal/../etc/passwd', '/portal/pkg-web/../../Cargo.toml']) {
      const response = await get(attempt);
      check(response.status === 404, `traversal ${attempt} is refused`, `status ${response.status}`);
    }

    // ---- 4. the downloads -------------------------------------------------
    const client = await get('/download/wsnet');
    check(client.status === 200, 'the client download is served', `status ${client.status}`);
    check(client.body.length > 1_000_000, 'the client download is a real binary', `${client.body.length} bytes`);
    check(
      /attachment; filename="wsnet-/.test(client.headers['content-disposition'] ?? ''),
      'the client download carries a filename',
      client.headers['content-disposition'],
    );
    // PE (Windows) or ELF: this must be the executable, not a page.
    check(
      client.body.subarray(0, 2).toString('latin1') === 'MZ' ||
        client.body.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])),
      'the client download is an executable image',
    );

    const extension = await get('/download/extension.zip');
    check(extension.status === 200, 'the extension archive is served', `status ${extension.status}`);
    check(extension.body.subarray(0, 4).equals(Buffer.from('PK\x03\x04', 'latin1')), 'the archive is a ZIP');
    const archive = extension.body.toString('latin1');
    // `popup.html`/`popup.js` are the origin-grant UI: if they are missing from
    // the archive, an installed arm can never be trusted on a non-loopback Hub
    // and the portal reports "no extension" forever.
    //
    // The offscreen set is the background session (§10.8). It is generated by
    // scripts/build-wasm.sh, so it is exactly the kind of file that can go
    // missing without anyone noticing until a user downloads the zip and finds
    // a button that cannot work.
    for (const name of [
      'manifest.json',
      'background.js',
      'content.js',
      'popup.html',
      'popup.js',
      'offscreen.html',
      'offscreen.js',
      'arm-bridge.js',
      'pkg/wsnet_web.js',
      'pkg/wsnet_web_bg.wasm',
      'shared/session-link.js',
      'shared/exit-service.js',
    ]) {
      check(archive.includes(name), `the archive contains ${name}`);
    }

    // ---- 4b. a build published from disk (`server.downloads`) --------------
    //
    // This is the one download that is NOT the Hub's own image, so it exercises
    // the streaming path instead of `Bytes::from_static`. The fixture names the
    // config file itself, so the expected bytes are already in hand.
    const published = await get('/download/fixture.toml');
    const expected = fs.readFileSync(CONFIG);
    check(published.status === 200, 'a published download is served', `status ${published.status}`);
    check(
      published.body.equals(expected),
      'the published download matches the file on disk',
      `${published.body.length} vs ${expected.length} bytes`,
    );
    check(
      (published.headers['content-disposition'] ?? '').includes('filename="fixture.toml"'),
      'the published download carries its configured name',
      published.headers['content-disposition'],
    );
    check(
      (published.headers['cache-control'] ?? '') === 'no-store',
      'a published download is not cached',
      published.headers['cache-control'],
    );
    const listing = await get('/download/');
    check(
      listing.body.toString('utf8').includes('/download/fixture.toml'),
      'the listing names the published download',
    );
    // Only configured names are routable: the route exists per entry, not per
    // directory, so an unlisted file is not reachable at all.
    const unlisted = await get('/download/not-configured.toml');
    check(unlisted.status === 404, 'an unconfigured name is not served', `status ${unlisted.status}`);

    // ---- 5. the browser connects, with only the fragment as input ---------
    browser = await chromium.launch(browserOptions);
    const page = await browser.newPage();
    const errors = [];
    page.on('console', (message) => message.type() === 'error' && errors.push(message.text()));

    const url = `${ORIGIN}/portal/#node=${NODE_ID}&key=${KEY_ID}&psk=${key}`;
    await page.goto(url);
    await page.waitForFunction(
      () => /^(ready|error|closed|gate-needed)$/.test(
        document.getElementById('conn-state').dataset.state ?? '',
      ),
      null,
      { timeout: 25000 },
    );

    const state = await page.evaluate(() => document.getElementById('conn-state').dataset.state);
    const hubField = await page.evaluate(() => document.getElementById('hub-url').value);
    const log = await page.evaluate(() => document.getElementById('driver-log').textContent);

    console.log('state      :', state);
    console.log('hub field  :', hubField, '(derived from the page origin)');
    console.log('log tail   :', log.trim().split('\n').slice(-4).join(' | '));

    check(state === 'ready', 'the page reached ready', state);
    check(
      hubField === `ws://127.0.0.1:${PORT}/ws`,
      'the Hub URL came from the page origin',
      hubField,
    );
    check(
      log.includes('连接参数来自 本 Hub'),
      'the log names the origin as the source',
    );
    // The fragment must not survive in the address bar: a key in a screenshot or
    // a shared link is a leaked key.
    check(!page.url().includes('psk='), 'the fragment is cleared after use');

    await page.screenshot({ path: path.join(ROOT, 'target', 'portal-from-hub.png'), fullPage: true });

    // ---- 6. it stays up ---------------------------------------------------
    await page.waitForTimeout(12000);
    const later = await page.evaluate(() => document.getElementById('conn-state').dataset.state);
    check(later === 'ready', 'the session is still ready after 12 s idle', later);

    if (errors.length) console.log('console errors:', errors.slice(0, 4));

    console.log(
      problems.length === 0
        ? 'E2E OK: the Hub served the portal, the wasm core, the client and the extension; the page connected from its own origin'
        : `E2E FAIL: ${problems.join('; ')}`,
    );
    await browser.close();
    hub.kill();
    await exited;
    process.exit(problems.length === 0 ? 0 : 1);
  } catch (error) {
    console.error('E2E FAIL:', error.message);
    await browser?.close();
    hub.kill();
    await exited;
    process.exit(1);
  }
})();
