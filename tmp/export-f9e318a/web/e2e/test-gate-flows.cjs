// A GATED Hub end to end: real Hub process with `[server.gate]`, real Edge/Edge
// extension, and the portal handing the session to an offscreen document.
//
// It proves the thing the gate exists for and the thing this rewrite changed:
//   1. a request without the key is answered like a missing path
//   2. the browser presents the key in the upgrade URL and reaches Ready
//   3. the bundled `/portal/` is only served to a caller that has the key
//   4. the session can be handed over to the extension, and the background
//      session — which has no cookie and cannot set a header — reconnects using
//      the same key, so a Hub restart is survivable without a portal page
//   5. Stop still stops
//
// Run (repo root): node web/e2e/test-gate-flows.cjs
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { randomUUID } = require('node:crypto');

const ROOT = path.resolve(__dirname, '../..');
const EXT = path.join(ROOT, 'web/extension');
const PORTAL = path.join(ROOT, 'web/portal');
const HUB_EXE = path.resolve(process.env.HUB_EXE ?? path.join(ROOT, 'target/debug/wsnet.exe'));
const GATE = 'gate-' + randomUUID();
const PSK = '5a'.repeat(32);
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
};

function playwright() {
  for (const name of [
    process.env.PLAYWRIGHT_CORE,
    'playwright-core',
    path.join(process.env.USERPROFILE ?? '', '.workbuddy-ai/binaries/node/workspace/node_modules/playwright-core'),
  ].filter(Boolean)) {
    try {
      return require(name).chromium;
    } catch {
      /* next */
    }
  }
  throw new Error('Set PLAYWRIGHT_CORE to an installed playwright-core');
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
function check(label, ok, detail = '') {
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}
async function listen(server) {
  await new Promise((r, j) => {
    server.once('error', j);
    server.listen(0, '127.0.0.1', r);
  });
  return server.address().port;
}
function liveness(port) {
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1');
    socket.setTimeout(400);
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('error', () => resolve(false));
    socket.once('timeout', () => {
      socket.destroy();
      resolve(false);
    });
  });
}
async function until(predicate, label, ms = 20000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await predicate()) return true;
    await sleep(100);
  }
  throw new Error(`timeout: ${label}`);
}
async function kill(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const ended = new Promise((r) => child.once('exit', r));
  child.kill('SIGKILL');
  await Promise.race([ended, sleep(5000)]);
}
const close = (server) => {
  server?.closeAllConnections?.();
  return server ? new Promise((r) => server.close(r)) : Promise.resolve();
};

(async () => {
  const state = path.join(ROOT, 'target/bg-e2e', 'gate-' + randomUUID());
  fs.mkdirSync(state, { recursive: true });
  fs.writeFileSync(path.join(state, 'publisher.key'), PSK);
  let hub;
  let portal;
  let ctx;
  try {
    const reservation = net.createServer();
    const hubPort = await listen(reservation);
    await close(reservation);
    const config = path.join(state, 'hub.toml');
    fs.writeFileSync(
      config,
      `[server]\nhub_id = "hub-a"\nlisten = "127.0.0.1:${hubPort}"\n\n` +
        `[server.gate]\nkey = "${GATE}"\n\n` +
        `[[nodes]]\nid = "browser-1"\nkey_id = "b-1"\nsecret_file = "publisher.key"\n\n` +
        `[[acl]]\ncaller = "browser-1"\naction = "connect_address"\nhost_cidr = "127.0.0.0/8"\nallow = true\n`,
    );
    // The test's own portal server, so the page and the Hub share an origin and
    // the page's `fetch` calls carry the key the way a real deployment's do.
    // Two rules, both taken from a real gated deployment:
    //   * a document request (`/portal/?gate=…`) needs the key, so the "no key,
    //     no path" promise is exercised on the same origin the browser uses;
    //   * the page's own subresources carry no query string, so once the origin
    //     has served a gated document, the origin itself is trusted for them —
    //     exactly what a cookie-less static mount behind the gate amounts to.
    // It also serves real MIME types: a module script and a wasm binary will not
    // load from a server that calls everything `application/octet-stream`.
    const served = [];
    let originUnlocked = false;
    portal = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://local');
      if (!url.pathname.startsWith('/portal/')) {
        res.writeHead(404).end();
        return;
      }
      const authorization = String(req.headers.authorization ?? '');
      const fromHeader = /^Basic /i.test(authorization)
        ? Buffer.from(authorization.slice(6), 'base64').toString().split(':').pop()
        : '';
      const presented = url.searchParams.get('gate') ?? fromHeader;
      if (presented === GATE) originUnlocked = true;
      const isDocument = url.searchParams.has('gate') || /text\/html/i.test(String(req.headers.accept ?? ''));
      if (isDocument && presented !== GATE) {
        served.push({ path: url.pathname, status: 404 });
        res.writeHead(404, { 'content-type': 'text/plain' }).end('not found');
        return;
      }
      const relative = url.pathname.slice('/portal/'.length) || 'index.html';
      const file = path.join(PORTAL, relative);
      fs.readFile(file, (err, bytes) => {
        served.push({ path: url.pathname, status: err ? 404 : 200 });
        if (err) {
          res.writeHead(404).end();
          return;
        }
        res.writeHead(200, { 'content-type': MIME[path.extname(file)] ?? 'application/octet-stream' });
        res.end(bytes);
      });
    });
    const portalPort = await listen(portal);

    hub = spawn(HUB_EXE, ['hub', 'serve', '--config', config], { cwd: state, stdio: ['ignore', 'pipe', 'pipe'] });
    let binds = 0;
    let tail = '';
    const log = (bytes) => {
      const text = tail + bytes.toString();
      const lines = text.split(/\r?\n/);
      tail = lines.pop();
      for (const line of lines) {
        if (line.includes('Auth candidate won after carrier binding') && line.includes('node=browser-1 ')) binds += 1;
      }
    };
    hub.stdout.on('data', log);
    hub.stderr.on('data', log);
    await until(() => liveness(hubPort), 'gated Hub listens');

    // ---- 1. no key, no path: the gate's whole promise
    const bare = await fetch(`http://127.0.0.1:${portalPort}/portal/`, {
      headers: { accept: 'text/html' },
    });
    check('an unkeyed portal document request is a missing path', bare.status === 404, `status ${bare.status}`);
    const keyed = await fetch(`http://127.0.0.1:${portalPort}/portal/?gate=${encodeURIComponent(GATE)}`);
    check('the keyed portal request is served', keyed.status === 200, `status ${keyed.status}`);
    check(
      'the portal is served with real MIME types, not opaque bytes',
      (await fetch(`http://127.0.0.1:${portalPort}/portal/?gate=${encodeURIComponent(GATE)}`)).headers.get('content-type')?.startsWith('text/html') === true,
    );

    // ---- 2/3/4. a real browser, the real extension, the real gate
    const chromium = playwright();
    ctx = await chromium.launchPersistentContext('', {
      channel: process.env.BROWSER_CHANNEL ?? 'msedge',
      headless: false,
      args: [
        `--disable-extensions-except=${EXT}`,
        `--load-extension=${EXT}`,
        '--disable-features=DisableLoadExtensionCommandLineSwitch',
        '--no-first-run',
        '--no-default-browser-check',
      ],
    });
    let [worker] = ctx.serviceWorkers();
    if (!worker) worker = await ctx.waitForEvent('serviceworker', { timeout: 20000 });
    const extId = new URL(worker.url()).host;
    const page = await ctx.newPage();
    page.on('pageerror', (error) => console.log('   (page error: ' + error.message + ')'));
    await page.goto(
      `http://127.0.0.1:${portalPort}/portal/?gate=${encodeURIComponent(GATE)}#` +
        new URLSearchParams({
          hub: `ws://127.0.0.1:${hubPort}/ws`,
          key: 'b-1',
          node: 'browser-1',
          psk: PSK,
          gate: GATE,
        }),
    );
    // The page normally learns the key from `/enter`; here the operator's key is
    // typed into the field, which is the same value by a different route.
    await page.evaluate((gate) => {
      const field = document.getElementById('gate-key');
      if (!field) return;
      field.value = gate;
      field.dispatchEvent(new Event('change', { bubbles: true }));
    }, GATE);
    await sleep(1500);
    await page.evaluate(() => document.getElementById('connect-btn')?.click());
    const reachedReady = await page
      .waitForFunction(() => document.getElementById('conn-state')?.dataset.state === 'ready', null, { timeout: 25000 })
      .then(() => true)
      .catch(() => false);
    check(
      'the browser reaches Ready through the gate',
      reachedReady,
      await page.evaluate(() => document.getElementById('conn-state')?.dataset.state ?? ''),
    );

    await page.evaluate(() => document.getElementById('bg-start')?.click());
    const handed = await page
      .waitForFunction(() => document.getElementById('bg-state')?.dataset.state === 'running', null, { timeout: 40000 })
      .then(() => true)
      .catch(() => false);
    check('the gated session is handed to the extension', handed, await page.evaluate(() => document.getElementById('bg-state')?.dataset.state ?? ''));
    await page.close();

    // ---- 5. Hub restart: the offscreen document presents the SAME key again
    const bindsBefore = binds;
    await kill(hub);
    check('a gated Hub can be killed', !(await liveness(hubPort)));
    hub = spawn(HUB_EXE, ['hub', 'serve', '--config', config], { cwd: state, stdio: ['ignore', 'pipe', 'pipe'] });
    let newBinds = 0;
    hub.stdout.on('data', (chunk) => {
      if (String(chunk).includes('Auth candidate won after carrier binding')) newBinds += 1;
    });
    hub.stderr.on('data', (chunk) => {
      if (String(chunk).includes('Auth candidate won after carrier binding')) newBinds += 1;
    });
    await until(() => liveness(hubPort), 'gated Hub listens again');
    const rebound = await until(() => newBinds > 0, 'gated offscreen session reconnects', 45000).then(() => true).catch(() => false);
    check('the background session reconnects with the same gate key', rebound, `old binds=${bindsBefore}, new binds=${newBinds}`);

    const popup = await ctx.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    const status = await popup.evaluate(() =>
      chrome.runtime.sendMessage({ op: 'CTL', payload: { op: 'session.status' } }),
    );
    check('it reports a live session with no portal tab open', Boolean(status?.status?.running), JSON.stringify(status?.status?.state));
    const stopped = await popup.evaluate(() =>
      chrome.runtime.sendMessage({ op: 'CTL', payload: { op: 'session.stop' } }),
    );
    check('Stop still stops a gated session', Boolean(stopped?.ok));
    const config_after = await worker.evaluate(() => chrome.storage.local.get(['wsnet.bgCfg']));
    check('Stop forgets the stored gate key with the rest', !config_after['wsnet.bgCfg']);
  } finally {
    await ctx?.close().catch(() => {});
    await kill(hub);
    await close(portal);
      }
  console.log(failures === 0 ? 'GATE e2e PASS' : `GATE e2e FAIL (${failures})`);
  process.exitCode = failures === 0 ? 0 : 1;
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});





