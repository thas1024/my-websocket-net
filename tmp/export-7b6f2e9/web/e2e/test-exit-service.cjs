// End-to-end: the SERVICE STREAM between two portals (B -> Hub -> A -> target).
//
// This is the layer `test-arm-protocol.cjs` does not cover: the request line
// `{"method":…,"url":…,"body_len":…}` a calling portal writes, and the
// `{"status":…}\n` + raw bytes a serving portal answers with. Both were
// rewritten to carry a method, a body and binary-safe payloads, so both need a
// real Hub, two real wasm clients and the real extension.
//
//   page B (b-2) --Open(Service{browser-1/web-exit})--> Hub --> page A (browser-1)
//   A: arm DIAL (CORS-exempt fetch) --> target --> back the same way
//
// Run:
//   HUB_URL=wss://wsnet.thas.cc:8443/ws PSK_A=<browser-1> PSK_B=<b-2> \
//   NODE_PATH=<playwright-core> node web/e2e/test-exit-service.cjs
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { startTarget } = require('./lib/exit-target.cjs');

const EXT = path.resolve(__dirname, '../extension');
const ROOT = path.resolve(__dirname, '../portal');
const PORTAL_PORT = Number(process.env.PORTAL_PORT ?? 8080);
const TARGET_PORT = Number(process.env.TARGET_PORT ?? 8099);
const HUB = process.env.HUB_URL ?? 'wss://wsnet.thas.cc:8443/ws';
const PSK_A = process.env.PSK_A;
const PSK_B = process.env.PSK_B;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json',
  '.png': 'image/png',
};

let failures = 0;
function check(label, ok, detail) {
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}

function servePortal() {
  const server = http.createServer((req, res) => {
    const rel = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    const file = path.join(ROOT, rel === '/' ? 'index.html' : rel);
    if (!file.startsWith(ROOT)) {
      res.writeHead(403).end();
      return;
    }
    fs.readFile(file, (err, body) => {
      if (err) {
        res.writeHead(404).end();
        return;
      }
      res.writeHead(200, {
        'content-type': MIME[path.extname(file)] ?? 'application/octet-stream',
      });
      res.end(body);
    });
  });
  return new Promise((resolve) => server.listen(PORTAL_PORT, '0.0.0.0', () => resolve(server)));
}

const link = (base, cfg) => `${base}/#${new URLSearchParams(cfg).toString()}`;

(async () => {
  if (!PSK_A || !PSK_B) {
    console.error('need PSK_A (exit node browser-1) and PSK_B (caller b-2)');
    process.exit(2);
  }
  const portal = await servePortal();
  const target = await startTarget(TARGET_PORT);
  const targetBase = `http://127.0.0.1:${TARGET_PORT}`;
  console.log(`portal :${PORTAL_PORT} · target :${TARGET_PORT} · hub ${HUB}`);

  const ctx = await chromium.launchPersistentContext('', {
    channel: 'msedge',
    headless: false,
    args: [
      `--disable-extensions-except=${EXT}`,
      `--load-extension=${EXT}`,
      '--disable-features=DisableLoadExtensionCommandLineSwitch',
      '--no-first-run',
      '--no-default-browser-check',
      // The target is loopback; the system proxy must not swallow it.
      '--no-proxy-server',
    ],
  });

  const errors = [];
  const open = async (url, tag) => {
    const page = await ctx.newPage();
    page.on('console', (m) => m.type() === 'error' && errors.push(`${tag}: ${m.text()}`));
    await page.goto(url);
    await page
      .waitForFunction(
        () => document.getElementById('conn-state').dataset.state === 'ready',
        null,
        { timeout: 25000 },
      )
      .catch(() => {});
    return page;
  };

  // ---- A: the exit node. Loopback origin, so the arm pairs without a click.
  const pageA = await open(
    link(`http://127.0.0.1:${PORTAL_PORT}`, {
      hub: HUB,
      key: 'b-1',
      node: 'browser-1',
      psk: PSK_A,
      exit: 'web-exit',
    }),
    'A',
  );
  const stateA = await pageA.evaluate(() => document.getElementById('conn-state').dataset.state);
  check('exit node reaches ready', stateA === 'ready', stateA);
  await pageA
    .waitForFunction(
      () => document.getElementById('arm-state').dataset.state === 'paired',
      null,
      { timeout: 10000 },
    )
    .catch(() => {});
  const armA = await pageA.evaluate(() => document.getElementById('arm-state').dataset.state);
  check('exit arm is paired on loopback', armA === 'paired', armA);

  // ---- B: the caller, on a different origin (separate localStorage).
  const pageB = await open(
    link(`http://localhost:${PORTAL_PORT}`, { hub: HUB, key: 'k-2', node: 'b-2', psk: PSK_B }),
    'B',
  );
  const stateB = await pageB.evaluate(() => document.getElementById('conn-state').dataset.state);
  check('caller reaches ready', stateB === 'ready', stateB);

  const ask = async ({ url, method, body }) => {
    await pageB.evaluate(
      ({ node, service, url, method, body }) => {
        document.getElementById('exit-node').value = node;
        document.getElementById('exit-service-name').value = service;
        document.getElementById('exit-url').value = url;
        document.getElementById('exit-method').value = method;
        document.getElementById('exit-body').value = body;
        document.getElementById('fetch-btn').click();
      },
      { node: 'browser-1', service: 'web-exit', url, method, body },
    );
    await pageB
      .waitForFunction(
        () => {
          const t = document.getElementById('result').textContent;
          return /状态 \d+/.test(t) || /出错|被拒绝/.test(t);
        },
        null,
        { timeout: 30000 },
      )
      .catch(() => {});
    const result = await pageB.evaluate(() => document.getElementById('result').textContent);
    if (!/状态 \d+/.test(result)) {
      // A failed request is diagnosed from A's side, not B's: the exit node
      // logs every inbound stream and every arm call.
      const exitState = await pageA.evaluate(() => document.getElementById('exit-state').textContent);
      const logA = await pageA.evaluate(() => document.getElementById('driver-log').textContent);
      console.log('   A exit :', exitState);
      console.log('   A log  :', logA.split('\n').slice(-8).join(' | '));
    }
    return result;
  };

  // ---- 1. POST with a body, through the service stream
  const payload = JSON.stringify({ from: 'b-2', body: true });
  const posted = await ask({ url: `${targetBase}/echo`, method: 'POST', body: payload });
  check('a POST survives the service stream', posted.includes('状态 200'), posted.slice(0, 120));
  check('the body arrives byte-identical', posted.includes('"body":"{\\"from\\":\\"b-2\\",\\"body\\":true}"'), posted.slice(0, 300));
  check('the method reaches the target', posted.includes('"method":"POST"'), posted.slice(0, 200));

  // ---- 2. binary body, byte count intact
  const blob = await ask({ url: `${targetBase}/blob`, method: 'GET', body: '' });
  check('a 256-byte binary body arrives whole', blob.includes('256 字节'), blob.slice(0, 120));

  // ---- 3. WebSocket relay
  await pageB.evaluate((url) => {
    document.getElementById('exit-url').value = url;
    document.getElementById('fetch-btn').click();
  }, `${targetBase.replace('http', 'ws')}/ws`);
  const wsOpen = await pageB
    .waitForFunction(() => !document.getElementById('ws-panel').hidden, null, { timeout: 20000 })
    .then(() => true)
    .catch(() => false);
  check('the exit opens a WebSocket for the caller', wsOpen);

  if (wsOpen) {
    await pageB.evaluate(() => {
      document.getElementById('ws-send-text').value = 'ping-service';
      document.getElementById('ws-send-btn').click();
    });
    const echoed = await pageB
      .waitForFunction(() => document.getElementById('result').textContent.includes('ping-service'), null, {
        timeout: 15000,
      })
      .then(() => true)
      .catch(() => false);
    const result = await pageB.evaluate(() => document.getElementById('result').textContent);
    check('frames round-trip through the exit', echoed, result.slice(-120));
    await pageB.evaluate(() => document.getElementById('ws-close-btn').click());
  }

  await pageA.screenshot({ path: 'web/portal/exit-service-A.png', fullPage: true });
  await pageB.screenshot({ path: 'web/portal/exit-service-B.png', fullPage: true });

  if (errors.length) console.log('console errors:', errors.slice(0, 5));
  await ctx.close();
  portal.close();
  target.close();
  console.log(
    failures === 0
      ? 'E2E OK: service stream (POST body, binary, websocket)'
      : `E2E FAIL: ${failures} check(s)`,
  );
  process.exit(failures === 0 ? 0 : 1);
})();
