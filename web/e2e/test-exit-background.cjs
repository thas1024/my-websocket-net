// End-to-end: the BACKGROUND SESSION (offscreen document).
//
// The wasm core, the Hub WebSocket and the exit service used to live in the
// portal tab, so closing the tab ended the session. They can now be handed to
// the extension, where an offscreen document keeps them alive with no UI, and
// the tab goes back to being a launcher and a status view.
//
// What this proves, in order:
//
//   1. a running session can be handed over from the tab to the extension
//   2. the tab lets go of the node (one node is one session)
//   3. after the tab is CLOSED, a peer still reaches the target through it —
//      a POST with a body, i.e. the exit arm is really dialling from the
//      offscreen document, not replaying something cached
//   4. the extension popup reports the session, and can stop it
//   5. reopening the portal does NOT open a second session for the same node
//   6. "Take over in this tab" moves it back
//
// Run:
//   HUB_URL=wss://wsnet.thas.cc:8443/ws PSK_A=<browser-1> PSK_B=<b-2> \
//   NODE_PATH=<playwright-core> node web/e2e/test-exit-background.cjs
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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
      '--no-proxy-server',
    ],
  });

  const errors = [];
  const open = async (url, tag) => {
    const page = await ctx.newPage();
    page.on('console', (m) => m.type() === 'error' && errors.push(`${tag}: ${m.text()}`));
    await page.goto(url);
    return page;
  };

  const text = (page, id) => page.evaluate((i) => document.getElementById(i).textContent, id);
  // The pages are Chinese; `data-state` carries a stable English token, so the
  // assertions match the token and never the wording.
  const stateToken = (page, id) =>
    page.evaluate((i) => document.getElementById(i).dataset.state ?? '', id);
  const waitState = (page, id, re, timeout = 25000) =>
    page
      .waitForFunction(
        ({ i, src }) => new RegExp(src).test(document.getElementById(i).dataset.state ?? ''),
        { i: id, src: re.source },
        { timeout },
      )
      .then(() => true)
      .catch(() => false);

  // ---- 1. an exit node, connected in the tab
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
  const readyA = await waitState(pageA, 'conn-state', /ready/);
  check('the exit node connects in the tab', readyA, await text(pageA, 'conn-state'));
  await waitState(pageA, 'arm-state', /paired/, 10000);
  const armA = await text(pageA, 'arm-state');
  check('the arm is paired on loopback', (await stateToken(pageA, 'arm-state')) === 'paired', armA);

  // ---- 2. hand the session to the extension
  await pageA.evaluate(() => document.getElementById('bg-start').click());
  const bgRunning = await waitState(pageA, 'bg-state', /running/, 40000);
  const bgLine = await text(pageA, 'bg-state');
  check('the session starts in the extension', bgRunning, bgLine);
  check('it reports the node it holds', bgLine.includes('browser-1'), bgLine);
  const handedOver = await text(pageA, 'conn-state');
  check(
    'the tab lets go of the node',
    (await stateToken(pageA, 'conn-state')) === 'background',
    handedOver,
  );

  // ---- 3. close the tab — the session must not care
  await pageA.close();
  await sleep(1500);
  console.log('   (portal tab closed)');

  // ---- 4. a peer still reaches the target through the closed tab's session
  const pageB = await open(
    link(`http://localhost:${PORTAL_PORT}`, { hub: HUB, key: 'k-2', node: 'b-2', psk: PSK_B }),
    'B',
  );
  const readyB = await waitState(pageB, 'conn-state', /ready/);
  check('a peer connects', readyB, await text(pageB, 'conn-state'));

  const ask = async ({ url, method, body }) => {
    await pageB.evaluate(
      ({ url, method, body }) => {
        document.getElementById('exit-node').value = 'browser-1';
        document.getElementById('exit-service-name').value = 'web-exit';
        document.getElementById('exit-url').value = url;
        document.getElementById('exit-method').value = method;
        document.getElementById('exit-body').value = body;
        document.getElementById('fetch-btn').click();
      },
      { url, method, body },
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
    return text(pageB, 'result');
  };

  const payload = JSON.stringify({ after: 'tab closed' });
  const posted = await ask({ url: `${targetBase}/echo`, method: 'POST', body: payload });
  check(
    'a POST reaches the target after the tab was closed',
    posted.includes('状态 200'),
    posted.slice(0, 120),
  );
  check(
    'the body arrives byte-identical',
    posted.includes('"body":"{\\"after\\":\\"tab closed\\"}"'),
    posted.slice(0, 300),
  );
  check('the method arrives too', posted.includes('"method":"POST"'), posted.slice(0, 200));

  const blob = await ask({ url: `${targetBase}/blob`, method: 'GET', body: '' });
  check('binary still comes back whole', blob.includes('256 字节'), blob.slice(0, 120));

  // ---- 5. the extension popup reports it, and can stop it
  const sw = await ctx
    .waitForEvent('serviceworker', { timeout: 4000 })
    .catch(() => ctx.serviceWorkers().find((w) => w.url().startsWith('chrome-extension://')));
  const extId = new URL(sw.url()).host;
  console.log('extension id:', extId);
  const popup = await open(`chrome-extension://${extId}/popup.html`, 'popup');
  const popupRunning = await waitState(popup, 'bg-state', /running/, 8000);
  check('the popup reports the background session', popupRunning, await text(popup, 'bg-state'));
  const popupDetail = await text(popup, 'bg-detail');
  check('it says what the session is serving', /serving|web-exit/.test(popupDetail), popupDetail);
  const stopShown = await popup.evaluate(() => !document.getElementById('bg-stop').hidden);
  check('the popup offers a stop button', stopShown);

  // ---- 6. reopening the portal must not open a second session for the node
  const pageA2 = await open(
    link(`http://127.0.0.1:${PORTAL_PORT}`, {
      hub: HUB,
      key: 'b-1',
      node: 'browser-1',
      psk: PSK_A,
      exit: 'web-exit',
    }),
    'A2',
  );
  const adopted = await waitState(pageA2, 'bg-state', /running/, 25000);
  check('a reopened portal sees the background session', adopted, await text(pageA2, 'bg-state'));
  const stateA2 = await text(pageA2, 'conn-state');
  check(
    'the reopened portal does not connect a second session',
    (await stateToken(pageA2, 'conn-state')) !== 'ready',
    stateA2,
  );
  check(
    'and it says where the session went',
    (await stateToken(pageA2, 'conn-state')) === 'background',
    stateA2,
  );

  // The proxy panel is honest about it rather than failing obscurely.
  await pageA2.evaluate(() => document.getElementById('fetch-btn').click());
  const refused = await text(pageA2, 'result');
  check('this tab cannot proxy while the session is elsewhere', /正在扩展里运行/.test(refused), refused);

  // ---- 7. the autostart preference is stored by the extension, not the page
  await pageA2.evaluate(() => {
    const box = document.getElementById('bg-autostart');
    box.checked = true;
    box.dispatchEvent(new Event('change'));
  });
  await sleep(600);
  await pageA2.reload();
  const adopted2 = await waitState(pageA2, 'bg-state', /running/, 25000);
  const autoOn = await pageA2.evaluate(() => document.getElementById('bg-autostart').checked);
  check('“restart with the browser” survives a reload', adopted2 && autoOn, `checked=${autoOn}`);

  // ---- 8. take it back into the tab
  await pageA2.evaluate(() => document.getElementById('bg-takeover').click());
  const readyA2 = await waitState(pageA2, 'conn-state', /ready/, 25000);
  check('“take over in this tab” moves the session back', readyA2, await text(pageA2, 'conn-state'));
  const bgAfter = await text(pageA2, 'bg-state');
  check('the background session is gone', (await stateToken(pageA2, 'bg-state')) === 'none', bgAfter);

  const again = await ask({ url: `${targetBase}/echo`, method: 'GET', body: '' });
  check('the target is still reachable after the move back', again.includes('状态 200'), again.slice(0, 120));

  await pageA2.screenshot({ path: 'web/portal/exit-background.png', fullPage: true });
  await popup.screenshot({ path: 'web/portal/exit-background-popup.png', fullPage: true });

  if (errors.length) console.log('console errors:', errors.slice(0, 5));
  await ctx.close();
  portal.close();
  target.close();
  console.log(
    failures === 0
      ? 'E2E OK: background session (handover, survives tab close, take back)'
      : `E2E FAIL: ${failures} check(s)`,
  );
  process.exit(failures === 0 ? 0 : 1);
})();
