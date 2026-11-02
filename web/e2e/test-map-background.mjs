// End-to-end: a MAPPED service served by the BACKGROUND session.
//
//   caller-1 (Node + wasm) --Open(Service)--> Hub --> browser, offscreen doc
//                                                       map-service.js
//                                                         └ arm.js → arm-bridge
//                                                             → MV3 worker
//                                                               fetch / WebSocket
//
// `test-map-service.mjs` proves the request/response shaping, but it replaces
// the arm with Node's own `fetch`/`WebSocket`. This one keeps the real arm and
// moves the publisher out of the tab and into an offscreen document, which is
// the only way to know three things at once:
//
//   1. the MV3 worker's CORS-exempt `fetch` is enough for a mapped target
//   2. the worker's `WebSocket` is enough for a mapped upgrade (the page
//      computes the 101 itself and only borrows the socket to carry frames)
//   3. closing the tab does not take the service with it — the reason the
//      background session exists at all (§10.8)
//
// What this proves, in order:
//
//   1. a tab publishes a two-entry catalogue from the fragment (`svc=…` twice)
//   2. the catalogue moves to the extension, and the tab lets go of the node
//   3. with the tab CLOSED, a peer still gets plain HTTP served — GET, POST
//      with a body and a header, a 256-byte binary body, a target 404
//   4. a WebSocket upgrade from the closed tab's session gets a 101 whose
//      accept key the offscreen document computed, then an echoed message
//   5. one broken entry in the catalogue does not stop the working one
//   6. the popup reports what the background session is serving
//   7. stopping it really ends the service: the peer's next Open is refused
//
// Run (repo root, after `cargo build -p wsnet`):
//   NODE_PATH=$PWD/tmp/pw/node_modules node web/e2e/test-map-background.mjs
//
// The Hub is the same fixture the mapped-service test uses (`hub-map.toml`:
// two nodes and two `connect_service` grants); `HUB_URL` skips starting it.
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as core from '../portal/pkg/wsnet_web.js';
import { SessionLink } from '../portal/session-link.js';
import { startTarget, BLOB } from './lib/exit-target.cjs';
import {
  clientFrame,
  exchange,
  parseResponse,
  requestWriter,
  startHub,
  takeFrame,
  waitFor,
} from './lib/map-wire.mjs';

// `playwright-core` is not a dependency of this repo; the browser tests are run
// with `NODE_PATH` pointing at wherever it was installed. `createRequire` keeps
// that working from an ES module, where `NODE_PATH` is otherwise ignored.
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT ?? 'playwright-core');

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.resolve(HERE, '../extension');
const PORTAL = path.resolve(HERE, '../portal');

const HUB_PORT = Number(process.env.HUB_PORT ?? 18702);
const TARGET_PORT = Number(process.env.MAP_TARGET_PORT ?? 18798);
// Every request carries the authority the target actually listens on.
const request = requestWriter(`127.0.0.1:${TARGET_PORT}`);
const PORTAL_PORT = Number(process.env.PORTAL_PORT ?? 8097);
const HUB = process.env.HUB_URL ?? `ws://127.0.0.1:${HUB_PORT}/ws`;
const PUBLISHER_PSK = '6d'.repeat(32); // web/e2e/map-1.key
const CALLER_PSK = '7e'.repeat(32); // web/e2e/caller-1.key
const NODE = 'browser-map';
const SERVICE = 'local-web';

let failures = 0;
function check(label, ok, detail) {
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---- the portal, served over http -----------------------------------------
//
// The page has to come from a real origin: the extension's trust gate and the
// wasm module's fetch of `/bootstrap.json` both need one, and `file://` is not
// one for either.
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm',
  '.json': 'application/json',
  '.png': 'image/png',
};

function servePortal() {
  const server = http.createServer((req, res) => {
    const rel = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    const file = path.join(PORTAL, rel === '/' ? 'index.html' : rel);
    if (!file.startsWith(PORTAL)) {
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

/// `#hub=…&node=…&svc=map:a:http://…&svc=map:b:http://…` — `svc` repeats, and a
/// plain object would collapse it into one comma-joined value.
function bootstrap(base, fields, specs) {
  const params = new URLSearchParams(fields);
  for (const spec of specs) params.append('svc', spec);
  return `${base}/#${params.toString()}`;
}

// ---- the run ---------------------------------------------------------------

const hub = await startHub(HUB_PORT);
const target = await startTarget(TARGET_PORT);
const portal = await servePortal();
const targetBase = `http://127.0.0.1:${TARGET_PORT}`;
console.log(`hub ${HUB} · target 127.0.0.1:${TARGET_PORT} · portal :${PORTAL_PORT}`);

// Headless by default: an offscreen document, a service worker and an extension
// do not need a window, and a headful Edge cannot start in a session without a
// desktop (it exits immediately, which reads as "browser has been closed").
// `HEADFUL=1` brings the window back when a person wants to watch it.
const ctx = await chromium.launchPersistentContext('', {
  channel: 'msedge',
  headless: process.env.HEADFUL !== '1',
  args: [
    `--disable-extensions-except=${EXT}`,
    `--load-extension=${EXT}`,
    '--disable-features=DisableLoadExtensionCommandLineSwitch',
    '--no-first-run',
    '--no-default-browser-check',
    '--no-proxy-server',
  ],
});

/// Console errors and failed requests, minus the absences this harness creates
/// on purpose: it serves the static portal directory rather than `wsnet portal`,
/// so `/bootstrap.json` is missing (the page falls back to the fragment) and no
/// favicon exists; `/api/peers` is only registered when the Hub has a gate, and
/// this fixture has none. Anything else is a real failure, and dropping these
/// three keeps the assertion worth reading.
const EXPECTED_MISSES = new Set(['/bootstrap.json', '/favicon.ico', '/api/peers']);
const errors = [];
const open = async (url, tag) => {
  const page = await ctx.newPage();
  page.on('pageerror', (e) => errors.push(`${tag}: ${e.message}`));
  page.on('console', (m) => {
    // A resource error says "Failed to load resource" and nothing else, so the
    // URL check happens on `response` below, where the path is known.
    if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) {
      errors.push(`${tag}: ${m.text()}`);
    }
  });
  page.on('response', (r) => {
    const missed = new URL(r.url()).pathname;
    if (r.status() >= 400 && !EXPECTED_MISSES.has(missed)) {
      errors.push(`${tag}: http ${r.status()} ${missed}`);
    }
  });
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

// ---- 1. a two-entry catalogue, published from the fragment
const pageA = await open(
  bootstrap(
    `http://127.0.0.1:${PORTAL_PORT}`,
    { hub: HUB, key: 'm-1', node: NODE, psk: PUBLISHER_PSK },
    [`map:${SERVICE}:${targetBase}`, 'map:dead-web:http://127.0.0.1:1'],
  ),
  'A',
);
const readyA = await waitState(pageA, 'conn-state', /ready/);
check('the tab publishes the catalogue and connects', readyA, await text(pageA, 'conn-state'));
const served = await text(pageA, 'exit-state');
// The names are data; the sentence around them is copy. Assert the token and
// the two names, so a rewording of the status line cannot break this.
check(
  'both entries are registered',
  (await stateToken(pageA, 'exit-state')) === 'serving' &&
    served.includes(SERVICE) &&
    served.includes('dead-web'),
  served,
);

await waitState(pageA, 'arm-state', /paired/, 10000);
check(
  'the arm is paired on loopback',
  (await stateToken(pageA, 'arm-state')) === 'paired',
  await text(pageA, 'arm-state'),
);

// ---- 2. hand it to the extension
await pageA.evaluate(() => document.getElementById('bg-start').click());
const bgRunning = await waitState(pageA, 'bg-state', /running/, 40000);
const bgLine = await text(pageA, 'bg-state');
check('the session starts in the extension', bgRunning, bgLine);
check(
  'it reports the catalogue it holds, with kinds',
  bgLine.includes(SERVICE) && bgLine.includes('映射'),
  bgLine,
);
check(
  'the tab lets go of the node',
  (await stateToken(pageA, 'conn-state')) === 'background',
  await text(pageA, 'conn-state'),
);

// ---- 3. close the tab — the mapped service must not care
await pageA.close();
await sleep(1500);
console.log('   (portal tab closed)');

// ---- 4. a peer, from Node, reaches the mapped target through that session
const caller = new SessionLink({
  core,
  hubUrl: HUB,
  pskHex: CALLER_PSK,
  keyId: 'c-1',
  nodeId: 'caller-1',
  onLog: (line) => console.log(`  [call] ${line}`),
  onState: (state) => console.log(`  [call] ${state}`),
});
await caller.connect();
console.log('  [call] ready');

{
  const response = parseResponse(
    await exchange(caller, NODE, SERVICE, request('GET', '/')),
  );
  check('GET / -> 200 with the tab closed', response.status === 200, `status ${response.status}`);
  check(
    'the body came from the mapped target, through the worker',
    response.body.toString('utf8').includes('<title>arm harness</title>'),
    `${response.body.length} bytes`,
  );
  check(
    'content-length matches the body',
    Number(response.headers['content-length']) === response.body.length,
    `${response.headers['content-length']} vs ${response.body.length}`,
  );
}

{
  const body = JSON.stringify({ after: 'tab closed' });
  const response = parseResponse(
    await exchange(
      caller,
      NODE,
      SERVICE,
      request('POST', '/echo', {
        headers: { 'Content-Type': 'application/json', 'X-Arm-Test': 'map-bg' },
        body,
      }),
    ),
  );
  const echoed = JSON.parse(response.body.toString('utf8'));
  check('POST /echo -> 200', response.status === 200, `status ${response.status}`);
  check('the method survived', echoed.method === 'POST', echoed.method);
  check('the body survived', echoed.body === body, `${echoed.bytes} bytes`);
  check('a custom header survived', echoed.custom === 'map-bg', String(echoed.custom));
}

{
  const response = parseResponse(
    await exchange(caller, NODE, SERVICE, request('GET', '/blob')),
  );
  check(
    'a 256-byte binary body comes back whole',
    response.body.length === BLOB.length && response.body.equals(BLOB),
    `${response.body.length} bytes`,
  );
}

{
  const response = parseResponse(
    await exchange(caller, NODE, SERVICE, request('GET', '/missing')),
  );
  check('a target 404 is passed through', response.status === 404, `status ${response.status}`);
}

// ---- 5. WebSocket: the 101 is computed in the offscreen document, the worker
//         only carries the socket
{
  const key = Buffer.from('map-background-ws').toString('base64');
  const expected = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');

  let received = Buffer.alloc(0);
  const stream = caller.openService(NODE, SERVICE, (chunk) => {
    received = Buffer.concat([received, Buffer.from(chunk)]);
  });
  const done = stream.done.catch(() => null);
  await stream.opened;

  const handshake = Buffer.from(
    `GET /ws HTTP/1.1\r\nHost: 127.0.0.1:${TARGET_PORT}\r\n` +
      'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
      `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    'latin1',
  );
  let offset = 0;
  while (offset < handshake.length) {
    const accepted = stream.send(handshake.subarray(offset));
    if (accepted > 0) offset += accepted;
    else await sleep(10);
  }

  const headEnd = await waitFor(() => {
    const at = received.indexOf('\r\n\r\n');
    return at >= 0 ? at : null;
  }, '101 response head');
  const head = received.subarray(0, headEnd).toString('latin1');
  received = received.subarray(headEnd + 4);

  check('the upgrade is answered 101', /^HTTP\/1\.1 101 /.test(head), head.split('\r\n')[0]);
  check(
    'the accept key was computed, not copied from the caller',
    head.toLowerCase().includes(`sec-websocket-accept: ${expected.toLowerCase()}`),
    expected,
  );

  const echo = 'hello-over-a-closed-tab';
  stream.send(clientFrame(0x1, Buffer.from(echo, 'utf8')));
  const frame = await waitFor(() => takeFrame(received), 'echoed frame');
  check('the target echoes through the worker socket', frame.payload.toString('utf8') === echo);
  check(
    'it arrives as binary (the arm loses the text/binary bit)',
    frame.opcode === 0x2,
    `opcode ${frame.opcode}`,
  );
  stream.fin();
  await done;
}

// ---- 6. one broken entry does not take the working one down
{
  let status = 0;
  try {
    const stream = caller.openService(NODE, 'dead-web');
    const done = stream.done;
    await stream.opened;
    stream.send(request('GET', '/'));
    stream.fin();
    status = parseResponse(await done).status;
  } catch (error) {
    status = -1;
    console.log(`  [dead] ${error.message}`);
  }
  check('an unreachable target is a 502, not a hang', status === 502, `status ${status}`);
}

// ---- 7. the popup reports the background session, and can stop it
const sw = await ctx
  .waitForEvent('serviceworker', { timeout: 4000 })
  .catch(() => ctx.serviceWorkers().find((w) => w.url().startsWith('chrome-extension://')));
const extId = new URL(sw.url()).host;
console.log('extension id:', extId);
const popup = await open(`chrome-extension://${extId}/popup.html`, 'popup');
const popupRunning = await waitState(popup, 'bg-state', /running/, 8000);
check('the popup reports the background session', popupRunning, await text(popup, 'bg-state'));
const popupDetail = await text(popup, 'bg-detail');
check(
  'it says which mapped service is being served',
  popupDetail.includes(SERVICE) && popupDetail.includes('映射'),
  popupDetail,
);

// ---- 8. stopping the session really ends the service
await popup.evaluate(() => document.getElementById('bg-stop').click());
const stopped = await waitState(popup, 'bg-state', /none/, 12000);
check('the popup stops the session', stopped, await text(popup, 'bg-state'));

// The Hub drops the node with its session, so the next Open is refused. Polled
// because the peer may race the Hub's own bookkeeping by a few hundred ms.
let refused = false;
for (const deadline = Date.now() + 12000; Date.now() < deadline && !refused; ) {
  const stream = caller.openService(NODE, SERVICE);
  // Both promises reject on a refusal; an unobserved `done` would be an
  // unhandled rejection that kills the run before the summary.
  const done = stream.done.catch(() => null);
  let opened = false;
  try {
    await stream.opened;
    opened = true;
  } catch {
    refused = true;
  }
  if (opened) {
    try {
      stream.fin();
    } catch {
      /* already gone */
    }
    await sleep(400);
  }
  await done;
}
check('after the stop the service is gone, not half-alive', refused);

check(
  'no page errors and no unexpected 4xx along the way',
  errors.length === 0,
  errors.slice(0, 3).join(' | '),
);
caller.close();
await ctx.close();
portal.close();
target.close();
hub?.kill();

console.log(
  failures === 0
    ? 'E2E OK: mapped service served from the background session after the tab closed'
    : `E2E FAIL: ${failures} check(s)`,
);
process.exit(failures === 0 ? 0 : 1);
