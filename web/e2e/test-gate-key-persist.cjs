// The gate credential must survive a reload, without going through `/enter` again.
//
// `/enter` proves the caller holds the deployment key and hands over a **ticket**
// it minted for the visit (R1-d) in the fragment (`/portal/#gate=<expiry>.<sid>.<tag>`).
// The page reads the fragment and clears it immediately, so the fragment is a
// one-shot: unless that value is written to `localStorage` at that moment, the
// next reload has nothing to fill in and the operator is sent back to `/enter`.
//
// Two defects made that happen, and this test pins both:
//   1. arriving with only a gate credential (no PSK yet) never persisted it,
//      because the save was guarded on a complete node configuration;
//   2. a successful connect wrote the whole record from the form fields, which
//      do not include the key — so the first successful connection erased the
//      copy that did exist.
//
// R1-d adds a third thing to pin: the value in the fragment is a fresh ticket,
// *not* the raw deployment key, and two entries never hand out the same one.
//
// The reload then has to do more than show the value: it has to use it. The page
// reconnects from `localStorage` alone, so reaching Ready again is the proof.
//
// Run (repo root): node web/e2e/test-gate-key-persist.cjs
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createHmac, randomUUID } = require('node:crypto');

const ROOT = path.resolve(__dirname, '../..');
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

/// `GET /enter` with the deployment key as the Basic password, and what it
/// handed over. This is the real hop the page used to be spared: the fragment
/// this test feeds the portal comes from the Hub's own 303, not from the test.
function enter(port, credential, requestPath = '/enter') {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1', port, path: requestPath, method: 'GET',
        headers: credential === undefined ? {} : {
          authorization: 'Basic ' + Buffer.from(':' + credential).toString('base64'),
        },
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => resolve({ status: res.statusCode, location: res.headers.location ?? '' }));
      },
    );
    req.on('error', reject);
    req.setTimeout(5000, () => req.destroy(new Error('/enter probe timed out')));
    req.end();
  });
}

/// The `gate=` value of a 303 Location, or null.
function fragmentGate(location) {
  const index = location.indexOf('#gate=');
  return index === -1 ? null : decodeURIComponent(location.slice(index + '#gate='.length));
}

/// A deliberately expired ticket, for proving the Hub refuses it.
///
/// This re-implements the ticket's HMAC *in the test only* so it can mint a
/// value the Hub could never have issued at a valid time. The production shape
/// lives in exactly one place: `wsnet-crypto/src/gate_token.rs`.
function expiredTicket(gateKey) {
  const expiry = Math.floor(Date.now() / 1000) - 3600;
  const sid = randomUUID().replaceAll('-', '');
  const tag = createHmac('sha256', gateKey)
    .update(`wsnet-enter-ticket-v1|${expiry}|${sid}`)
    .digest('hex');
  return `${expiry}.${sid}.${tag}`;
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
  const state = path.join(ROOT, 'target/bg-e2e', 'gatekey-' + randomUUID());
  fs.mkdirSync(state, { recursive: true });
  fs.writeFileSync(path.join(state, 'publisher.key'), PSK);
  let hub;
  let portal;
  let browser;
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

    // The portal is served from disk, and `/ws` is proxied to the Hub, so the
    // page and the session share one origin the way they do in a deployment.
    // That matters for the reload: `sameOriginConfig()` treats the origin as the
    // authority on where the Hub is, so without the proxy a reload would point
    // the socket at the static server and fail for a reason that is not the one
    // under test.
    portal = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://local');
      if (!url.pathname.startsWith('/portal/')) {
        res.writeHead(404).end();
        return;
      }
      const relative = url.pathname.slice('/portal/'.length) || 'index.html';
      const file = path.join(PORTAL, relative);
      fs.readFile(file, (err, bytes) => {
        if (err) {
          res.writeHead(404).end();
          return;
        }
        res.writeHead(200, { 'content-type': MIME[path.extname(file)] ?? 'application/octet-stream' });
        res.end(bytes);
      });
    });
    portal.on('upgrade', (req, socket, head) => {
      const upstream = net.connect(hubPort, '127.0.0.1', () => {
        const lines = [`${req.method} ${req.url} HTTP/1.1`];
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
        }
        upstream.write(lines.join('\r\n') + '\r\n\r\n');
        if (head?.length) upstream.write(head);
        upstream.pipe(socket);
        socket.pipe(upstream);
      });
      upstream.on('error', () => socket.destroy());
      socket.on('error', () => upstream.destroy());
    });
    const portalPort = await listen(portal);

    hub = spawn(HUB_EXE, ['hub', 'serve', '--config', config], { cwd: state, stdio: ['ignore', 'pipe', 'pipe'] });
    await until(() => liveness(hubPort), 'gated Hub listens');

    const chromium = playwright();
    browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? 'msedge', headless: true });
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));

    // Two real `/enter` round trips: the Hub mints the credential the page will
    // hold, fresh each time. The portal below opens with the second one —
    // exactly what a 303 delivers, gate value included.
    const entries = [];
    for (let i = 0; i < 2; i += 1) {
      const response = await enter(hubPort, GATE);
      const gate = fragmentGate(response.location);
      entries.push(gate);
      check(
        `entry ${i + 1} of /enter is a 303 with a ticket, not the raw key`,
        response.status === 303 && gate !== null && gate !== GATE &&
          !response.location.includes(GATE),
        `status=${response.status} gate=${gate ? gate.slice(0, 12) + '…' : 'none'}`,
      );
    }
    check(
      'two entries never mint the same ticket',
      entries[0] !== null && entries[0] !== entries[1],
      entries.map((value) => (value ? value.slice(0, 12) + '…' : 'none')).join(' / '),
    );
    // An expired ticket must get the same failure appearance as nothing at all.
    const stale = await enter(hubPort, expiredTicket(GATE), '/portal/');
    check(
      'an expired ticket gets the failure appearance',
      stale.status === 404,
      `status=${stale.status}`,
    );

    const GATE_CREDENTIAL = entries[1] ?? '';
    await page.goto(
      `http://127.0.0.1:${portalPort}/portal/#` +
        new URLSearchParams({
          hub: `ws://127.0.0.1:${hubPort}/ws`,
          key: 'b-1',
          node: 'browser-1',
          psk: PSK,
          gate: GATE_CREDENTIAL,
        }),
    );
    const firstReady = await page
      .waitForFunction(() => document.getElementById('conn-state')?.dataset.state === 'ready', null, { timeout: 25000 })
      .then(() => true)
      .catch(() => false);
    check(
      'the fragment connects the page',
      firstReady,
      await page.evaluate(() => document.getElementById('conn-state')?.dataset.state ?? ''),
    );
    check(
      'the fragment is cleared from the address bar',
      !(await page.evaluate(() => location.hash)),
      await page.evaluate(() => location.href),
    );

    // Defect 2: the successful connect used to rewrite this record without the
    // credential, so the copy the fragment left behind was gone by the time
    // anyone reloaded. R1-d: the stored value must be the ticket, never GATE.
    const stored = await page.evaluate(() => JSON.parse(localStorage.getItem('wsnet-conn') || 'null'));
    check(
      'a successful connect keeps the gate credential in storage',
      stored?.gateKey === GATE_CREDENTIAL && GATE_CREDENTIAL !== GATE,
      JSON.stringify({ ...(stored || {}), psk: stored?.psk ? '<set>' : '<empty>' }),
    );

    await page.reload();
    // The fill happens inside `loadCore()`, which awaits the wasm import, so it
    // lands a moment after the load event — wait for it rather than reading once.
    const refilled = await page
      .waitForFunction(
        (gate) => document.getElementById('gate-key')?.value === gate,
        GATE_CREDENTIAL,
        { timeout: 8000 },
      )
      .then(() => true)
      .catch(() => false);
    check(
      'a reload refills the gate key',
      refilled,
      refilled ? 'filled' : 'still empty after 8s',
    );
    const readyAgain = await page
      .waitForFunction(() => document.getElementById('conn-state')?.dataset.state === 'ready', null, { timeout: 25000 })
      .then(() => true)
      .catch(() => false);
    check(
      'a reload reconnects with the stored key',
      readyAgain,
      await page.evaluate(() => document.getElementById('conn-state')?.dataset.state ?? ''),
    );
    check('no page errors', errors.length === 0, errors.slice(0, 3).join(' | '));
  } finally {
    await browser?.close().catch(() => {});
    await kill(hub);
    await close(portal);
  }
  console.log(failures === 0 ? 'GATE KEY PERSIST e2e PASS' : `GATE KEY PERSIST e2e FAIL (${failures})`);
  process.exitCode = failures === 0 ? 0 : 1;
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
