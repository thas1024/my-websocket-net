// End-to-end: the exit arm's ORIGIN TRUST gate.
//
// The portal can be served from any origin (a public Hub, a LAN address, a dev
// server), so the extension cannot enumerate portal origins in its manifest —
// it injects everywhere and the service worker refuses to dial for an origin
// the user has not trusted. This test proves all four states of that gate on a
// REAL browser:
//
//   1. loopback origin            -> "paired"                (implicitly trusted, no click)
//   2. non-loopback origin        -> data-state=untrusted   (refused, request recorded)
//   3. popup grants the origin    -> "paired"                (no reload needed)
//   4. popup revokes it           -> data-state=untrusted   (grant is revocable)
//
// It also checks the other half of the picture: the popup's "Exit arm in this
// tab" card must report the same thing (paired / not paired) — a grant is not
// the same as the arm actually being in use.
//
// trust.test resolves to the same loopback server inside this test browser.
// The extension has no implicit grant for that web origin.
//
// Run:  NODE_PATH=<playwright-core> node web/e2e/test-exit-trust.cjs
//       PORT=8081 (optional)
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { launchExtension } = require('./lib/extension-browser.cjs');

const EXT = process.env.EXT_DIR
  ? path.resolve(process.env.EXT_DIR)
  : path.resolve(__dirname, '../extension');
const ROOT = path.resolve(__dirname, '../portal');
const PORT = Number(process.env.PORT ?? 8081);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.wasm': 'application/wasm',
  '.png': 'image/png',
};

const misses = [];

function serve() {
  const server = http.createServer((req, res) => {
    const rel = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    const file = path.join(ROOT, rel === '/' ? 'index.html' : rel);
    // No traversal: the test server only ever reads inside web/portal.
    if (!file.startsWith(ROOT + path.sep)) {
      res.writeHead(403).end();
      return;
    }
    fs.readFile(file, (err, body) => {
      if (err) {
        misses.push(rel);
        res.writeHead(404).end();
        return;
      }
      res.writeHead(200, { 'content-type': MIME[path.extname(file)] ?? 'application/octet-stream' });
      res.end(body);
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(PORT, '127.0.0.1', () => {
      server.off('error', reject);
      resolve(server);
    });
  });
}

/// The arm's machine-readable state. The page is Chinese, so the token on
/// `data-state` is what the assertions read.
async function armState(page) {
  return page.evaluate(() => document.getElementById('arm-state').dataset.state ?? '');
}

async function waitState(page, expected) {
  await page.waitForFunction(
    state => document.getElementById('arm-state')?.dataset.state === state,
    expected,
    { timeout: 5000 },
  );
}

let failures = 0;
function check(label, ok, detail) {
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}

async function test(ctx, extId) {
  const localOrigin = `http://127.0.0.1:${PORT}`;
  const remoteOrigin = `http://trust.test:${PORT}`;
  console.log(`static portal: ${localOrigin} and ${remoteOrigin}`);

  const errors = [];
  const open = async (url) => {
    const page = await ctx.newPage();
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
    await page.goto(url);
    return page;
  };

  // ---- 1. loopback: implicitly trusted, and pairs on its own
  const pageLocal = await open(`${localOrigin}/`);
  await pageLocal
    .waitForFunction(() => document.getElementById('arm-state').dataset.state === 'paired', null, {
      timeout: 5000,
    })
    .catch(() => {});
  const localState = await armState(pageLocal);
  check('loopback origin pairs with no click at all', localState === 'paired', localState);

  // ---- 2. non-loopback: present but untrusted
  const pageRemote = await open(`${remoteOrigin}/`);
  await waitState(pageRemote, 'untrusted');
  const remoteState = await armState(pageRemote);
  check('non-loopback origin is refused as untrusted', remoteState === 'untrusted', remoteState);
  check(
    'refusal does not pretend the extension is missing',
    remoteState !== 'missing',
    remoteState,
  );

  // ---- 3. the popup grants it
  await pageLocal.close();
  await pageRemote.bringToFront();
  const popup = await open(`chrome-extension://${extId}/popup.html`);
  await popup.waitForFunction(() => document.getElementById('here').textContent !== '—', null, {
    timeout: 5000,
  });
  const here = await popup.evaluate(() => document.getElementById('here').textContent);
  check('popup names the requesting origin', here === remoteOrigin, here);

  const granted = await popup.evaluate((origin) => {
    const row = [...document.querySelectorAll('#pending li')].find(
      (li) => li.querySelector('.origin')?.textContent === origin,
    );
    if (!row) return false;
    row.querySelector('button').click();
    return true;
  }, remoteOrigin);
  check('the refusal was recorded as a pending request', granted);
  await popup.waitForFunction(origin => [...document.querySelectorAll('#trusted li .origin')]
    .some(s => s.textContent === origin), remoteOrigin, { timeout: 5000 });

  const trustedNow = await popup.evaluate(
    (origin) =>
      [...document.querySelectorAll('#trusted li .origin')].some((s) => s.textContent === origin),
    remoteOrigin,
  );
  check('the origin now appears under trusted sites', trustedNow);

  // ---- 3b. the live page notices without a reload
  await pageRemote
    .waitForFunction(
      () => document.getElementById('arm-state').dataset.state !== 'untrusted',
      null,
      { timeout: 5000 },
    )
    .catch(() => {});
  const afterGrant = await armState(pageRemote);
  check(
    'grant reaches the open page without a reload',
    afterGrant !== 'untrusted',
    afterGrant,
  );

  // Pairing then happens on its own: it grants nothing (§10.7), so the portal
  // asks once per load rather than making anyone click a button for it.
  await pageRemote
    .waitForFunction(() => document.getElementById('arm-state').dataset.state === 'paired', null, {
      timeout: 5000,
    })
    .catch(() => {});
  const paired = await armState(pageRemote);
  check('pairing succeeds once trusted', paired === 'paired', paired);

  // ---- 3c. the popup can see that this tab's arm is live
  await waitState(popup, 'paired');
  const armInPopup = await popup.evaluate(() => document.getElementById('arm-state').dataset.state);
  check('the popup reports this tab as paired', armInPopup === 'paired', armInPopup);

  // ---- 4. revoking takes it back
  await popup.evaluate((origin) => {
    const row = [...document.querySelectorAll('#trusted li')].find(
      (li) => li.querySelector('.origin')?.textContent === origin,
    );
    row?.querySelector('button').click();
  }, remoteOrigin);
  await waitState(pageRemote, 'untrusted');
  const afterRevoke = await armState(pageRemote);
  check('revoking flips the live page back to untrusted', afterRevoke === 'untrusted', afterRevoke);

  await popup.waitForFunction(() => {
    const state = document.getElementById('arm-state').dataset.state;
    return state === 'connected' || state === 'disconnected';
  }, null, { timeout: 5000 });
  const armAfterRevoke = await popup.evaluate(
    () => document.getElementById('arm-state').dataset.state,
  );
  check(
    'the popup drops the paired state on revoke',
    armAfterRevoke !== 'paired',
    armAfterRevoke,
  );

  if (errors.length) console.log('console errors:', errors.slice(0, 5));
  // Two probes are expected to miss: the browser's automatic `/favicon.ico`
  // (the portal carries an inline icon) and `/bootstrap.json` (only `wsnet
  // portal` serves it; a Hub-served portal is supposed to get a 404 there).
  // `/api/peers` and `/api/carrier-token` are registered by the Hub only when
  // the gate (and, for peers, `expose_peers`) is on — a plain page probe
  // against a non-Hub server 404s *by design* and the portal renders its own
  // copy for it. Anything else means a real asset is absent.
  const realMisses = misses.filter(
    (rel) =>
      rel !== '/favicon.ico' &&
      rel !== '/bootstrap.json' &&
      rel !== '/api/peers' &&
      rel !== '/api/carrier-token',
  );
  check('every asset the portal asks for exists', realMisses.length === 0, realMisses.join(', '));
}

async function main() {
  const server = await serve();
  try {
    const { context, id } = await launchExtension(EXT);
    try {
      await test(context, id);
    } finally {
      await context.close();
    }
  } finally {
    server.close();
  }
  console.log(failures === 0 ? 'E2E OK: origin trust gate' : `E2E FAIL: ${failures} check(s)`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
