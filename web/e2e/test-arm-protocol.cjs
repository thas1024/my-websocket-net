// End-to-end: the ARM WIRE PROTOCOL (portal <-> extension), without a Hub.
//
// The Hub relay is not what this test is about — it is about what the arm can
// actually carry once a portal hands it a request:
//
//   1. method + headers + request body  (a POST must arrive intact)
//   2. binary responses                 (no UTF-8 round-trip anywhere)
//   3. WebSocket                        (a live socket, bytes both ways)
//
// The page talks to the content script exactly the way `web/portal/main.js`
// does (`window.postMessage({ target: 'wsnet-exit-arm', frame })`), so this
// exercises the same seam the portal uses, minus the wasm client.
//
// Run:  NODE_PATH=<playwright-core> node web/e2e/test-arm-protocol.cjs
const path = require('node:path');
const { chromium } = require('playwright-core');
// Opt in to an installed Chromium for headless Linux runs. Keep the Edge default.
const browserOptions = process.env.WSNET_CHROMIUM
  ? { executablePath: process.env.WSNET_CHROMIUM, headless: true, ignoreDefaultArgs: ['--disable-extensions'] }
  : { channel: 'msedge', headless: false };
const { startTarget } = require('./lib/exit-target.cjs');

const EXT = process.env.EXT_DIR
  ? path.resolve(process.env.EXT_DIR)
  : path.resolve(__dirname, '../extension');
const PORT = Number(process.env.PORT ?? 8099);
const BASE = `http://127.0.0.1:${PORT}`;

let failures = 0;
function check(label, ok, detail) {
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}

(async () => {
  const server = await startTarget(PORT);

  const ctx = await chromium.launchPersistentContext('', {
    ...browserOptions,
    args: [
      `--disable-extensions-except=${EXT}`,
      `--load-extension=${EXT}`,
      '--disable-features=DisableLoadExtensionCommandLineSwitch',
      '--no-first-run',
      '--no-default-browser-check',
      // A system proxy on this host would swallow 127.0.0.1:PORT.
      '--no-proxy-server',
    ],
  });
  const sw = await ctx
    .waitForEvent('serviceworker', { timeout: 8000 })
    .catch(() => ctx.serviceWorkers().find((w) => w.url().startsWith('chrome-extension://')));
  if (!sw) {
    console.error('extension did not load');
    await ctx.close();
    server.close();
    process.exit(1);
  }

  const page = await ctx.newPage();
  await page.goto(`${BASE}/`);

  // ---- 1. POST: method, headers and body all have to survive the arm
  // The arm's framing is META + DATA frames (status/headers in META, body in
  // DATA); the `{"status":…}\n` line belongs to the *service stream* between two
  // portals, one layer up.
  const payload = JSON.stringify({ hello: 'arm', n: 42 });
  const b64 = Buffer.from(payload, 'utf8').toString('base64');
  const post = await page.evaluate(
    async ({ base, b64 }) => {
      const r = await window.__arm(
        {
          op: 'DIAL',
          addr: `${base}/echo`,
          kind: 'http',
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-arm-test': 'yes' },
          body_len: atob(b64).length,
        },
        b64,
      );
      return {
        status: r.meta?.status,
        headers: r.meta?.headers ?? [],
        error: r.error,
        body: atob(r.b64),
      };
    },
    { base: BASE, b64 },
  );
  const echoed = post.body ? JSON.parse(post.body) : null;
  const header = (name) => post.headers.find(([k]) => k.toLowerCase() === name)?.[1] ?? null;
  check('the arm carries a POST with its body', echoed?.method === 'POST', `status ${post.status}`);
  check('the body arrives byte-identical', echoed?.body === payload, echoed?.body);
  check(
    'request headers survive',
    echoed?.custom === 'yes' && echoed?.contentType === 'application/json',
    JSON.stringify(echoed),
  );
  check(
    'response headers come back in META',
    header('content-type') === 'application/json',
    JSON.stringify(post.headers),
  );

  // ---- 2. binary: a 256-byte blob must come back as those exact bytes
  const blob = await page.evaluate(async (base) => {
    const r = await window.__arm({ op: 'DIAL', addr: `${base}/blob`, kind: 'http', method: 'GET' });
    const body = atob(r.b64);
    return {
      status: r.meta?.status,
      length: body.length,
      head: Array.from({ length: 4 }, (_, i) => body.charCodeAt(i)),
      tail: Array.from({ length: 4 }, (_, i) => body.charCodeAt(body.length - 4 + i)),
      allMatch: body.length === 256 && [...Array(256)].every((_, i) => body.charCodeAt(i) === i),
    };
  }, BASE);
  check(
    'a binary body comes back unmangled',
    blob.allMatch,
    `len ${blob.length}, head ${blob.head}, tail ${blob.tail}`,
  );

  // ---- 3. WebSocket: open, echo one frame, close
  const ws = await page.evaluate(
    ({ base, text }) => window.__armWs(`${base.replace('http', 'ws')}/ws`, text),
    { base: BASE, text: 'ping-through-arm' },
  );
  check(
    'a WebSocket opens through the arm',
    ws.meta === 101,
    `meta ${ws.meta}${ws.error ? ` (${ws.error})` : ''}`,
  );
  check(
    'bytes round-trip through the socket',
    ws.got.join('') === 'ping-through-arm',
    JSON.stringify(ws.got),
  );

  // ---- 3b. a frame sent BEFORE the socket is open
  //
  // The portal hands its stream to the user as soon as the Hub accepts it, which
  // is before the arm's own socket has finished handshaking — so a user who
  // types fast, or any client that sends on open, hits this window every time.
  // An implementation that only forwards when `readyState === OPEN` drops the
  // frame silently, which reads as "the WebSocket relay is flaky".
  const eager = await page.evaluate(
    ({ base, text }) => window.__armWsEager(`${base.replace('http', 'ws')}/ws`, text),
    { base: BASE, text: 'first-frame' },
  );
  check(
    'a frame sent before the socket opens is queued, not dropped',
    eager.got.join('') === 'first-frame',
    JSON.stringify(eager.got) + (eager.error ? ` (${eager.error})` : ''),
  );

  await ctx.close();
  server.close();
  console.log(
    failures === 0
      ? 'E2E OK: arm protocol (method+body, binary, websocket)'
      : `E2E FAIL: ${failures} check(s)`,
  );
  process.exit(failures === 0 ? 0 : 1);
})();
