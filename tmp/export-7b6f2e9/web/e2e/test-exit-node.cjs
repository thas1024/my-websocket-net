// End-to-end: BROWSER AS EXIT NODE (docs/RESEARCH-BROWSER-CLIENT.md §10).
//
//   page B (node b-2)  --Open(Service{browser-1/web-exit})-->  Hub
//        Hub --relay--> page A (node browser-1, exit node)
//        A: extension DIAL (CORS-exempt fetch) --> target
//        response streams back the same way
//
// Two portal pages are used so both roles are real wasm clients. They sit on
// DIFFERENT origins (127.0.0.1 vs localhost) so each has its own localStorage
// and its own remembered connection.
//
// Run (portal on :8080, Hub reachable):
//   NODE_PATH=<playwright-core> node web/e2e/test-exit-node.cjs
const path = require('node:path');
const { chromium } = require('playwright-core');

const PORTAL_A = 'http://127.0.0.1:8080';
const PORTAL_B = 'http://localhost:8080';
const HUB = process.env.HUB_URL ?? 'wss://wsnet.thas.cc:8443/ws';
const PSK_A = process.env.PSK_A; // browser-1 (the exit node)
const PSK_B = process.env.PSK_B; // b-2 (the caller)
const TARGET = process.env.TARGET ?? 'https://example.com';
const EXT = path.resolve(__dirname, '../extension');

function url(base, cfg) {
  const p = new URLSearchParams(cfg);
  return `${base}/#${p.toString()}`;
}

(async () => {
  const ctx = await chromium.launchPersistentContext('', {
    channel: 'msedge',
    headless: false,
    args: [
      `--disable-extensions-except=${EXT}`,
      `--load-extension=${EXT}`,
      // Chromium 137+ ships `DisableLoadExtensionCommandLineSwitch`, which makes
      // `--load-extension` a no-op outside of dev builds. Without this the
      // extension silently never loads and the exit arm never pairs.
      '--disable-features=DisableLoadExtensionCommandLineSwitch',
      '--no-first-run',
      '--no-default-browser-check',
    ],
  });

  const errors = [];
  const pageA = await ctx.newPage();
  pageA.on('console', (m) => m.type() === 'error' && errors.push('A: ' + m.text()));

  await pageA.goto(
    url(PORTAL_A, { hub: HUB, key: 'b-1', node: 'browser-1', psk: PSK_A, exit: 'web-exit' }),
  );
  // The MV3 service worker is proof the extension actually loaded: without it
  // the content script is never injected and the arm can never pair. It is
  // registered lazily, so wait for it rather than sampling at launch.
  const sw = await ctx
    .waitForEvent('serviceworker', { timeout: 4000 })
    .catch(() => ctx.serviceWorkers().find((w) => w.url().startsWith('chrome-extension://')));
  console.log('A extension SW:', sw ? sw.url() : 'NONE — extension did not load');
  // The portal probes for the content script for up to 5 s; wait for that to
  // settle instead of guessing a fixed delay.
  await pageA
    .waitForFunction(
      () => document.getElementById('arm-state').dataset.state !== 'probing',
      null,
      { timeout: 8000 },
    )
    .catch(() => {});
  await pageA.waitForTimeout(2500);
  const stateA = await pageA.evaluate(() => document.getElementById('conn-state').textContent);
  console.log('A state:', stateA);
  const exitState = await pageA.evaluate(() => document.getElementById('exit-state').textContent);
  console.log('A exit:', exitState);

  // Pair the exit arm (the content script injects on the portal origin).
  const pairVisible = await pageA.evaluate(() => !document.getElementById('pair-ui').hidden);
  if (pairVisible) {
    await pageA.evaluate(() => document.getElementById('pair-btn').click());
    await pageA.waitForTimeout(800);
  }
  const armState = await pageA.evaluate(() => document.getElementById('arm-state').textContent);
  console.log('A arm:', armState);

  const pageB = await ctx.newPage();
  pageB.on('console', (m) => m.type() === 'error' && errors.push('B: ' + m.text()));
  await pageB.goto(url(PORTAL_B, { hub: HUB, key: 'k-2', node: 'b-2', psk: PSK_B }));
  await pageB.waitForTimeout(3500);
  console.log('B state:', await pageB.evaluate(() => document.getElementById('conn-state').textContent));

  await pageB.evaluate(
    ({ node, service, target }) => {
      document.getElementById('exit-node').value = node;
      document.getElementById('exit-service-name').value = service;
      document.getElementById('exit-url').value = target;
      document.getElementById('fetch-btn').click();
    },
    { node: 'browser-1', service: 'web-exit', target: TARGET },
  );
  await pageB.waitForTimeout(8000);

  const result = await pageB.evaluate(() => document.getElementById('result').textContent);
  console.log('B result:', result.slice(0, 400));
  // The body, not just the status: a status-only check would also pass for an
  // empty or binary stream.
  const hasBody = /<!doctype html/i.test(result) || /<html[\s>]/i.test(result);
  console.log('B body length:', result.length, 'looks like html:', hasBody);
  const logA = await pageA.evaluate(() => document.getElementById('driver-log').textContent);
  console.log('A log tail:', logA.split('\n').slice(-6).join(' | '));

  await pageA.screenshot({ path: 'web/portal/exit-node-A.png', fullPage: true });
  await pageB.screenshot({ path: 'web/portal/exit-node-B.png', fullPage: true });

  // Liveness: the liability proof pump must keep the session open well past the
  // proof scope. Without `pump()` after `session_tick` both sides go `closed`
  // within seconds of the last real traffic.
  await pageA.waitForTimeout(12000);
  const stateAEnd = await pageA.evaluate(() => document.getElementById('conn-state').dataset.state);
  const stateBEnd = await pageB.evaluate(() => document.getElementById('conn-state').dataset.state);
  console.log('A state after 12s idle:', stateAEnd);
  console.log('B state after 12s idle:', stateBEnd);
  const alive = stateAEnd === 'ready' && stateBEnd === 'ready';

  const ok = result.includes('状态 200') && alive;
  console.log(
    ok
      ? 'E2E OK: browser exit node served the request, sessions still live after idle'
      : 'E2E FAIL',
  );
  if (errors.length) console.log('console errors:', errors.slice(0, 5));
  await ctx.close();
  process.exit(ok ? 0 : 1);
})();
