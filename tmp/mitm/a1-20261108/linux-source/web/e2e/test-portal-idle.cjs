// Real local TLS front + Hub + portal wasm. No forced LiabilityPhase.
// The test certificate's SPKI is pinned only in this disposable browser.
// This does not validate production h2, a public certificate, or release assets.
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createHash, X509Certificate, randomUUID } = require('node:crypto');
const assert = require('node:assert/strict');

const ROOT = path.resolve(__dirname, '../..');
const PORTAL = path.join(ROOT, 'web/portal');
const OUT = path.resolve(process.env.IDLE_OUT ?? path.join(ROOT, 'tmp/mitm/a5-20261108/browser'));
const HUB_EXE = path.resolve(process.env.HUB_EXE ?? path.join(ROOT, 'target/debug/wsnet.exe'));
const CERT = path.resolve(process.env.IDLE_CERT ?? path.join(ROOT, 'tmp/mitm/server.pem'));
const KEY = path.resolve(process.env.IDLE_KEY ?? path.join(ROOT, 'tmp/mitm/server-key.pem'));
const WINDOW = 120000;
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.wasm': 'application/wasm', '.css': 'text/css' };
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
async function until(predicate, label, ms = 30000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await predicate()) return;
    await sleep(100);
  }
  throw new Error(`timeout: ${label}`);
}
async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return server.address().port;
}
const close = async server => {
  server?.closeAllConnections?.();
  if (server) await new Promise(resolve => server.close(resolve));
};
function chromium() {
  return require(process.env.PLAYWRIGHT_CORE ?? 'playwright-core').chromium;
}
const sha = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const state = path.join(OUT, 'state-' + randomUUID());
  fs.mkdirSync(state);
  const gate = 'idle-' + randomUUID();
  fs.writeFileSync(path.join(state, 'node.key'), '5a'.repeat(32));
  const requests = [];
  const errors = [];
  const sockets = new Set();
  let hub, front, browser, target;
  const result = {
    kind: 'same-executor-local-tls-self-check',
    windowMs: WINDOW,
    tls: 'local TLS termination, exact leaf SPKI browser exception; no OS trust change',
    requests, errors,
    sources: Object.fromEntries([
      'web/portal/main.js', 'web/portal/session-link.js',
      'web/portal/pkg-web/wsnet_web.js', 'web/portal/pkg-web/wsnet_web_bg.wasm',
      'crates/wsnet-node/src/node.rs', 'web/e2e/test-portal-idle.cjs',
    ].map(file => [file, sha(path.join(ROOT, file))])),
    binary: { path: HUB_EXE, sha256: sha(HUB_EXE) },
    servedMain: {
      path: process.env.PORTAL_MAIN ?? path.join(PORTAL, 'main.js'),
      sha256: sha(process.env.PORTAL_MAIN ?? path.join(PORTAL, 'main.js')),
    },
  };
  try {
    const reservation = net.createServer();
    const hubPort = await listen(reservation);
    await close(reservation);
    const config = path.join(state, 'hub.toml');
    fs.writeFileSync(config,
      `[server]\nhub_id="hub-a"\nlisten="127.0.0.1:${hubPort}"\n` +
      `[server.gate]\nkey="${gate}"\nexpose_peers=true\n` +
      `[[nodes]]\nid="browser-1"\nkey_id="b-1"\nsecret_file="node.key"\n` +
      `[[acl]]\ncaller="browser-1"\naction="connect_address"\nhost_cidr="127.0.0.0/8"\nallow=true\n`);
    const hubLog = fs.openSync(path.join(OUT, 'hub.log'), 'w');
    hub = spawn(HUB_EXE, ['hub', 'serve', '--config', config],
      { cwd: state, stdio: ['ignore', hubLog, hubLog] });
    fs.closeSync(hubLog);
    await until(() => new Promise(resolve => {
      const socket = net.connect(hubPort, '127.0.0.1');
      socket.once('connect', () => { socket.destroy(); resolve(true); });
      socket.once('error', () => resolve(false));
    }), 'Hub listens');

    target = net.createServer(socket => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
      socket.on('error', () => {});
      let writes = 0;
      const timer = setInterval(() => {
        socket.write(Buffer.alloc(32, 0x5a));
        if (++writes === 45) { clearInterval(timer); socket.end(); }
      }, 200);
      socket.on('close', () => clearInterval(timer));
    });
    const targetPort = await listen(target);
    const cert = fs.readFileSync(CERT);
    const spki = createHash('sha256').update(new X509Certificate(cert).publicKey
      .export({ type: 'spki', format: 'der' })).digest('base64');
    front = https.createServer({ cert, key: fs.readFileSync(KEY) }, (req, res) => {
      const url = new URL(req.url, 'https://fixture');
      requests.push({
        at: Date.now(), path: url.pathname, httpVersion: req.httpVersion,
        headers: req.rawHeaders.filter((_, i) => i % 2 === 0),
        authorized: !!req.headers.authorization,
      });
      if (url.pathname.startsWith('/portal/')) {
        const relative = url.pathname.slice('/portal/'.length) || 'index.html';
        const file = path.resolve(PORTAL, relative);
        if (!file.startsWith(PORTAL + path.sep)) { res.writeHead(404).end(); return; }
        fs.readFile(file, async (error, data) => {
          if (error) { res.writeHead(404).end(); return; }
          if (relative === 'main.js' && process.env.PORTAL_MAIN) {
            data = fs.readFileSync(process.env.PORTAL_MAIN);
          }
          if (relative === 'pkg-web/wsnet_web.js') {
            // Observe the original getter's exact return; do not set phase.
            data = Buffer.concat([data, Buffer.from(`
const idleOriginal = BrowserClient.prototype.session_is_liability_active;
BrowserClient.prototype.session_is_liability_active = function(...args) {
  const active = idleOriginal.apply(this, args);
  window.__idleClient = this;
  (window.__idleSamples ??= []).push({at: Date.now(), active});
  return active;
};
`)]);
            // Retain the old startup race: core loads after the first request.
            await sleep(1500);
          }
          res.writeHead(200, { 'content-type': MIME[path.extname(file)] ?? 'application/octet-stream' });
          res.end(data);
        });
        return;
      }
      const upstream = http.request({
        host: '127.0.0.1', port: hubPort, method: req.method, path: req.url, headers: req.headers,
      }, reply => { res.writeHead(reply.statusCode, reply.headers); reply.pipe(res); });
      upstream.on('error', () => { res.writeHead(502).end(); });
      req.pipe(upstream);
    });
    front.on('upgrade', (req, socket, head) => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
      const upstream = net.connect(hubPort, '127.0.0.1', () => {
        const lines = [`${req.method} ${req.url} HTTP/1.1`];
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
        }
        upstream.write(lines.join('\r\n') + '\r\n\r\n');
        if (head.length) upstream.write(head);
        upstream.pipe(socket);
        socket.pipe(upstream);
      });
      upstream.on('error', () => socket.destroy());
      socket.on('error', () => upstream.destroy());
      socket.on('close', () => upstream.destroy());
    });
    const frontPort = await listen(front);
    const origin = `https://127.0.0.1:${frontPort}`;
    browser = await chromium().launch({
      channel: process.env.BROWSER_CHANNEL ?? 'msedge', headless: true,
      args: [`--ignore-certificate-errors-spki-list=${spki}`],
    });
    // Each context performs the real Basic -> 303 -> fragment credential flow.
    async function open(live) {
      const context = await browser.newContext({
        httpCredentials: { username: '', password: gate },
      });
      if (live) {
        await context.addInitScript(({ hubUrl }) => {
          localStorage.setItem('wsnet-conn', JSON.stringify({
            hubUrl, nodeId: 'browser-1', keyId: 'b-1', psk: '5a'.repeat(32), services: [],
          }));
        }, { hubUrl: origin.replace('https:', 'wss:') + '/ws' });
      }
      const page = await context.newPage();
      page.on('pageerror', error => errors.push(error.message));
      const peers = [];
      const startup = {};
      const statuses = [];
      page.on('request', request => {
        if (new URL(request.url()).pathname === '/api/peers') {
          peers.push(Date.now());
          startup.peers ??= peers[0];
        }
      });
      page.on('response', response => {
        const pathname = new URL(response.url()).pathname;
        if (pathname === '/portal/' && response.status() === 200) startup.document ??= Date.now();
        if (pathname === '/portal/main.js' && response.status() === 200) startup.main ??= Date.now();
        if (pathname === '/api/peers') statuses.push(response.status());
      });
      await page.goto(origin + '/enter', { waitUntil: 'domcontentloaded' });
      // Same start condition as the earlier capture: document, main.js and
      // first peers request seen. No wait for wasm/core/second refresh.
      await until(() => startup.document && startup.main && startup.peers, 'capture startup condition');
      return { context, page, peers, statuses, startup,
        start: Math.max(startup.document, startup.main, startup.peers) };
    }
    const quiet = await open(false);
    const live = process.env.IDLE_NO_LIVE === '1' ? null : await open(true);
    const quietCheck = (async () => {
      while (Date.now() < quiet.start + WINDOW) {
        await sleep(Math.max(1, quiet.start + WINDOW - Date.now()));
      }
      const end = Date.now();
      result.noSession = {
        start: quiet.start, end, startup: quiet.startup, initialRequests: 1,
        windowRequests: quiet.peers.filter(t => t > quiet.start && t <= end).length,
        totalRequests: quiet.peers.length,
      };
      assert.equal(result.noSession.windowRequests, 0, 'no-session window must have zero duplicate/poll requests');
      assert.equal(quiet.peers.length, 1, 'exactly one initial request');
      assert.equal(quiet.statuses[0], 200, 'initial request must already use the fragment ticket');
      await quiet.page.locator('#gate-key').dispatchEvent('change');
      await until(() => quiet.peers.length === 2, 'manual key change refresh');
      result.manualRefresh = true;
    })();
    // Install rejection handling immediately while the parallel live window runs.
    const quietOutcome = quietCheck.then(() => null, error => error);
    if (live) {
      await live.page.waitForFunction(() => document.getElementById('conn-state')?.dataset.state === 'ready');
      await live.page.waitForFunction(() => window.__idleSamples?.some(s => s.active === false),
        null, { timeout: 25000 });
      const start = Date.now();
      const before = live.peers.length;
      const pointer = await live.page.evaluate(() => window.__idleClient.__wbg_ptr);
      while (Date.now() - start < WINDOW) {
        assert.equal(await live.page.locator('#conn-state').getAttribute('data-state'), 'ready');
        assert.equal(live.peers.length, before, 'Idle must suppress periodic peers');
        assert.equal(await live.page.evaluate(() => window.__idleClient.__wbg_ptr), pointer);
        await sleep(250);
      }
      result.live = { start, end: Date.now(), windowRequests: live.peers.length - before,
        samples: await live.page.evaluate(() => window.__idleSamples), sameClient: true };
      // Real business over the existing session, carried by the normal ticker.
      await live.page.evaluate(port => {
        window.__idleClient.session_open_address('127.0.0.1', port, '07'.repeat(16));
      }, targetPort);
      await until(() => live.peers.length > before, 'business restores Active peers polling', 15000);
      result.activeRestored = true;
    }
    const quietError = await quietOutcome;
    if (quietError) throw quietError;
    // Even missing wasm must leave the once-loaded management table usable.
    const missing = await browser.newContext({
      httpCredentials: { username: '', password: gate },
    });
    await missing.route('**/pkg-web/wsnet_web.js', route => route.abort());
    const missingPage = await missing.newPage();
    let missingRequests = 0;
    missingPage.on('request', request => {
      if (new URL(request.url()).pathname === '/api/peers') missingRequests += 1;
    });
    await missingPage.goto(origin + '/enter');
    await missingPage.waitForFunction(() =>
      document.getElementById('conn-state')?.dataset.state === 'error' &&
      document.getElementById('peers-state')?.textContent.includes('节点在线'));
    assert.equal(missingRequests, 1, 'missing wasm must still initialize the node list exactly once');
    result.missingWasmInitialRefresh = true;
    await missing.close();
    assert.equal(errors.length, 0, 'no browser runtime errors');
    result.pass = true;
    console.log('PORTAL_IDLE PASS ' + JSON.stringify({
      noSession: result.noSession, live: result.live && {
        duration: result.live.end - result.live.start, windowRequests: result.live.windowRequests,
      }, activeRestored: result.activeRestored, manualRefresh: result.manualRefresh,
    }));
  } catch (error) {
    result.pass = false;
    result.error = error.stack;
    console.error(error);
    process.exitCode = 1;
  } finally {
    await browser?.close().catch(() => {});
    for (const socket of sockets) socket.destroy();
    await close(front);
    await close(target);
    if (hub && hub.exitCode === null) {
      const exit = new Promise(resolve => hub.once('exit', resolve));
      hub.kill();
      await exit;
    }
    fs.writeFileSync(path.join(OUT, 'result.json'), JSON.stringify(result, null, 2));
  }
})();
