// Real Edge/MV3 publisher -> real Hub -> independent authenticated Node peer.
// No product test RPC. Hub SIGKILL fails the old stream; a fresh caller request
// after the offscreen publisher reauthenticates must reach the HTTP target once.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { spawn } = require('node:child_process');
const { randomUUID } = require('node:crypto');

const ROOT = path.resolve(__dirname, '../..');
const EXT = process.env.EXT_DIR
  ? path.resolve(process.env.EXT_DIR)
  : path.join(ROOT, 'web/extension');
const PORTAL = path.join(ROOT, 'web/portal');
const HUB_EXE = path.resolve(process.env.HUB_EXE ?? path.join(ROOT, 'target/debug/wsnet.exe'));
function playwright() {
  for (const name of [process.env.PLAYWRIGHT_CORE, 'playwright-core',
    path.join(process.env.USERPROFILE, '.workbuddy-ai/binaries/node/workspace/node_modules/playwright-core')].filter(Boolean)) {
    try { return require(name).chromium; } catch { /* next installed route */ }
  }
  throw new Error('Set PLAYWRIGHT_CORE to an installed playwright-core');
}
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
async function bounded(promise, label, ms = 15000) {
  let timer;
  try { return await Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timeout: ${label}`)), ms);
  })]); } finally { clearTimeout(timer); }
}
function check(label, condition, detail = '') {
  assert.ok(condition, `${label}: ${detail}`);
  console.log(`ok ${label}${detail ? ' — ' + detail : ''}`);
}
async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return server.address().port;
}
async function portOpen(port) {
  return new Promise(resolve => {
    const socket = net.connect(port, '127.0.0.1');
    socket.setTimeout(500);
    socket.once('connect', () => { socket.destroy(); resolve(true); });
    socket.once('error', () => resolve(false));
    socket.once('timeout', () => { socket.destroy(); resolve(false); });
  });
}
async function until(predicate, label, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await predicate()) return;
    await sleep(100);
  }
  throw new Error(`timeout: ${label}`);
}
async function kill(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const ended = new Promise(resolve => child.once('exit', (code, signal) => resolve({ code, signal })));
  child.kill('SIGKILL');
  return bounded(ended, 'owned Hub exits', 5000);
}
function closeServer(server) {
  server?.closeAllConnections?.();
  return server ? new Promise(resolve => server.close(resolve)) : Promise.resolve();
}

(async () => {
  let hub, ctx, peer, portal, target;
  const requests = [];
  const closedResponses = [];
  const payload = 'nonce-' + randomUUID();
  const state = path.join(ROOT, 'target/bg-e2e', 'b4-' + randomUUID());
  fs.mkdirSync(state, { recursive: true });
  try {
    // No fixed ports, installed secrets, default control endpoint, or remote Hub.
    const reservation = net.createServer();
    const hubPort = await listen(reservation);
    await closeServer(reservation);
    target = http.createServer((req, res) => {
      res.once('close', () => closedResponses.push(req.url));
      let body = '';
      req.setEncoding('utf8');
      req.on('data', b => { body += b; });
      req.on('end', () => {
        requests.push({ url: req.url, body });
        if (req.url === '/held') return; // old in-flight business at Hub death
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(body);
      });
    });
    const targetPort = await listen(target);
    const mime = { '.html': 'text/html', '.js': 'text/javascript', '.wasm': 'application/wasm', '.css': 'text/css' };
    portal = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://local');
      const file = path.resolve(PORTAL, '.' + (url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname)));
      if (!file.startsWith(PORTAL + path.sep)) return res.writeHead(403).end();
      fs.readFile(file, (err, bytes) => {
        if (err) return res.writeHead(404).end();
        res.writeHead(200, { 'content-type': mime[path.extname(file)] ?? 'application/octet-stream' });
        res.end(bytes);
      });
    });
    const portalPort = await listen(portal);
    fs.writeFileSync(path.join(state, 'publisher.key'), '5a'.repeat(32));
    fs.writeFileSync(path.join(state, 'caller.key'), '6b'.repeat(32));
    const config = path.join(state, 'hub.toml');
    fs.writeFileSync(config, `[server]\nhub_id = "hub-a"\nlisten = "127.0.0.1:${hubPort}"\n` +
      `[[nodes]]\nid = "browser-1"\nkey_id = "b-1"\nsecret_file = "publisher.key"\n` +
      `[[nodes]]\nid = "caller-1"\nkey_id = "c-1"\nsecret_file = "caller.key"\n` +
      `[[acl]]\ncaller = "caller-1"\naction = "connect_service"\nnode = "browser-1"\nservice = "web-exit"\nproto = "tcp"\nallow = true\n`);
    function startHub() {
      const child = spawn(HUB_EXE, ['hub', 'serve', '--config', config], { cwd: state, stdio: ['ignore', 'pipe', 'pipe'] });
      child.publisherBinds = 0;
      let tail = '';
      function log(bytes) {
        const text = tail + bytes.toString();
        const lines = text.split(/\r?\n/); tail = lines.pop();
        for (const line of lines) {
          if (line.includes('Auth candidate won after carrier binding') && line.includes('node=browser-1 ')) child.publisherBinds++;
          console.log('[hub] ' + line);
        }
      }
      child.stdout.on('data', log); child.stderr.on('data', log);
      child.on('error', e => console.error('Hub spawn:', e));
      return child;
    }
    hub = startHub();
    await until(() => portOpen(hubPort), 'Hub listens');
    const chromium = playwright();
    ctx = await chromium.launchPersistentContext('', { channel: process.env.BROWSER_CHANNEL ?? 'msedge', headless: false,
      args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
        '--disable-features=DisableLoadExtensionCommandLineSwitch', '--no-first-run', '--no-default-browser-check'] });
    let [worker] = ctx.serviceWorkers();
    if (!worker) worker = await ctx.waitForEvent('serviceworker', { timeout: 15000 });
    const extId = new URL(worker.url()).host;
    const page = await ctx.newPage();
    await page.goto(`http://127.0.0.1:${portalPort}/#` + new URLSearchParams({ hub: `ws://127.0.0.1:${hubPort}/ws`,
      key: 'b-1', node: 'browser-1', psk: '5a'.repeat(32), exit: 'web-exit' }));
    await page.waitForFunction(() => document.getElementById('conn-state').dataset.state === 'ready', null, { timeout: 15000 });
    await page.click('#bg-start');
    await page.waitForFunction(() => document.getElementById('bg-state').dataset.state === 'running', null, { timeout: 20000 });
    await page.close();
    check('publisher tab closed after offscreen handover', page.isClosed());
    const popup = await ctx.newPage();
    await popup.goto(`chrome-extension://${extId}/popup.html`);
    const ctl = payload => popup.evaluate(payload => chrome.runtime.sendMessage({ op: 'CTL', payload }), payload);
    const status = async () => (await ctl({ op: 'session.status' })).status;
    check('offscreen publisher ready', (await status()).running);
    const { SessionLink } = await import(pathToFileURL(path.join(PORTAL, 'session-link.js')).href);
    const core = require(path.join(PORTAL, 'pkg/wsnet_web.js'));
    async function caller() {
      const link = new SessionLink({ core, hubUrl: `ws://127.0.0.1:${hubPort}/ws`, hubId: 'hub-a',
        pskHex: '6b'.repeat(32), keyId: 'c-1', nodeId: 'caller-1' });
      await bounded(link.connect(), 'independent caller auth');
      return link;
    }
    async function request(link, route, body) {
      const stream = link.openService('browser-1', 'web-exit');
      const done = stream.done.then(bytes => ({ bytes }), error => ({ error }));
      await bounded(stream.opened, 'published service OpenResult');
      const bytes = Buffer.from(JSON.stringify({ method: 'POST', url: `http://127.0.0.1:${targetPort}${route}`,
        headers: { 'content-type': 'text/plain' }, body_len: Buffer.byteLength(body) }) + '\n' + body);
      let offset = 0;
      await bounded((async () => {
        while (offset < bytes.length) {
          const n = stream.send(bytes.subarray(offset)); offset += n;
          if (!n) await sleep(20);
        }
      })(), 'business send');
      stream.fin();
      return { stream, done };
    }
    peer = await caller();
    const old = await request(peer, '/held', 'old-' + payload);
    await until(() => requests.some(r => r.url === '/held'), 'old request reaches target via extension');
    const before = hub.publisherBinds;
    const died = await kill(hub);
    check('real Hub died from SIGKILL', died?.signal === 'SIGKILL', JSON.stringify(died));
    check('Hub port no longer listening', !(await portOpen(hubPort)));
    const oldResult = await bounded(old.done, 'old stream explicitly fails');
    check('old in-flight stream fails (not migrated)', oldResult.error instanceof Error, oldResult.error?.message);
    peer.close(); peer = null;
    await until(() => closedResponses.includes('/held'), 'old offscreen arm HTTP fetch aborted');
    check('old exit fetch physically closed at target', closedResponses.includes('/held'));
    await until(async () => !(await status()).running, 'publisher observes carrier loss');
    hub = startHub();
    await until(() => portOpen(hubPort), 'new Hub listens');
    await until(async () => hub.publisherBinds > 0 && (await status()).running, 'same extension auto-reconnects', 40000);
    check('new Hub authenticated same offscreen publisher without a tab', hub.publisherBinds === 1,
      `new binds=${hub.publisherBinds}, old binds=${before}`);
    peer = await caller();
    const fresh = await request(peer, '/fresh', payload);
    const reply = await bounded(fresh.done, 'fresh HTTP response through recovered extension');
    assert.ifError(reply.error);
    const newline = reply.bytes.indexOf(10);
    const meta = JSON.parse(Buffer.from(reply.bytes.subarray(0, newline)).toString());
    const returned = Buffer.from(reply.bytes.subarray(newline + 1)).toString();
    check('fresh service response is HTTP 200', meta.status === 200);
    check('fresh nonce travels peer->Hub->offscreen arm->HTTP target and back', returned === payload, returned);
    check('fresh business exactly once; old business not replayed', requests.filter(r => r.url === '/fresh').length === 1 &&
      requests.filter(r => r.url === '/held').length === 1 && requests.find(r => r.url === '/fresh').body === payload);
    const stopped = await ctl({ op: 'session.stop' });
    check('Stop accepted', stopped.ok);
    const binds = hub.publisherBinds;
    await sleep(1500);
    const stoppedState = await status();
    check('stopped status is not running or retrying', !stoppedState.running && !stoppedState.retrying);
    await sleep(6000);
    check('status polling did not resurrect publisher', hub.publisherBinds === binds);
    check('no product probe RPC used', !fs.readFileSync(path.join(EXT, 'offscreen.js'), 'utf8').includes("case 'probe'"));
    console.log('B e2e PASS');
  } finally {
    peer?.close();
    await ctx?.close().catch(() => {});
    await kill(hub);
    await closeServer(portal);
    await closeServer(target);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
