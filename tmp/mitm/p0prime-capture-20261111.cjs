'use strict';
// Real Edge, same production site, ordinary reloads and three actual downloads.
// No wsnet client, configuration changes, UA overrides, or fabricated POST bodies.
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const dns = require('node:dns').promises;
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { chromium } = require('../e2e-deps/node_modules/playwright-core');
const HERE = __dirname;
const OUT = path.join(HERE, 'p0prime-20261111');
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const port = () => new Promise((resolve, reject) => {
  const server = net.createServer();
  server.on('error', reject);
  server.listen(0, '127.0.0.1', () => {
    const value = server.address().port;
    server.close(error => error ? reject(error) : resolve(value));
  });
});
async function ready(value) {
  for (let n = 0; n < 100; n++) {
    if (await new Promise(resolve => {
      const socket = net.connect(value, '127.0.0.1', () => { socket.destroy(); resolve(true); });
      socket.on('error', () => resolve(false));
    })) return;
    await sleep(100);
  }
  throw Error('capture proxy failed to listen');
}
async function main() {
  fs.mkdirSync(OUT);
  const started = Date.now(), events = [];
  const mark = (label, details = {}) => {
    const row = { at: new Date().toISOString(), t_ms: Date.now() - started, label, ...details };
    events.push(row);
    fs.appendFileSync(path.join(OUT, 'events.jsonl'), JSON.stringify(row) + '\n');
  };
  const config = 'C:/Users/Administrator/wsnet/client.toml';
  const configBytes = fs.readFileSync(config);
  const text = configBytes.toString('utf8');
  const gateMatch = text.match(/^\s*gate_file\s*=\s*("(?:[^"\\]|\\.)*")/m);
  if (!gateMatch) throw Error('existing client gate_file not found');
  const gatePath = path.resolve(path.dirname(config), JSON.parse(gateMatch[1]));
  const gate = fs.readFileSync(gatePath, 'utf8').trim();
  const cert = new crypto.X509Certificate(fs.readFileSync(path.resolve(HERE, '../traffic-evidence-20261111/server.pem')));
  const spki = crypto.createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
  const address = (await dns.lookup('wsnet.thas.cc', { family: 4 })).address;
  const tee = await port(), mitm = await port();
  const origin = `https://wsnet.thas.cc:${tee}`;
  const proxyLog = fs.openSync(path.join(OUT, 'proxy.log'), 'wx');
  let proxy, browser, error = null, metadata;
  try {
    proxy = spawn(process.execPath, [path.join(HERE, 'proxy.mjs')], {
      cwd: process.cwd(), windowsHide: true, stdio: ['ignore', proxyLog, proxyLog],
      env: { ...process.env, OUT_DIR: 'p0prime-20261111/raw', HUB_HOST: address, HUB_PORT: '8443',
        HUB_SNI: 'wsnet.thas.cc', MITM_CERT_FILE:path.resolve(HERE,'../traffic-evidence-20261111/server.pem'), MITM_KEY_FILE:path.resolve(HERE,'../traffic-evidence-20261111/server-key.pem'), TEE_PORT: String(tee), MITM_PORT: String(mitm) },
    });
    await ready(tee);
    browser = await chromium.launch({
      channel: 'msedge', headless: true,
      args: [`--ignore-certificate-errors-spki-list=${spki}`, '--host-resolver-rules=MAP wsnet.thas.cc 127.0.0.1',
        '--no-proxy-server', '--disable-quic', '--disable-background-networking', '--no-first-run'],
    });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const failures = [], responses = [];
    page.on('requestfailed', request => failures.push({ url: request.url(), error: request.failure()?.errorText }));
    page.on('response', response => responses.push({ t_ms: Date.now() - started, url: response.url(), status: response.status() }));
    await page.goto(origin + '/', { waitUntil: 'networkidle', timeout: 30000 });
    const ua = await page.evaluate(() => navigator.userAgent);
    metadata = {
      kind: 'real-browser-active-baseline-not-tunnel-active-success',
      browser: 'Microsoft Edge', mode: 'headless without UA override', version: browser.version(), ua,
      origin, upstream: { host: address, port: 8443, servername: 'wsnet.thas.cc' },
      durationMs: 300000, workload: 'ordinary reloads; real download at 0/100/200 seconds',
      dwellMs: [4300, 7100, 5200, 9100, 3800, 6600],
      configurationShaBefore: sha(configBytes),
      limitations: ['h1.1-only MITM; no production h2 header evidence',
        'C>S TLS records and ClientHello are Edge; S>C segmentation is the Node MITM',
        'Headless Edge UA is recorded, never replaced with a headful identity',
        'Small production site and repeated page browsing do not represent all web workloads',
        'Download alone carries existing gate Basic credentials in ignored raw evidence',
        'No generated POST bodies, no entropy-driven parameter adjustment, thresholds unchanged'],
      inputSha: Object.fromEntries(['../../tools/traffic-evidence/http1-tap.mjs', 'proxy.mjs', 'c2-analyze.py', 'p0prime-capture-20261111.cjs']
        .map(name => [name, sha(fs.readFileSync(path.join(HERE, name)))])),
    };
    fs.writeFileSync(path.join(OUT, 'metadata.json'), JSON.stringify(metadata, null, 2));
    mark('active_start', { version: browser.version(), ua });
    const activeStarted = Date.now();
    let action = 0, downloads = 0;
    while (Date.now() - activeStarted < 300000) {
      if (downloads < 3 && Date.now() - activeStarted >= downloads * 100000) {
        const result = await page.evaluate(async authorization => {
          const response = await fetch('/download/wsnet', { headers: { Authorization: authorization }, signal: AbortSignal.timeout(30000) });
          const bytes = await response.arrayBuffer();
          return { status: response.status, bytes: bytes.byteLength };
        }, 'Basic ' + Buffer.from(':' + gate).toString('base64'));
        mark('real_download', result);
        if (result.status !== 200 || result.bytes < 100 * 1024) throw Error('download did not satisfy the real response gate');
        downloads++;
      }
      await page.reload({ waitUntil: 'networkidle', timeout: 30000 });
      mark('ordinary_reload', { action: ++action });
      await sleep(Math.min(metadata.dwellMs[(action - 1) % metadata.dwellMs.length], Math.max(0, 300000 - (Date.now() - activeStarted))));
    }
    mark('active_end', { elapsedMs: Date.now() - activeStarted, reloads: action, downloads });
    fs.writeFileSync(path.join(OUT, 'responses.json'), JSON.stringify({ failures, responses }, null, 2));
    if (failures.length || responses.some(row => row.status >= 400)) throw Error('browser workload contained failed requests');
  } catch (caught) {
    error = caught;
    mark('error', { message: caught.message });
  } finally {
    if (browser) await browser.close();
    if (proxy && proxy.exitCode === null) {
      const ended = new Promise(resolve => proxy.once('exit', resolve));
      proxy.kill();
      await ended;
    }
    fs.closeSync(proxyLog);
    const unchanged = sha(fs.readFileSync(config)) === sha(configBytes);
    fs.writeFileSync(path.join(OUT, 'result.json'), JSON.stringify({
      passed: !error && unchanged, elapsedMs: Date.now() - started,
      configurationUnchanged: unchanged, error: error?.message ?? null,
      events: events.length, sourceSha: sha(fs.readFileSync(__filename)),
      scope: 'capture usability only; not a product verdict or entropy threshold decision',
    }, null, 2));
    console.log(JSON.stringify({ output: OUT, passed: !error && unchanged, error: error?.message ?? null }));
    if (error || !unchanged) process.exitCode = 1;
  }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
