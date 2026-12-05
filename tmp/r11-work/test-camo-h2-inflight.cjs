// EVIDENCE-ONLY h2 HEADERS-frame capture for V2-9 (production h2 header shape).
// Final wsnet binary --TLS(h2)--> local http2 front (wsnet.thas.cc cert) --h1--> real Hub.
// Records every decrypted HEADERS frame: pseudo order, host+:authority coexistence,
// connection-specific headers, and the ordinary header order. Does NOT touch the
// production front, product source, assertions or thresholds.
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const net = require('node:net');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

const ROOT = path.resolve(__dirname, '../..');
const EXE = path.resolve(process.env.HUB_EXE ?? path.join(ROOT, 'target/debug/wsnet.exe'));
const OUT = path.resolve(process.env.H2_EVIDENCE_DIR ?? path.join(ROOT, 'tmp/wreq-sni-20261121/h2-front'));
fs.mkdirSync(OUT, { recursive: true });
const GATE = 'gate-' + randomUUID();
const PSK = '5a'.repeat(32);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const HEADERS = [];
function startFront(hubPort) {
  const server = http2.createSecureServer({
    key: fs.readFileSync(path.join(__dirname, 'camo-wsnet-thas-cc.key')),
    cert: fs.readFileSync(path.join(__dirname, 'camo-wsnet-thas-cc.pem')),
    allowHTTP1: false,
  });
  server.on('session', (session) => {
    fs.appendFileSync(path.join(OUT, 'session.log'), `session ${Date.now()}\n`);
    session.on('error', (err) => fs.appendFileSync(path.join(OUT, 'session.error.log'), String(err && err.stack || err) + '\n'));
  });
  server.on('stream', (stream, headers) => {
    fs.appendFileSync(path.join(OUT, 'stream.log'), `stream ${Date.now()} ${JSON.stringify(Object.keys(headers))}\n`);
    // Record the decrypted HEADERS frame exactly as BoringSSL/hyper emitted it.
    const names = Object.keys(headers);
    const pseudo = names.filter((n) => n.startsWith(':'));
    HEADERS.push({
      t: Date.now(),
      pseudo,
      hasAuthority: pseudo.includes(':authority'),
      hasHostPlain: Object.prototype.hasOwnProperty.call(headers, 'host'),
      authority: headers[':authority'] ?? null,
      hostPlain: headers['host'] ?? null,
      method: headers[':method'] ?? null,
      connectionHeader: headers['connection'] ?? null,
      names,
      requestAt: Date.now(),
      responseAt: null,
    });
    const rec = HEADERS[HEADERS.length - 1];
    // Forward to the real Hub over h1.1, preserving method/path/body/headers.
    const method = headers[':method'] || 'GET';
    const target = (headers[':path'] || '/') ;
    const fwd = {};
    for (const [k, v] of Object.entries(headers)) {
      if (!k.startsWith(':')) fwd[k] = v;
    }
    fwd.host = headers[':authority'] || 'wsnet.thas.cc';
    const req = http.request({ host: '127.0.0.1', port: hubPort, path: target, method, headers: fwd },
      (res) => {
        stream.respond({ ':status': res.statusCode });
        if (rec) rec.responseAt = Date.now();
        res.pipe(stream);
      });
    req.on('error', () => { try { stream.close(http2.constants.NGHTTP2_CANCEL); } catch {} });
    stream.on('error', () => {});
    stream.on('data', (chunk) => req.write(chunk));
    stream.on('end', () => req.end());
  });
  server.on('error', (err) => {
    fs.appendFileSync(path.join(OUT, 'front.error.log'), String(err && err.stack || err) + '\n');
  });
  server.on('sessionError', (err) => {
    fs.appendFileSync(path.join(OUT, 'session.error.log'), String(err && err.stack || err) + '\n');
  });
  return new Promise((resolve) => server.listen(0, () => resolve({ server, port: server.address().port })));
}

(async () => {
  const state = path.join(ROOT, 'target/bg-e2e', 'camo-h2-' + randomUUID());
  fs.mkdirSync(state, { recursive: true });
  fs.writeFileSync(path.join(state, 'camo-1.key'), PSK);
  fs.writeFileSync(path.join(state, 'gate.key'), GATE);
  const resv = net.createServer();
  const hubPort = await new Promise((r) => resv.listen(0, '127.0.0.1', () => r(resv.address().port)));
  resv.close();
  const sresv = net.createServer();
  const socksPort = await new Promise((r) => sresv.listen(0, '127.0.0.1', () => r(sresv.address().port)));
  sresv.close();
  const hubConfig = path.join(state, 'hub.toml');
  fs.writeFileSync(hubConfig,
    `[server]\nhub_id = "hub-a"\nlisten = "127.0.0.1:${hubPort}"\n\n` +
    `[server.gate]\nkey = "${GATE}"\n\n` +
    `[[nodes]]\nid = "camo-1"\nkey_id = "c-1"\nsecret_file = "camo-1.key"\n`);
  let front, hub, client;
  try {
    front = await startFront(hubPort);
    const clientConfig = path.join(state, 'client.toml');
    fs.writeFileSync(clientConfig,
      `[client]\nnode_id = "camo-1"\nsocks_listen = "127.0.0.1:${socksPort}"\n\n` +
      `[[servers]]\nhub_id = "hub-a"\nurl = "https://wsnet.thas.cc:${front.port}"\n` +
      `key_id = "c-1"\nsecret_file = "${path.join(state, 'camo-1.key').replace(/\\/g, '/')}"\n` +
      `gate_file = "${path.join(state, 'gate.key').replace(/\\/g, '/')}"\n\n` +
      `[router]\nfinal = "server"\n\n` +
      `[transport]\npage_load_prefix = true\n` +
      `extra_ca_files = ["${path.join(__dirname, 'camo-ca.pem').replace(/\\/g, '/')}"]\n`);
    const hubLog = fs.openSync(path.join(OUT, 'hub.log'), 'w');
    const clientLog = fs.openSync(path.join(OUT, 'client.log'), 'w');
    hub = spawn(EXE, ['hub', 'serve', '--config', hubConfig], { cwd: state, stdio: ['ignore', hubLog, hubLog] });
    await sleep(1200);
    client = spawn(EXE, ['run', '--config', clientConfig], { cwd: state, stdio: ['ignore', clientLog, clientLog] });
    client.on('exit', (code, signal) => {
      fs.appendFileSync(clientLog, `\n[client exit] code=${code} signal=${signal}\n`);
    });
    const deadline = Date.now() + 30_000;
    while (HEADERS.length === 0 && Date.now() < deadline) await sleep(200);
    await sleep(15_000);
  } finally {
    client?.kill(); hub?.kill();
    if (front) await new Promise((r) => front.server.close(r));
    await sleep(200);
  }
  const out = {
    kind: 'production-domain-h2-decrypted-HEADERS-final-wreq-binary',
    server_name: 'wsnet.thas.cc',
    negotiated_alpn: 'h2',
    exe_sha256: require('node:crypto').createHash('sha256').update(fs.readFileSync(EXE)).digest('hex'),
    headers: HEADERS,
    count: HEADERS.length,
  };
  fs.writeFileSync(path.join(OUT, 'h2-headers.json'), JSON.stringify(out, null, 2));
  const pseudoOk = HEADERS.length > 0 && HEADERS.every((h) =>
    JSON.stringify(h.pseudo) === JSON.stringify([':method', ':authority', ':scheme', ':path']));
  const noDoubleHost = HEADERS.every((h) => h.hasAuthority && !h.hasHostPlain);
  const noConn = HEADERS.every((h) => h.connectionHeader == null);
  console.log('H2_HEADERS_COUNT', HEADERS.length);
  console.log('PSEUDO_ORDER_OK', pseudoOk);
  console.log('NO_HOST_DOUBLE', noDoubleHost);
  console.log('NO_CONNECTION_HEADER', noConn);
  console.log('SAMPLE', JSON.stringify(HEADERS[0] ?? null));
  fs.writeFileSync(path.join(OUT, 'result.json'), JSON.stringify({ pseudoOk, noDoubleHost, noConn, count: HEADERS.length }, null, 2));
  // observation-only: sweep request/response timestamps, count concurrent
  // in-flight request HEADERS per connection at each event boundary.
  const events = [];
  for (const h of HEADERS) {
    if (h.requestAt) events.push([h.requestAt, 1]);
    if (h.responseAt) events.push([h.responseAt, -1]);
  }
  events.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let cur = 0, peak = 0;
  for (const [, d] of events) { cur += d; if (cur > peak) peak = cur; }
  const inflight = {
    kind: 'product-exe-h2-head-concurrency-observation',
    definition: 'request HEADERS arrived but response HEADERS not yet sent',
    exe_sha256: require('node:crypto').createHash('sha256').update(fs.readFileSync(EXE)).digest('hex'),
    headers: HEADERS.length,
    per_connection_peak: { c1: peak },
    max_per_connection: peak,
    events: events.length,
    note: 'observation-only gate copy; threshold >=2 unchanged; no product/assertion/timeout change',
  };
  fs.writeFileSync(path.join(OUT, 'h2-inflight.json'), JSON.stringify(inflight, null, 2));
  console.log('H2_INFLIGHT_PEAK', peak);
  process.exit(HEADERS.length > 0 && pseudoOk && noDoubleHost && noConn ? 0 : 1);
})();
