// T19: drive the actual CLI against trusted TLS1.2 frontends. Application Auth
// is intentionally refused with 404; only the negotiated TLS policy is judged.
// Requires task-only RSA cert/key/CA files and an already built native binary.
const fs = require('node:fs');
const path = require('node:path');
const https = require('node:https');
const net = require('node:net');
const { spawn } = require('node:child_process');
const { randomUUID, randomBytes } = require('node:crypto');
const assert = require('node:assert/strict');

const root = path.resolve(process.env.TLS_POLICY_EXPORT_DIR);
const certs = path.resolve(process.env.TLS_POLICY_CERT_DIR);
const exe = path.resolve(process.env.HUB_EXE);
fs.mkdirSync(root, { recursive: false });
fs.writeFileSync(path.join(root, 'shared.key'), randomBytes(32).toString('hex'));
const rows = [];
async function check(carrier, forwardSecret) {
  const label = `${carrier}-${forwardSecret ? 'ecdhe' : 'static-rsa'}`;
  const sockets = new Set(), accepted = [], failures = [];
  const cipher = forwardSecret ? 'ECDHE-RSA-AES128-GCM-SHA256' : 'AES128-GCM-SHA256';
  const server = https.createServer({
    key: fs.readFileSync(path.join(certs, 'leaf-key.pem')),
    cert: fs.readFileSync(path.join(certs, 'leaf.pem')),
    minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: cipher,
  }, (_req, res) => { res.writeHead(404, { 'content-length': 0 }); res.end(); });
  server.on('connection', s => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  server.on('secureConnection', s => accepted.push({ cipher: s.getCipher().standardName, version: s.getProtocol() }));
  server.on('tlsClientError', e => failures.push(String(e)));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const reservation = net.createServer();
  await new Promise(resolve => reservation.listen(0, '127.0.0.1', resolve));
  const socksPort = reservation.address().port;
  await new Promise(resolve => reservation.close(resolve));
  const normal = p => p.replaceAll('\\', '/');
  const config = path.join(root, label + '.toml');
  fs.writeFileSync(config, `[client]
node_id="tls-policy-client"
socks_listen="127.0.0.1:${socksPort}"
carrier="${carrier}"
[[servers]]
hub_id="tls-policy-hub"
url="https://localhost:${server.address().port}"
key_id="tls-policy-key"
secret_file="${normal(path.join(root, 'shared.key'))}"
priority=1
[router]
final="server"
[transport]
extra_ca_files=["${normal(path.join(certs, 'ca.pem'))}"]
page_load_prefix=false
`);
  const log = fs.openSync(path.join(root, label + '.log'), 'w');
  let child, timer, timedOut = false;
  try {
    const env = { ...process.env, NO_PROXY: '*', no_proxy: '*', RUST_LOG: 'info' };
    for (const name of ['HTTPS_PROXY', 'HTTP_PROXY', 'ALL_PROXY', 'https_proxy', 'http_proxy', 'all_proxy']) delete env[name];
    child = spawn(exe, ['run', '--config', config, '--endpoint', `wsnet-tls-policy-${randomUUID()}`], { env, windowsHide: true, stdio: ['ignore', log, log] });
    timer = setTimeout(() => { timedOut = true; child.kill(); }, 12000);
    const native = await new Promise((resolve, reject) => { child.once('error', reject); child.once('exit', (code, signal) => resolve({ code, signal })); });
    const row = { label, forwardSecret, native, timedOut, accepted, failures };
    rows.push(row);fs.writeFileSync(path.join(root, 'result.json'), JSON.stringify(rows, null, 2));
    assert(!timedOut, 'CLI did not finish its refused authentication');
    assert(failures.length + accepted.length > 0, 'no actual TLS attempt observed');
    if (forwardSecret) {
      assert(accepted.length > 0, 'trusted TLS1.2 ECDHE was refused');
      assert(accepted.every(x => x.cipher === 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' && x.version === 'TLSv1.2'));
    } else {
      assert.equal(accepted.length, 0, 'T19: static RSA without forward secrecy was accepted');
    }
    console.log(JSON.stringify({ label, passed: true, accepted: accepted.length, tlsRefusals: failures.length }));
  } finally {
    clearTimeout(timer);if (child && child.exitCode === null && child.signalCode === null) child.kill();
    fs.closeSync(log);for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
  }
}
(async () => {
  for (const carrier of ['post', 'ws']) {
    await check(carrier, true);
    await check(carrier, false);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
