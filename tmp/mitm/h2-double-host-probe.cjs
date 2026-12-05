'use strict';
/* READ-ONLY throwaway probe.
 * Q: does OpenResty/ngx_http_v2 accept an h2 request carrying BOTH the
 *    :authority pseudo-header AND a regular `host` header?
 * Sends exactly three GET / to the configured endpoint. No other path, no credentials.
 *
 * Optional env: PROBE_HOST, PROBE_PORT, PROBE_SNI, PROBE_AUTHORITY, SELF_CHECK.
 *   SELF_CHECK=0 disables the local-loopback wire self-check (use on ssh/remote run).
 * For the ssh fallback run against 127.0.0.1:8443 set:
 *   PROBE_HOST=127.0.0.1 PROBE_SNI=wsnet.thas.cc PROBE_AUTHORITY=wsnet.thas.cc:8443 SELF_CHECK=0
 */
const http2 = require('http2');
const tls = require('tls');

const C = http2.constants;
const {
  HTTP2_HEADER_METHOD: METHOD,
  HTTP2_HEADER_SCHEME: SCHEME,
  HTTP2_HEADER_AUTHORITY: AUTHORITY,
  HTTP2_HEADER_PATH: PATH,
  HTTP2_HEADER_STATUS: STATUS,
} = C;

const PROBE_HOST      = process.env.PROBE_HOST      || 'wsnet.thas.cc';
const PROBE_PORT      = Number(process.env.PROBE_PORT || 8443);
const PROBE_SNI       = process.env.PROBE_SNI       || 'wsnet.thas.cc';
const PROBE_AUTHORITY = process.env.PROBE_AUTHORITY || 'wsnet.thas.cc:8443';
const SELF_CHECK      = process.env.SELF_CHECK !== '0';
const TIMEOUT         = 5000;

// A: control. B: regular host == :authority. C: regular host != :authority.
const PROBES = [
  { id: 'A', label: 'control (:authority only)',         extra: {} },
  { id: 'B', label: 'host == :authority',               extra: { host: PROBE_AUTHORITY } },
  { id: 'C', label: 'host != :authority (example.com)', extra: { host: 'example.com' } },
];

const NOTABLE = new Set([
  'server', 'date', 'content-type', 'content-length', 'location', 'via',
  'cache-control', 'x-powered-by', 'set-cookie', 'www-authenticate',
]);

function headersFor(extra) {
  return Object.assign({
    [METHOD]: 'GET',
    [SCHEME]: 'https',
    [AUTHORITY]: PROBE_AUTHORITY,
    [PATH]: '/',
  }, extra);
}

function notable(h) {
  const o = {};
  for (const k of Object.keys(h)) {
    if (k === STATUS || k.startsWith(':') || NOTABLE.has(k.toLowerCase())) o[k] = h[k];
  }
  return o;
}

function rstName(code) {
  if (code == null) return null;
  for (const k of Object.keys(C)) {
    if (k.startsWith('NGHTTP2_') && C[k] === code) return `${k}(${code})`;
  }
  return String(code);
}

// One GET / on an already-established session.
function oneProbe(session, p) {
  return new Promise((resolve) => {
    const r = { probe: p.id, status: null, headers: null, error: null, rst: null, refused: null };
    let settled = false;
    let req;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(r);
    };
    const timer = setTimeout(() => {
      r.error = r.error || 'TIMEOUT_5s';
      if (req) { try { req.close(C.NGHTTP2_CANCEL); } catch (_) {} }
      finish();
    }, TIMEOUT);

    try {
      req = session.request(headersFor(p.extra));
    } catch (e) {
      // Node itself refused to construct the request (e.g. :authority + host).
      r.refused = `${e.code || e.name}: ${e.message}`;
      finish();
      return;
    }
    req.on('response', (h) => { r.status = h[STATUS]; r.headers = notable(h); });
    req.on('error', (e) => { r.error = `${e.code || e.name}: ${e.message}`; });
    req.on('close', () => {
      const code = req.rstCode;
      if (code && code !== C.NGHTTP2_NO_ERROR) r.rst = rstName(code);
      finish();
    });
    req.on('data', () => {}); // drain decoy body
    req.end();               // END_STREAM
  });
}

function waitReady(session) {
  return new Promise((resolve) => {
    let done = false;
    const fin = (err) => { if (done) return; done = true; clearTimeout(t); resolve(err || null); };
    const t = setTimeout(() => fin(null), TIMEOUT); // give up waiting, proceed anyway
    session.once('connect', () => fin(null));
    session.once('remoteSettings', () => fin(null));
    session.once('error', (e) => fin(`${e.code || e.name}: ${e.message}`));
  });
}

// Local-loopback wire self-check: did Node actually transmit the regular `host`
// header alongside :authority? (No external network, no production service.)
async function selfCheck() {
  const server = http2.createServer();
  const seen = [];
  server.on('stream', (stream, headers) => {
    seen.push({
      probe: null, // filled in below by order
      authority: headers[AUTHORITY] !== undefined ? String(headers[AUTHORITY]) : null,
      host: headers.host !== undefined ? String(headers.host) : null,
      keys: Object.keys(headers),
    });
    stream.respond({ [STATUS]: 200, 'content-type': 'application/json' });
    stream.end('{}');
  });
  await new Promise((res, rej) => {
    server.once('error', rej);
    server.listen(0, '127.0.0.1', res);
  });
  const port = server.address().port;
  const session = http2.connect(`http://127.0.0.1:${port}`);
  const readyErr = await waitReady(session);
  if (!readyErr) {
    for (const p of PROBES) await oneProbe(session, p);
  }
  PROBES.forEach((p, i) => { if (seen[i]) seen[i].probe = p.id; });
  try { session.destroy(); } catch (_) {}
  try { server.close(); } catch (_) {}
  return { url: `http://127.0.0.1:${port}`, readyErr, seen };
}

// TLS preflight: do we need rejectUnauthorized:false? (handshake only, no HTTP request)
function tlsPreflight() {
  return new Promise((resolve) => {
    let done = false;
    const fin = (v) => { if (done) return; done = true; resolve(v); };
    const s = tls.connect({
      host: PROBE_HOST, port: PROBE_PORT, servername: PROBE_SNI, rejectUnauthorized: true,
    });
    s.setTimeout(TIMEOUT, () => { s.destroy(); fin({ verified: false, authErr: 'TLS_HANDSHAKE_TIMEOUT' }); });
    s.on('secureConnect', () => {
      fin({ verified: s.authorized === true, authErr: s.authorizationError || null });
      s.destroy();
    });
    s.on('error', (e) => { s.destroy(); fin({ verified: false, authErr: `${e.code || e.name}: ${e.message}` }); });
  });
}

// Exactly three GET / to the production endpoint.
async function runProduction(rejectUnauthorized) {
  const url = `https://${PROBE_HOST}:${PROBE_PORT}`;
  const session = http2.connect(url, { servername: PROBE_SNI, rejectUnauthorized });
  const results = [];
  const readyErr = await waitReady(session);
  if (readyErr) {
    results.push({ probe: 'CONNECT', status: null, headers: null, error: readyErr, rst: null, refused: null });
    try { session.destroy(); } catch (_) {}
    return results;
  }
  for (const p of PROBES) results.push(await oneProbe(session, p));
  try { session.close(); } catch (_) {}
  return results;
}

const killer = setTimeout(() => process.exit(0), TIMEOUT * 6);
killer.unref();

(async () => {
  const out = {
    target: `${PROBE_HOST}:${PROBE_PORT}`,
    sni: PROBE_SNI,
    authority: PROBE_AUTHORITY,
    node: process.version,
  };

  out.wire_selfcheck = SELF_CHECK
    ? await selfCheck().catch((e) => ({ error: `${e.code || e.name}: ${e.message}` }))
    : 'SKIPPED (SELF_CHECK=0)';

  const pf = await tlsPreflight();
  out.tls = pf;
  // false ONLY when the cert chain / SNI could not be verified.
  out.rejectUnauthorized_fallback = !pf.verified;

  out.probes = await runProduction(!pf.verified);

  console.log('===H2_DOUBLE_HOST_PROBE_BEGIN===');
  console.log(JSON.stringify(out, null, 2));
  console.log('===H2_DOUBLE_HOST_PROBE_END===');

  console.log('\nTABLE probe | :status | error | rst | refused');
  for (const p of out.probes) {
    console.log(`  ${p.probe} | ${p.status ?? '-'} | ${p.error ?? '-'} | ${p.rst ?? '-'} | ${p.refused ?? '-'}`);
  }
})().catch((e) => {
  console.log('FATAL', e && (e.code || e.name), e && e.message);
  process.exitCode = 1;
});
