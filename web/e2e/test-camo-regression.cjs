// End-to-end camouflage regression gate (CAMO-HARDENING-PLAN.md §6).
//
//   wsnet run (native client) --TLS--> mitm :0 --plain--> wsnet hub serve :0
//
// The mitm sits where nginx sits in a real deployment: it terminates the TLS
// the client opens (the client trusts `camo-ca.pem` through
// `transport.extra_ca_files`), forwards the plaintext to a real Hub process,
// and keeps a copy of every decrypted request line + header block. Nothing is
// intercepted on the way back; responses are piped through untouched.
//
// Assertions currently enforced (plan §6; the "after C2" ones are ON now):
//   1. no `user-agent` value contains "wsnet"                     (C1.1)
//   2. every header NAME is a standard browser header            (C2.2)
//   3. no `x-wsnet-gate` literal and no raw gate key anywhere    (C2.1)
//   7. a `sec-fetch-dest: document` request rides mode=navigate  (C1.2)
//   8. Cookie replays both the site sid and the opaque proof     (C2.3)
//   9. shell answers carry Set-Cookie, ETag and Last-Modified    (C2.3)
//  10. a matching If-None-Match returns a bodiless 304           (C2.3)
// Skipped with TODOs until their batch lands (do NOT weaken, tighten only):
//   4. idle-window max_idle ≥ 10 s            (C3.1)
//   5. uplink record-size entropy ≥ 4 bit     (C3.2)
//   6. ClientHello matches the Chrome profile (GREASE + PQ + 18-19 ext) (C4)
//      NB: real Chromium 156 yields 3/3 distinct JA3s in one process, so a
//      "JA3 unique count == 1" gate is NOT a goal. See §3.2 of the plan:
//      docs/CAMO-REMEDIATION-PLAN.md.
//
// Run (repo root):  node web/e2e/test-camo-regression.cjs
// Prereq: cargo build -p wsnet --offline
// Optional: CAMO_SECS (capture window, default 90). The C3 idle/entropy gates
// cannot produce a stable distribution from a 25 s sample, so the default is
// already long enough for assertions 4/5 to be opened without re-tuning.

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { randomUUID } = require('node:crypto');

const ROOT = path.resolve(__dirname, '../..');
const EXE = path.resolve(process.env.HUB_EXE ?? path.join(ROOT, 'target/debug/wsnet.exe'));
const CAMO_SECS = Number(process.env.CAMO_SECS ?? 90);
const GATE = 'gate-' + randomUUID();
const PSK = '5a'.repeat(32);

let failures = 0;
function check(label, ok, detail = '') {
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}
function skip(label, todo) {
  console.log(`  skip  ${label} — TODO: ${todo}`);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// One TLS listener; every decrypted request lands in `requests`.
function start_mitm(hubPort) {
  const requests = [];
  const server = tls.createServer(
    {
      key: fs.readFileSync(path.join(__dirname, 'camo-server.key')),
      cert: fs.readFileSync(path.join(__dirname, 'camo-server.pem')),
    },
    (clientSocket) => {
      const upstream = net.connect(hubPort, '127.0.0.1');
      let plain = Buffer.alloc(0);
      clientSocket.on('data', (chunk) => {
        plain = Buffer.concat([plain, chunk]);
        // Peel off whole requests: header block ends at \r\n\r\n; the body is
        // either content-length bytes or a chunked run to the 0 terminator.
        for (;;) {
          const headEnd = plain.indexOf('\r\n\r\n');
          if (headEnd < 0) break;
          const head = plain.slice(0, headEnd).toString('latin1');
          const lines = head.split('\r\n');
          const requestLine = lines[0];
          const headers = [];
          let bodyLength = 0;
          let chunked = false;
          for (const line of lines.slice(1)) {
            const colon = line.indexOf(':');
            if (colon < 0) break;
            const name = line.slice(0, colon).trim().toLowerCase();
            const value = line.slice(colon + 1).trim();
            headers.push([name, value]);
            if (name === 'content-length') bodyLength = Number(value) || 0;
            if (name === 'transfer-encoding' && /chunked/i.test(value)) chunked = true;
          }
          const headWithCrlf = headEnd + 4;
          let consumed;
          if (chunked) {
            const terminator = plain.indexOf('\r\n0\r\n\r\n', headWithCrlf - 2);
            if (terminator < 0) break;
            consumed = terminator + 5;
          } else {
            if (plain.length < headWithCrlf + bodyLength) break;
            consumed = headWithCrlf + bodyLength;
          }
          const [method, target] = requestLine.split(' ');
          requests.push({ t: Date.now(), method, target, headers });
          upstream.write(plain.slice(0, consumed));
          plain = plain.slice(consumed);
        }
        // A trailing partial request stays buffered in `plain` until its next
        // chunk completes it — forwarding it now would corrupt the upstream
        // stream with a duplicate.
      });
      upstream.on('data', (chunk) => clientSocket.write(chunk));
      const closeBoth = () => {
        upstream.destroy();
        clientSocket.destroy();
      };
      clientSocket.on('error', closeBoth);
      upstream.on('error', closeBoth);
      clientSocket.on('close', closeBoth);
      upstream.on('close', closeBoth);
    },
  );
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
    const shutdown = () => server.close();
    resolve({ port: server.address().port, requests, shutdown });
  }));
}

(async () => {
  const state = path.join(ROOT, 'target/bg-e2e', 'camo-' + randomUUID());
  fs.mkdirSync(state, { recursive: true });
  fs.writeFileSync(path.join(state, 'camo-1.key'), PSK);
  fs.writeFileSync(path.join(state, 'gate.key'), GATE);

  const reservation = net.createServer();
  const hubPort = await new Promise((r, j) => {
    reservation.once('error', j);
    reservation.listen(0, '127.0.0.1', () => r(reservation.address().port));
  });
  reservation.close();
  // `socks_listen` refuses port 0, so reserve a real ephemeral port the same way.
  const socksReservation = net.createServer();
  const socksPort = await new Promise((r, j) => {
    socksReservation.once('error', j);
    socksReservation.listen(0, '127.0.0.1', () => r(socksReservation.address().port));
  });
  socksReservation.close();

  const hubConfig = path.join(state, 'hub.toml');
  fs.writeFileSync(
    hubConfig,
    `[server]\nhub_id = "hub-a"\nlisten = "127.0.0.1:${hubPort}"\n\n` +
      `[server.gate]\nkey = "${GATE}"\n\n` +
      `[[nodes]]\nid = "camo-1"\nkey_id = "c-1"\nsecret_file = "camo-1.key"\n`,
  );

  // Site-state probes go straight to the Hub's plain listener, NOT through the
  // mitm: they must not enter the decrypted client-traffic sample that the
  // traffic-shape assertions (and later C3/C4) reason about.
  const probe = (extraHeaders = {}) =>
    new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: '127.0.0.1',
          port: hubPort,
          path: '/portal/',
          method: 'GET',
          headers: {
            authorization: 'Basic ' + Buffer.from(':' + GATE).toString('base64'),
            ...extraHeaders,
          },
        },
        (res) => {
          let body = '';
          res.on('data', (chunk) => (body += chunk));
          res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
        },
      );
      req.on('error', reject);
      req.setTimeout(5_000, () => req.destroy(new Error('site-state probe timed out')));
      req.end();
    });

  let mitm;
  let hub;
  let client;
  try {
    mitm = await start_mitm(hubPort);

    const clientConfig = path.join(state, 'client.toml');
    fs.writeFileSync(
      clientConfig,
      `[client]\nnode_id = "camo-1"\nsocks_listen = "127.0.0.1:${socksPort}"\n\n` +
        `[[servers]]\nhub_id = "hub-a"\nurl = "https://127.0.0.1:${mitm.port}"\n` +
        `key_id = "c-1"\nsecret_file = "${path.join(state, 'camo-1.key').replace(/\\/g, '/')}"\n` +
        `gate_file = "${path.join(state, 'gate.key').replace(/\\/g, '/')}"\n\n` +
        `[router]\nfinal = "server"\n\n` +
        `[transport]\npage_load_prefix = true\n` +
        `extra_ca_files = ["${path.join(__dirname, 'camo-ca.pem').replace(/\\/g, '/')}"]\n`,
    );

    hub = spawn(EXE, ['hub', 'serve', '--config', hubConfig], {
      cwd: state,
      env: { ...process.env, RUST_LOG: process.env.CAMO_DUMP ? 'wsnet=debug' : 'wsnet=info' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let hubNoise = '';
    hub.stderr.on('data', (chunk) => {
      hubNoise += chunk.toString();
    });
    await sleep(1200);

    client = spawn(EXE, ['run', '--config', clientConfig], {
      cwd: state, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let clientNoise = '';
    client.stdout.on('data', () => {});
    client.stderr.on('data', (chunk) => {
      clientNoise += chunk.toString();
    });

    // Wait for the first decrypted request (the shell load), then hold the
    // window open for CAMO_SECS so carrier traffic accumulates.
    const deadline = Date.now() + 30_000;
    while (mitm.requests.length === 0 && Date.now() < deadline) {
      if (client.exitCode !== null) break;
      await sleep(200);
    }
    await sleep(CAMO_SECS * 1000);

    const requests = mitm.requests;
    console.log(`\n=== camo regression gate: ${requests.length} decrypted requests ===`);
    if (process.env.CAMO_DUMP) {
      for (const r of requests) {
        console.log(`\n-- ${r.method} ${r.target}`);
        for (const [n, v] of r.headers) console.log(`   ${n}: ${v}`);
      }
      if (hubNoise) console.log(`\n-- hub stderr --\n${hubNoise}`);
    }

    // Sample-size guards first: an empty log must fail loudly, not quietly pass.
    check(
      'the client reached the Hub through the mitm at all',
      requests.length > 0,
      requests.length > 0
        ? `${requests.length} decrypted request(s)`
        : client.exitCode !== null
          ? `the client exited early with code ${client.exitCode}: ${clientNoise.slice(-400)}`
          : `hub stderr: ${hubNoise.slice(-400)}`,
    );
    const shellRequests = requests.filter(
      (r) => r.headers.some(([n, v]) => n === 'sec-fetch-dest' && v === 'document'),
    );
    check(
      'the shell load shows up as a document navigation',
      shellRequests.length >= 1,
      `${shellRequests.length} document request(s)`,
    );
    check(
      'carrier traffic accumulated beyond the shell',
      requests.length >= 5,
      `${requests.length} request(s) in the ${CAMO_SECS}s window`,
    );

    // Assertion 1 (C1.1): the UA is the pinned browser string, not the product.
    const named = requests.filter((r) =>
      r.headers.some(([n, v]) => n === 'user-agent' && /wsnet/i.test(v)),
    );
    check('1. no user-agent carries the product name', named.length === 0,
      named.length > 0 ? `${named.length} request(s) still say "wsnet"` : '');

    // Assertion 2 (C2.2): every header NAME is a standard browser header. This
    // is the tightened form of the plan's "no bindproof first-line header": the
    // proof now travels inside `Cookie`, so the check that matters is that no
    // custom protocol header exists at all — the old `k=v;k=v` first line and
    // the old `x-wsnet-gate` would both fail this whitelist. A request whose
    // first header is `cookie` is the ordinary shape of a fetch that carries a
    // session cookie, which is exactly what the client now looks like.
    const KNOWN_HEADERS = new Set([
      'host', 'user-agent', 'accept', 'accept-language', 'accept-encoding',
      'content-type', 'content-length', 'cookie', 'authorization', 'referer',
      'origin', 'connection', 'upgrade-insecure-requests',
      'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-user',
      'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform',
    ]);
    const custom = requests.filter((r) =>
      r.headers.some(([n]) => !KNOWN_HEADERS.has(n)),
    );
    check('2. every header name is a standard browser header', custom.length === 0,
      custom.length > 0
        ? `first offender: ${custom[0].method} ${custom[0].target} carries ${custom[0].headers.map(([n]) => n).filter((n) => !KNOWN_HEADERS.has(n)).join(', ')}`
        : '');

    // Assertion 3 (C2.1): no gate header literal, no raw gate key anywhere.
    const gateHits = requests.filter((r) =>
      r.headers.some(([n, v]) => n.includes('x-wsnet-gate') || v.includes(GATE)),
    );
    check('3. no x-wsnet-gate literal and no raw gate key', gateHits.length === 0,
      gateHits.length > 0 ? `${gateHits.length} request(s) leak gate material` : '');

    // Assertion 7 (C1.2): the shell presents the navigation sec-fetch combo.
    const badFetch = shellRequests.filter(
      (r) => !r.headers.some(([n, v]) => n === 'sec-fetch-mode' && v === 'navigate'),
    );
    check('7. dest=document always rides mode=navigate', badFetch.length === 0,
      badFetch.length > 0 ? `${badFetch.length} document request(s) without mode=navigate` : '');

    // Assertion 8 (C2.3, client side): the jar minted on the shell is replayed
    // on later requests, and the bindproof rides along as a second pair — no
    // bespoke header, no plaintext `k=v;k=v` proof structure.
    const cookieValues = requests.flatMap((r) =>
      r.headers.filter(([n]) => n === 'cookie').map(([, v]) => v));
    const sidReplays = cookieValues.filter((v) => /(?:^|;\s*)sid=[0-9a-f]+/i.test(v));
    const proofReplays = cookieValues.filter((v) => /(?:^|;\s*)session=[A-Za-z0-9+/=]+/.test(v));
    check(
      '8. Cookie replays both the site sid and the opaque session proof',
      sidReplays.length > 0 && proofReplays.length > 0,
      `${cookieValues.length} cookie header(s), ${sidReplays.length} with sid, ${proofReplays.length} with the proof`,
    );

    // Assertions 9 & 10 (C2.3, Hub side): a stateful site issues a session
    // cookie and cache validators, then answers a conditional GET with 304.
    let first, second;
    try {
      first = await probe();
      const minted = (first.headers['set-cookie'] ?? [])
        .map((v) => v.split(';')[0]).find((v) => v.startsWith('sid='));
      second = first.headers.etag
        ? await probe({
            'if-none-match': first.headers.etag,
            ...(minted ? { cookie: minted } : {}),
          })
        : null;
    } catch (error) {
      first = { status: 0, headers: {}, error: String(error) };
    }
    const setCookies = first.headers['set-cookie'] ?? [];
    check(
      '9. shell answers carry Set-Cookie, ETag and Last-Modified',
      first.status === 200 &&
        setCookies.some((v) => /^sid=[0-9a-f]+/i.test(v)) &&
        /^"[0-9a-f]{64}"$/.test(first.headers.etag ?? '') &&
        Boolean(first.headers['last-modified']),
      `status=${first.status} set-cookie=${setCookies.join(' | ') || 'none'}` +
        ` etag=${first.headers.etag ?? 'none'} last-modified=${first.headers['last-modified'] ?? 'none'}` +
        (first.error ? ` ${first.error}` : ''),
    );
    check(
      '10. a matching If-None-Match returns a bodiless 304',
      second?.status === 304 && second.body.length === 0,
      `status=${second?.status ?? 'no probe'} body=${second?.body.length ?? '-'}B`,
    );

    skip('4. idle-window max_idle ≥ 10 s', 'enable with C3.1, capture ≥ 90 s');
    skip('5. uplink record-size entropy ≥ 4 bit', 'enable with C3.2');
    skip('6. ClientHello Chrome profile (GREASE/PQ/size/extension shape)',
      'enable with R4; rewrite the assertion, do not just change a threshold');
  } finally {
    client?.kill();
    hub?.kill();
    mitm?.shutdown();
    await sleep(200);
  }

  process.exit(failures > 0 ? 1 : 0);
})();
