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
//  11. `Host` is the first header on >=95% of requests            (R1-a)
//  12. UA-CH trio present, version matches the UA                 (R1-b)
//  12c. no connection-specific headers on any request              (h2)
//  14. the 401 challenge names no product                         (R1-c)
//  16. carrier fetch context is same-origin, distinct from navigation
//  15. the /enter 303 fragment is a short-lived ticket, not the raw
//      deployment gate key                                       (R1-d)
//   4. idle-window max_idle ≥ 10 s                              (C3.1 / R2)
//      Enabled with R2's dual clocks. Enforced on real request timestamps with
//      the pre-existing sample guards; never by lowering the 10 s line.
//  4b. no fixed 20 s metronome (20 s gap clustering + max_idle ≥ 30 s)  (R2)
//      Companion guard that ADDS discriminating power to 4 without loosening
//      it: the pre-fix 20 s metronome (max_gap 20.007 s) already cleared 4's
//      10 s line, so 4 alone cannot tell it from R2's 45–75 s jitter (54.052 s).
//      The 30 s line is a NEW tightening guard from that before/after baseline,
//      NOT a change to 4's 10 s acceptance. 4/4b guard HTTP request timestamps
//      only and are NOT sufficient evidence for R2 acceptance.
// DEFERRED (evidence physically impossible in a 90–120 s idle window):
//  13. reconnect spacing has no stable period (needs >=5 real reconnects in a
//      >=250 s window; no disconnect may be manufactured to collect them).
// Skipped with TODOs until their batch lands (do NOT weaken, tighten only):
//   5. uplink record-size entropy ≥ 4 bit     (C3.2)
//   6. ClientHello matches the Chrome profile (GREASE + PQ + 18-19 ext) (C4)
//      NB: real Chromium 156 yields 3/3 distinct JA3s in one process, so a
//      "JA3 unique count == 1" gate is NOT a goal. See §3.2 of the plan:
//      docs/CAMO-REMEDIATION-PLAN.md.
//  12c is ENABLED above (h2 follow-up), not deferred into this list.
//  4b is ENABLED above (R2 companion to 4), not deferred into this list.
//
// Run (repo root):  node web/e2e/test-camo-regression.cjs
// Prereq: cargo build -p wsnet --offline
// Optional: CAMO_SECS (capture window, default 90). The C3 idle/entropy gates
// cannot produce a stable distribution from a 25 s sample, so the default is
// already long enough for assertions 4/5 to be opened without re-tuning.
//
// Capture profile (round4 review §2(c) / §5.2 N1 "fix the ruler first"):
//   CAMO_PROFILE=idle|active|reconnect, or --capture-profile=<name>.
//   Default is idle, so every existing invocation (run.sh, the four idle
//   captures, the deployed-idle capture) keeps byte-identical behaviour.
// Assertions 4 / 4b are IDLE-ONLY metronome guards. In a saturated active
// window the maximum request gap is necessarily small, so enforcing them
// there produces a systematic spurious FAIL (active-r4-gate.log:4777-4778,
// ACTIVE_GATE_EXIT=1). On a non-idle profile they are reported as
// PROFILE_N/A instead. Both the 10 s line (4) and the 30 s / cluster
// tightening (4b) are UNCHANGED and still fully enforced on idle.
// A profile-skipped assertion is NEVER counted as a pass: the measured
// numbers are printed, and verdict.py records DEFERRED / PROFILE_N/A, which
// hard-blocks the view from being called "正常". This is a ruler fix only —
// NO assertion, threshold or timeout is relaxed.

const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { assertRunning, waitForHub, stopFixture } = require('./lib/fixture-process.cjs');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { createHash, randomUUID } = require('node:crypto');

const ROOT = path.resolve(__dirname, '../..');
const nativeName = process.platform === 'win32' ? 'wsnet.exe' : 'wsnet';
const EXE = path.resolve(process.env.HUB_EXE ?? path.join(ROOT, 'target/debug', nativeName));
const CAMO_SECS = Number(process.env.CAMO_SECS ?? 90);
// Only change the two generated configs. Keep the window and checks identical.
const lengthPrivacy = process.argv.includes('--length-privacy');
console.log(`length_privacy=${lengthPrivacy}`);
if (!Number.isSafeInteger(CAMO_SECS) || CAMO_SECS < 90 || CAMO_SECS * 1000 > 0x7fffffff) {
  console.error('CAMO_SECS must be a whole number of seconds from 90 to 2147483');
  process.exit(2);
}
// Profile is a ruler annotation, not an assertion switch. Default idle keeps
// every pre-existing invocation on exactly the same code path.
const PROFILE_ARG = process.argv.slice(2).find(
  (a) => a.startsWith('--capture-profile='));
const CAMO_PROFILE = (PROFILE_ARG
  ? PROFILE_ARG.slice('--capture-profile='.length)
  : (process.env.CAMO_PROFILE ?? 'idle')).toLowerCase();
const PROFILE_KNOWN = ['idle', 'active', 'reconnect'];
if (!PROFILE_KNOWN.includes(CAMO_PROFILE)) {
  console.error(`unknown capture profile: ${CAMO_PROFILE} ` +
    `(expected ${PROFILE_KNOWN.join('|')})`);
  process.exit(2);
}
const IS_IDLE_PROFILE = CAMO_PROFILE === 'idle';
const GATE = 'gate-' + randomUUID();
const PSK = '5a'.repeat(32);
// Optional evidence export for the three-view verdict loop. Default OFF so the
// gate keeps producing zero files in the regular e2e batch.
const EXPORTER = process.env.CAMO_EXPORT_DIR
  ? require('./lib/camo-export.cjs')(process.env.CAMO_EXPORT_DIR)
  : null;

const binaryHash = () => createHash('sha256').update(fs.readFileSync(EXE)).digest('hex');
const exeSha256 = binaryHash();
console.log(`fixture exe_sha256=${exeSha256}`);
let failures = 0;
let passed = 0;
let skipped = 0;
let deferred = 0;
function check(label, ok, detail = '') {
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${detail ? ` — ${detail}` : ''}`);
  if (ok) passed += 1;
  else failures += 1;
}
function skip(label, todo) {
  skipped += 1;
  console.log(`  skip  ${label} — TODO: ${todo}`);
}
// Evidence is physically unavailable in this window. Explicitly NOT a pass:
// the verdict records DEFERRED and refuses to call a view closed.
function defer(label, why) {
  deferred += 1;
  console.log(`  DEFER ${label} — ${why}`);
}
// Profile-inapplicable: print the measured numbers, count NEITHER a pass NOR
// a failure. The matching profile must still be captured separately; the
// verdict keeps the item DEFERRED / PROFILE_N/A so no view can close on it.
let profileSkips = 0;
function profileSkip(label, detail) {
  profileSkips += 1;
  console.log(`  N/A  ${label} — [profile-inapplicable: ` +
    `capture_profile=${CAMO_PROFILE}] ${detail}`);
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
      const conn = EXPORTER ? EXPORTER.bindHttp(upstream) : null;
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
          const record = { t: Date.now(), method, target, headers };
          requests.push(record);
          if (EXPORTER) EXPORTER.request(conn, record);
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
    if (!EXPORTER) {
      const shutdown = () => server.close();
      resolve({ port: server.address().port, requests, shutdown });
      return;
    }
    // Evidence mode adds a plain TCP tee in front of the TLS server. The tee is
    // the only place that can see the raw TLS records (Node's TLS server takes
    // over the underlying socket's data events), and it mirrors the production
    // proxy.mjs rig: client --TLS--> tee --TCP--> TLS terminator --HTTP--> Hub.
    const live = new Set();
    const tee = net.createServer((clientRaw) => {
      const conn = EXPORTER.newConnection();
      const tlsSock = net.connect(server.address().port, '127.0.0.1');
      live.add(clientRaw);
      live.add(tlsSock);
      clientRaw.on('data', (chunk) => {
        EXPORTER.wire(conn, 'C>S', chunk);
        tlsSock.write(chunk);
      });
      tlsSock.on('data', (chunk) => {
        EXPORTER.wire(conn, 'S>C', chunk);
        clientRaw.write(chunk);
      });
      const closeBoth = () => {
        clientRaw.destroy();
        tlsSock.destroy();
        live.delete(clientRaw);
        live.delete(tlsSock);
      };
      clientRaw.on('error', closeBoth);
      tlsSock.on('error', closeBoth);
      clientRaw.on('close', closeBoth);
      tlsSock.on('close', closeBoth);
    });
    tee.listen(0, '127.0.0.1', () => {
      const shutdown = () => {
        for (const socket of live) socket.destroy();
        tee.close();
        server.close();
      };
      resolve({ port: tee.address().port, requests, shutdown });
    });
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
      (lengthPrivacy ? '[server.length_privacy]\nmax_padding_bytes = 512\nmax_bytes_per_sec = 4096\n\n' : '') +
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

  // A probe with caller-supplied headers (no gate credential), for the
  // unauthenticated 401 challenge. Like `probe`, it bypasses the mitm so it
  // never enters the decrypted client-traffic sample.
  const rawProbe = (requestPath, headers = {}) =>
    new Promise((resolve, reject) => {
      const req = http.request(
        { host: '127.0.0.1', port: hubPort, path: requestPath, method: 'GET', headers },
        (res) => {
          let body = '';
          res.on('data', (chunk) => (body += chunk));
          res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
        },
      );
      req.on('error', reject);
      req.setTimeout(5_000, () => req.destroy(new Error('challenge probe timed out')));
      req.end();
    });

  // A real WebSocket upgrade probe. This is how the carrier's query credential
  // has to be tested: a plain `GET /ws` is answered with the failure appearance
  // by the handler itself (a non-upgrade request is not a carrier), so a status
  // code alone cannot distinguish "gate refused" from "handler refused". Only a
  // `101` proves the middleware let it through.
  const upgradeProbe = (requestPath, headers = {}) =>
    new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: '127.0.0.1', port: hubPort, path: requestPath, method: 'GET',
          headers: {
            upgrade: 'websocket',
            connection: 'Upgrade',
            'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
            'sec-websocket-version': '13',
            ...headers,
          },
        },
        (res) => {
          res.resume();
          resolve({ status: res.statusCode, headers: res.headers });
        },
      );
      req.on('upgrade', (res, socket) => {
        socket.destroy();
        resolve({ status: res.statusCode, headers: res.headers });
      });
      req.on('error', reject);
      req.setTimeout(5_000, () => req.destroy(new Error('upgrade probe timed out')));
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
        (lengthPrivacy ? 'padding_shape = "grouped"\npadding_max_bytes = 512\n' : '') +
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
    await waitForHub(hub, hubPort);

    client = spawn(EXE, ['run', '--config', clientConfig], {
      cwd: state, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let clientNoise = '';
    client.stdout.on('data', () => {});
    client.stderr.on('data', (chunk) => {
      clientNoise += chunk.toString();
    });

    await once(client, 'spawn');
    // Wait for the first decrypted request (the shell load), then hold the
    // window open for CAMO_SECS so carrier traffic accumulates.
    const deadline = Date.now() + 30_000;
    while (mitm.requests.length === 0 && Date.now() < deadline) {
      assertRunning(client, 'capture client');
      assertRunning(hub, 'capture Hub');
      await sleep(200);
    }
    // Observe both processes for the full window, even after enough requests
    // have arrived. A signal can leave exitCode null.
    const windowEnd = performance.now() + CAMO_SECS * 1000;
    do {
      await sleep(Math.min(250, windowEnd - performance.now()));
      assertRunning(client, 'capture client');
      assertRunning(hub, 'capture Hub');
    } while (performance.now() < windowEnd);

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

    // API fetches have an empty destination and do not claim user navigation.
    // Only POST sends Origin; an origin-only referrer carries no private URL.
    const apiRequests = requests.filter(r => !r.headers.some(([n, v]) =>
      n === 'sec-fetch-dest' && ['document', 'style', 'script', 'image'].includes(v)));
    const badContext = apiRequests.filter(r => {
      const headers = new Map(r.headers);
      const origin = new URL('https://' + headers.get('host')).origin;
      return headers.get('sec-fetch-dest') !== '' ||
        headers.get('sec-fetch-mode') !== 'cors' ||
        headers.get('sec-fetch-site') !== 'same-origin' ||
        !headers.has('accept-language') || headers.get('referer') !== origin + '/' ||
        (r.method === 'POST' ? headers.get('origin') !== origin : headers.has('origin')) ||
        headers.has('sec-fetch-user') || headers.has('upgrade-insecure-requests');
    });
    check('16. API requests carry a consistent same-origin fetch context',
      apiRequests.length > 0 && badContext.length === 0,
      `${apiRequests.length} API request(s), ${badContext.length} invalid context(s)`);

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

    // Assertion 11 (R1-a): the 2026-11-04 capture had `cookie` first on
    // 671/675 requests; real Chromium put `host` first on 7/7 (plan §3.2).
    const firstNames = requests.map((r) => r.headers[0]?.[0] ?? '<none>');
    const hostFirst = firstNames.filter((name) => name === 'host').length;
    const firstCounts = firstNames.reduce((acc, name) => {
      acc[name] = (acc[name] ?? 0) + 1;
      return acc;
    }, {});
    check(
      '11. Host is the first header on >=95% of requests',
      hostFirst / requests.length >= 0.95,
      `${hostFirst}/${requests.length} host-first; first=${JSON.stringify(firstCounts)}`,
    );

    // Assertion 12 (R1-b): client hints must be present AND must not declare a
    // version different from the pinned UA — a "false declaration" is explicitly
    // forbidden by plan §4 R1-b. `accept-encoding` is deliberately NOT required:
    // the client has no decompression feature, so claiming it would break the
    // carrier decode (plan §9). `connection` is deliberately NOT required: the
    // production front end negotiates h2, where it is forbidden; 12c forbids it.
    const hintNames = ['sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform'];
    const hintCounts = hintNames.map((name) => [
      name,
      requests.filter((r) => r.headers.some(([n]) => n === name)).length,
    ]);
    check(
      '12. UA-CH trio is present on >=95% of requests',
      hintCounts.every(([, count]) => count / requests.length >= 0.95),
      hintCounts.map(([name, count]) => `${name}=${count}/${requests.length}`).join(' '),
    );
    const uaValue = requests.flatMap((r) =>
      r.headers.filter(([n]) => n === 'user-agent').map(([, v]) => v))[0] ?? '';
    const uaMajor = /Chrome\/(\d+)/.exec(uaValue)?.[1];
    const hintValues = requests.flatMap((r) =>
      r.headers.filter(([n]) => n === 'sec-ch-ua').map(([, v]) => v));
    check(
      '12b. sec-ch-ua major version matches the pinned User-Agent',
      Boolean(uaMajor) && hintValues.length > 0 &&
        hintValues.every((v) => v.includes(`v="${uaMajor}"`)),
      `UA major=${uaMajor ?? 'none'}; ${hintValues.length} sec-ch-ua value(s)` +
        (hintValues[0] ? `; first=${hintValues[0]}` : ''),
    );

    // Assertion 12c (R1 follow-up): production nginx negotiates h2, where
    // `Connection` is forbidden (RFC 9113 §8.2.2) and hyper strips it with a
    // warn per request. This gate is HTTP/1.1, so passing it proves the header
    // is gone at the source, not merely stripped later. `transfer-encoding`,
    // `upgrade` and `te` are excluded: chunked uplink frames may legitimately
    // use them on HTTP/1.1.
    const FORBIDDEN_CONN_HEADERS = new Set([
      'connection', 'keep-alive', 'proxy-connection',
    ]);
    const connHeaders = requests.filter((r) =>
      r.headers.some(([n]) => FORBIDDEN_CONN_HEADERS.has(n)));
    check(
      '12c. no connection-specific headers on any request (h2-safe)',
      connHeaders.length === 0,
      connHeaders.length > 0
        ? `${connHeaders.length} request(s) still carry ${[...FORBIDDEN_CONN_HEADERS].join('/')}`
        : `${requests.length} request(s) checked`,
    );

    // Assertion 14 (R1-c): an unauthenticated probe must not learn the product
    // name from the Basic challenge.
    let challenge;
    try {
      challenge = await rawProbe('/enter');
    } catch (error) {
      challenge = { status: 0, headers: {}, error: String(error) };
    }
    const wwwAuth = challenge.headers['www-authenticate'] ?? '';
    check(
      '14. the unauthenticated 401 names a neutral realm',
      challenge.status === 401 && /^Basic realm="[^"]+"/.test(wwwAuth) &&
        !/wsnet/i.test(wwwAuth),
      `status=${challenge.status} www-authenticate=${wwwAuth || 'none'}` +
        (challenge.error ? ` ${challenge.error}` : ''),
    );

    // Assertion 15 (R1-d): /enter mints a short-lived ticket, not the raw key.
    // Two entries must differ (fresh sid), neither fragment may contain the
    // deployment key, and the ticket must be accepted on both browser
    // presentations — `Basic` on an ordinary request and `?gate=` on the carrier
    // upgrade path — while a tampered tag gets the failure appearance. Expiry
    // itself is pinned by the Hub and crypto unit tests on a real numeric clock;
    // this pins what the wire actually shows.
    try {
      const basic = 'Basic ' + Buffer.from(':' + GATE).toString('base64');
      const first = await rawProbe('/enter', { authorization: basic });
      const second = await rawProbe('/enter', { authorization: basic });
      const frag = (loc) => {
        const index = loc.indexOf('#gate=');
        return index === -1 ? null : loc.slice(index + '#gate='.length);
      };
      const t1 = frag(first.headers.location ?? '');
      const t2 = frag(second.headers.location ?? '');
      const short = (s) => require('node:crypto').createHash('sha256').update(s).digest('hex').slice(0, 12);
      let detail = `status=${first.status}/${second.status}`;
      let ok15 =
        first.status === 303 && second.status === 303 && t1 !== null && t2 !== null &&
        t1 !== t2 && !first.headers.location.includes(GATE) &&
        !second.headers.location.includes(GATE);
      if (ok15) {
        detail += ` frag1=${short(t1)}(${t1.length}B) frag2=${short(t2)}(${t2.length}B)`;
        // The ticket is accepted as `Basic` on an ordinary request, and as the
        // upgrade query credential — a real `101`, since a plain `GET /ws` is
        // answered with the failure appearance even for a valid credential.
        const asBasic = await rawProbe('/portal/', {
          authorization: 'Basic ' + Buffer.from(':' + t1).toString('base64'),
        });
        const asQuery = await upgradeProbe('/ws?gate=' + encodeURIComponent(t1));
        const forgedTag = t1.slice(0, -1) + (t1.endsWith('0') ? '1' : '0');
        const rejected = await rawProbe('/portal/', {
          authorization: 'Basic ' + Buffer.from(':' + forgedTag).toString('base64'),
        });
        ok15 = asBasic.status === 200 && asQuery.status === 101 && rejected.status === 404;
        detail += ` basic=${asBasic.status} query=${asQuery.status} forged=${rejected.status}`;
      }
      check('15. /enter 303 fragment is a short-lived ticket, not the raw gate key', ok15, detail);
    } catch (error) {
      check('15. /enter 303 fragment is a short-lived ticket, not the raw gate key', false, String(error));
    }
    // Assertion 4 (C3.1 / R2): the quiet window must contain a real silence,
    // not the old 1 Hz metronome or any shorter fixed period. The sample guards
    // above (`requests.length > 0` and `>= 5`) stay in force; a window with no
    // gaps at all fails here instead of vacuously passing.
    const gaps = requests.slice(1).map((r, i) => r.t - requests[i].t);
    const maxIdleMs = gaps.length > 0 ? Math.max(...gaps) : 0;
    if (IS_IDLE_PROFILE) {
      check(
        '4. idle-window max_idle ≥ 10 s',
        gaps.length > 0 && maxIdleMs >= 10_000,
        `max_gap=${(maxIdleMs / 1000).toFixed(2)}s over ${requests.length} requests / ${CAMO_SECS}s` +
          (gaps.length === 0 ? ' (no gap samples: sample guard fired)' : ''),
      );
    } else {
      // Ruler fix only: the 10 s line is untouched, merely inapplicable here.
      profileSkip(
        '4. idle-window max_idle ≥ 10 s',
        `max_gap=${(maxIdleMs / 1000).toFixed(2)}s over ${requests.length} requests / ${CAMO_SECS}s;` +
          ' idle-only guard still enforced verbatim on capture_profile=idle;' +
          ' 10 s line UNCHANGED',
      );
    }

    // Assertion 4b (R2 companion): assertion 4 alone accepts the pre-fix
    // fixed-20 s metronome (max_gap 20.007 s already clears the 10 s line).
    // 4b only ADDS discriminating power, never loosens 4. It reuses the same
    // `gaps` array (no re-reading of requests) and adds three tightening
    // conditions: a real >=3-gap sample (0-sample guard: no evidence never
    // passes), 20 s gap clustering below half, and max_idle >= 30 s. NOTE:
    // 30 s is a NEW tightening guard derived from the observed before/after
    // baseline (pre 20.007 s, post 54.052 s) — it is the explicit "the 20 s
    // metronome is gone" guard and is NOT a change to assertion 4's 10 s
    // acceptance line.
    const clusterCount = gaps.filter((g) => g >= 18_000 && g <= 22_000).length;
    const clusterFraction = gaps.length > 0 ? clusterCount / gaps.length : 0;
    if (IS_IDLE_PROFILE) {
      check(
        '4b. no fixed 20 s metronome (gap clustering + max_idle ≥ 30 s)',
        gaps.length >= 3 && clusterFraction < 0.5 && maxIdleMs >= 30_000,
        `gaps=${gaps.length} clustered@20s±10%=${clusterCount} ` +
          `cluster_frac=${clusterFraction.toFixed(3)} ` +
          `max_gap=${(maxIdleMs / 1000).toFixed(2)}s window=${CAMO_SECS}s` +
          ' [30 s guard: pre 20.007 s / post 54.052 s; NEW tightening, NOT 4\'s 10 s line]' +
          (gaps.length < 3 ? ' (no real gap sample: 0-sample guard fired)' : ''),
      );
    } else {
      profileSkip(
        '4b. no fixed 20 s metronome (gap clustering + max_idle ≥ 30 s)',
        `gaps=${gaps.length} clustered@20s±10%=${clusterCount} ` +
          `cluster_frac=${clusterFraction.toFixed(3)} ` +
          `max_gap=${(maxIdleMs / 1000).toFixed(2)}s window=${CAMO_SECS}s;` +
          ' 30 s / cluster tightening UNCHANGED on capture_profile=idle',
      );
    }

    // 4 and 4b are regression guards on HTTP request timestamps only. They are
    // NOT sufficient evidence for R2 acceptance: V1-5 / V1-5b must come from
    // verdict.py on the SAME capture profile (per-connection TLS silence
    // median), which is a different metric. This gate does NOT replace the
    // verdict; a green 4/4b never closes a view on its own. On a non-idle
    // profile 4/4b are PROFILE_N/A (see profileSkip above), never passes.
    //
    // Assertion 13 (R2 / C3.1): reconnect spacing must not be a stable period.
    // The plan demands >= 5 REAL reconnect samples from a >= 250 s window and
    // forbids manufacturing disconnects to collect them. A 90–150 s capture
    // window (any profile) physically cannot supply that, so it is DEFERRED
    // (not passed) here; the reconnect profile is captured separately with
    // --capture-profile reconnect and a >=250 s window. The verdict keeps
    // V3-6 DEFERRED until that evidence exists.
    defer(
      '13. reconnect spacing has no stable period',
      `needs >=5 real reconnect samples in a >=250 s window; ` +
        `this ${CAMO_PROFILE} window is ${CAMO_SECS}s` +
        ' and no disconnect was manufactured (plan §4 R2 A5)',
    );
    skip('5. uplink record-size entropy ≥ 4 bit', 'enable with C3.2');
    skip('6. ClientHello Chrome profile (GREASE/PQ/size/extension shape)',
      'enable with R4; rewrite the assertion, do not just change a threshold');
  } finally {
    const stopped = await Promise.allSettled([
      stopFixture(client, 'capture client'),
      stopFixture(hub, 'capture Hub'),
    ]);
    mitm?.shutdown();
    const errors = stopped.filter(result => result.status === 'rejected');
    if (errors.length) {
      throw new AggregateError(errors.map(result => result.reason), 'capture fixture failed');
    }
    if (EXPORTER) {
      EXPORTER.finish();
      console.log(`\n=== exported capture evidence: ${EXPORTER.dir} ===`);
    }
  }

  if (binaryHash() !== exeSha256) {
    console.error('Fixture executable changed during the capture');
    process.exit(2);
  }
  // Explicit profile/provenance line for the evidence ledger. profile_skips
  // are inapplicable assertions, NOT passes: they must never be reported as
  // "gate all green" and the matching profile still has to be captured.
  console.log(`\ncapture_profile=${CAMO_PROFILE} window=${CAMO_SECS}s ` +
    `profile_skips=${profileSkips} failures=${failures} ` +
    `passed=${passed} skipped=${skipped} deferred=${deferred}`);
  process.exit(failures > 0 ? 1 : 0);
})();
