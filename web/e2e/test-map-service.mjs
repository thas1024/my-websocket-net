// End-to-end: a MAPPED service — the browser terminates HTTP/WS itself.
//
//   caller-1 --Open(Service{browser-map/local-web})--> Hub --> browser-map
//   browser-map: map-service.js parses `GET /path HTTP/1.1`, fetches
//                `target + path` through the arm, writes a complete HTTP/1.1
//                response back; a WebSocket upgrade gets a 101 it computed and
//                then framed byte relay.
//
// The arm is the only thing replaced: the MV3 worker's CORS-exempt fetch and its
// WebSocket are Node's own `fetch`/`WebSocket` here, because what is under test
// is the request/response shaping above the arm, plus the registration path
// (`session_hello_services`) through a real Hub. The extension itself is covered
// by test-exit-service.cjs / test-arm-protocol.cjs.
//
// Run (repo root):
//   node web/e2e/test-map-service.mjs                 # starts its own Hub
//   HUB_URL=ws://127.0.0.1:18702/ws node web/e2e/test-map-service.mjs

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as core from '../portal/pkg/wsnet_web.js';
import { SessionLink } from '../portal/session-link.js';
import { createBrowserServices } from '../portal/services.js';
import { startTarget, BLOB } from './lib/exit-target.cjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '../..');
const HUB_PORT = Number(process.env.HUB_PORT ?? 18702);
const TARGET_PORT = Number(process.env.MAP_TARGET_PORT ?? 18799);
const HUB = process.env.HUB_URL ?? `ws://127.0.0.1:${HUB_PORT}/ws`;
const PUBLISHER_PSK = '6d'.repeat(32); // web/e2e/map-1.key
const CALLER_PSK = '7e'.repeat(32); // web/e2e/caller-1.key
const NODE = 'browser-map';
const SERVICE = 'local-web';

let failures = 0;
function check(label, ok, detail) {
  console.log(`${ok ? '  ok  ' : ' FAIL '} ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}

// ---- Hub -------------------------------------------------------------------

function portOpen(port, host = '127.0.0.1') {
  return new Promise((resolve) => {
    const socket = net.connect({ port, host });
    socket.setTimeout(400);
    socket.once('connect', () => {
      socket.destroy();
      resolve(true);
    });
    socket.once('error', () => resolve(false));
    socket.once('timeout', () => {
      socket.destroy();
      resolve(false);
    });
  });
}

async function waitForPort(port, label, ms = 15000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (await portOpen(port)) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`timed out waiting for ${label} on :${port}`);
}

/// Starts the fixture Hub unless the caller supplied one. Its config is
/// `web/e2e/hub-map.toml`: two nodes and one `connect_service` grant, which is
/// the whole authorisation a mapped service needs.
async function startHub() {
  if (process.env.HUB_URL) return null;
  const exe = path.resolve(process.env.HUB_EXE ?? path.join(ROOT, 'target/debug/wsnet.exe'));
  const child = spawn(exe, ['hub', 'serve', '--config', 'web/e2e/hub-map.toml'], {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', () => {});
  child.stderr.on('data', (data) => process.stderr.write(`[hub] ${data}`));
  child.on('error', (error) => {
    console.error('Hub spawn:', error.message);
    process.exit(2);
  });
  await waitForPort(HUB_PORT, 'hub');
  return child;
}

// ---- the arm, in Node ------------------------------------------------------

/// What the MV3 worker does, expressed with Node's own primitives. `fetch` is
/// CORS-free here by construction — that is the extension's job in a browser,
/// not this module's.
const nodeArm = {
  async call(frame, body) {
    const res = await fetch(frame.addr, {
      method: frame.method || 'GET',
      headers: frame.headers || {},
      body: body && body.length ? body : undefined,
      redirect: 'manual',
      credentials: 'omit',
    });
    const bytes = new Uint8Array(await res.arrayBuffer());
    const headers = [];
    res.headers.forEach((value, name) => headers.push([name, value]));
    return { status: res.status, headers, body: bytes };
  },
  stream(frame, handlers) {
    const socket = new WebSocket(frame.addr);
    socket.binaryType = 'arraybuffer';
    socket.onopen = () => handlers.onMeta?.({ status: 101, headers: [] });
    socket.onmessage = (event) => {
      const bytes =
        typeof event.data === 'string'
          ? new TextEncoder().encode(event.data)
          : new Uint8Array(event.data);
      handlers.onData?.(bytes);
    };
    socket.onclose = () => handlers.onDone?.(null);
    socket.onerror = () => handlers.onDone?.('ws-error');
    return {
      send: (bytes) => {
        if (socket.readyState === WebSocket.OPEN) socket.send(bytes);
      },
      fin: () => {
        try {
          socket.close();
        } catch {
          /* already closing */
        }
      },
      reset: () => {
        try {
          socket.close();
        } catch {
          /* already closing */
        }
      },
    };
  },
};

// ---- HTTP request/response over a service stream ---------------------------

function httpRequest(method, requestPath, { headers = {}, body = '' } = {}) {
  const lines = [`${method} ${requestPath} HTTP/1.1`, `Host: 127.0.0.1:${TARGET_PORT}`];
  for (const [name, value] of Object.entries(headers)) lines.push(`${name}: ${value}`);
  const payload = Buffer.from(body);
  if (payload.length) lines.push(`Content-Length: ${payload.length}`);
  lines.push('Connection: close', '', '');
  return Buffer.concat([Buffer.from(lines.join('\r\n'), 'latin1'), payload]);
}

function parseResponse(bytes) {
  const buffer = Buffer.from(bytes);
  const text = buffer.toString('latin1');
  const end = text.indexOf('\r\n\r\n');
  if (end < 0) throw new Error('response has no head terminator');
  const lines = text.slice(0, end).split('\r\n');
  const status = Number(lines[0].split(' ')[1]);
  const headers = {};
  for (const line of lines.slice(1)) {
    const at = line.indexOf(':');
    if (at > 0) headers[line.slice(0, at).toLowerCase()] = line.slice(at + 1).trim();
  }
  return { status, headers, body: buffer.subarray(end + 4) };
}

/// Writes every byte (a short `send` is backpressure) and reads to EOF.
async function exchange(link, raw, onData) {
  const stream = link.openService(NODE, SERVICE, onData);
  const done = stream.done.then(
    (bytes) => bytes,
    (error) => {
      throw error;
    },
  );
  await stream.opened;
  let offset = 0;
  while (offset < raw.length) {
    const accepted = stream.send(raw.subarray(offset));
    if (accepted > 0) {
      offset += accepted;
      continue;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  stream.fin();
  return done;
}

// ---- WebSocket framing (client side) ---------------------------------------

function clientFrame(opcode, payload) {
  const body = Buffer.from(payload);
  const mask = crypto.randomBytes(4);
  const masked = Buffer.from(body);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i % 4];
  let head;
  if (masked.length < 126) {
    head = Buffer.from([0x80 | opcode, 0x80 | masked.length]);
  } else {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode;
    head[1] = 0x80 | 126;
    head.writeUInt16BE(masked.length, 2);
  }
  return Buffer.concat([head, mask, masked]);
}

/// Pulls server-to-client frames out of a growing buffer. Returns `null` until a
/// whole frame is present.
function takeFrame(buffer) {
  if (buffer.length < 2) return null;
  const opcode = buffer[0] & 0x0f;
  let length = buffer[1] & 0x7f;
  let offset = 2;
  if (length === 126) {
    if (buffer.length < 4) return null;
    length = buffer.readUInt16BE(2);
    offset = 4;
  } else if (length === 127) {
    if (buffer.length < 10) return null;
    length = Number(buffer.readBigUInt64BE(2));
    offset = 10;
  }
  if (buffer.length < offset + length) return null;
  return {
    opcode,
    payload: buffer.subarray(offset, offset + length),
    rest: buffer.subarray(offset + length),
  };
}

async function waitFor(predicate, label, ms = 8000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const value = predicate();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`timed out waiting for ${label}`);
}

// ---- the run ---------------------------------------------------------------

const hub = await startHub();
const target = await startTarget(TARGET_PORT);
console.log(`hub ${HUB} · target 127.0.0.1:${TARGET_PORT}`);

const targetBase = `http://127.0.0.1:${TARGET_PORT}`;
// Two services in one registration: the live one, and one whose target refuses
// every connection. Publishing both is the point — a catalogue is a list, and a
// broken entry must not take the working one down with it.
const published = [
  { name: SERVICE, kind: 'map', target: targetBase },
  { name: 'dead-web', kind: 'map', target: 'http://127.0.0.1:1' },
];
const map = createBrowserServices({
  services: published,
  log: (line) => console.log(`  [map] ${line}`),
  setState: () => {},
  isPaired: () => true,
  dial: nodeArm,
});

const publisher = new SessionLink({
  core,
  hubUrl: HUB,
  pskHex: PUBLISHER_PSK,
  keyId: 'm-1',
  nodeId: NODE,
  services: published,
  onLog: (line) => console.log(`  [pub] ${line}`),
  onState: (state) => console.log(`  [pub] ${state}`),
  onInboundOpen: map.handleInboundOpen,
});
await publisher.connect();

const caller = new SessionLink({
  core,
  hubUrl: HUB,
  pskHex: CALLER_PSK,
  keyId: 'c-1',
  nodeId: 'caller-1',
  onLog: (line) => console.log(`  [call] ${line}`),
  onState: (state) => console.log(`  [call] ${state}`),
});
await caller.connect();

// 1. plain GET
{
  const response = parseResponse(await exchange(caller, httpRequest('GET', '/')));
  check('GET / -> 200', response.status === 200, `status ${response.status}`);
  check(
    'GET / body came from the mapped target',
    response.body.toString('utf8').includes('<title>arm harness</title>'),
    `${response.body.length} bytes`,
  );
  check(
    'response is close-delimited',
    /close/.test(response.headers.connection || ''),
    `connection: ${response.headers.connection}`,
  );
  check(
    'content-length matches the body',
    Number(response.headers['content-length']) === response.body.length,
    `${response.headers['content-length']} vs ${response.body.length}`,
  );
}

// 2. POST with a body and a custom header
{
  const body = JSON.stringify({ hello: 'map' });
  const response = parseResponse(
    await exchange(
      caller,
      httpRequest('POST', '/echo', {
        headers: { 'Content-Type': 'application/json', 'X-Arm-Test': 'map-1' },
        body,
      }),
    ),
  );
  const echoed = JSON.parse(response.body.toString('utf8'));
  check('POST /echo -> 200', response.status === 200, `status ${response.status}`);
  check('POST method survived', echoed.method === 'POST', echoed.method);
  check('POST body survived', echoed.body === body, `${echoed.bytes} bytes`);
  check('custom header survived', echoed.custom === 'map-1', String(echoed.custom));
  check(
    'content-type survived',
    echoed.contentType === 'application/json',
    String(echoed.contentType),
  );
}

// 3. binary response, byte for byte
{
  const response = parseResponse(await exchange(caller, httpRequest('GET', '/blob')));
  check('GET /blob -> 200', response.status === 200, `status ${response.status}`);
  check(
    'binary body is intact',
    response.body.length === BLOB.length && response.body.equals(BLOB),
    `${response.body.length} bytes`,
  );
}

// 4. target 404 is passed through, not invented
{
  const response = parseResponse(await exchange(caller, httpRequest('GET', '/missing')));
  check('GET /missing -> 404 from the target', response.status === 404, `status ${response.status}`);
}

// 5. a large body exercises the write-retry path (flow credit is not unlimited)
{
  const body = 'x'.repeat(200 * 1024);
  const response = parseResponse(
    await exchange(
      caller,
      httpRequest('POST', '/echo', {
        headers: { 'Content-Type': 'text/plain' },
        body,
      }),
    ),
  );
  const echoed = JSON.parse(response.body.toString('utf8'));
  check('200 KiB POST survives intact', echoed.bytes === body.length, `${echoed.bytes} bytes`);
}

// 6. an unpublished name is refused at Open, not served
{
  let refused = false;
  const stream = caller.openService(NODE, 'not-published');
  // Both promises reject on a refusal; leaving `done` unobserved would be an
  // unhandled rejection that kills the run before the remaining checks.
  const done = stream.done.catch(() => null);
  try {
    await stream.opened;
  } catch {
    refused = true;
  }
  await done;
  check('unknown service name is refused', refused);
}

// 7. WebSocket: 101 computed here, then frames both ways
{
  const key = crypto.randomBytes(16).toString('base64');
  const expected = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');

  let received = Buffer.alloc(0);
  const stream = caller.openService(NODE, SERVICE, (chunk) => {
    received = Buffer.concat([received, Buffer.from(chunk)]);
  });
  const done = stream.done.catch(() => null);
  await stream.opened;

  const handshake = Buffer.from(
    `GET /ws HTTP/1.1\r\nHost: 127.0.0.1:${TARGET_PORT}\r\n` +
      'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
      `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    'latin1',
  );
  let offset = 0;
  while (offset < handshake.length) {
    const accepted = stream.send(handshake.subarray(offset));
    if (accepted > 0) offset += accepted;
    else await new Promise((resolve) => setTimeout(resolve, 10));
  }

  const headEnd = await waitFor(() => {
    const at = received.indexOf('\r\n\r\n');
    return at >= 0 ? at : null;
  }, '101 response head');
  const head = received.subarray(0, headEnd).toString('latin1');
  received = received.subarray(headEnd + 4);

  check('upgrade answered 101', /^HTTP\/1\.1 101 /.test(head), head.split('\r\n')[0]);
  check(
    'accept key is computed, not copied',
    head.toLowerCase().includes(`sec-websocket-accept: ${expected.toLowerCase()}`),
    expected,
  );

  const echo = 'hello-over-map';
  stream.send(clientFrame(0x1, Buffer.from(echo, 'utf8')));
  const frame = await waitFor(() => takeFrame(received), 'echoed frame');
  check('WS payload echoed', frame.payload.toString('utf8') === echo, frame.payload.toString('utf8'));
  check(
    'WS arrives as binary (the arm loses the text/binary bit)',
    frame.opcode === 0x2,
    `opcode ${frame.opcode}`,
  );
  stream.fin();
  await done;
}

// 8. a target that refuses the connection is a 502, not a hang
{
  let status = 0;
  try {
    const stream = caller.openService(NODE, 'dead-web');
    const done = stream.done;
    await stream.opened;
    stream.send(httpRequest('GET', '/'));
    stream.fin();
    status = parseResponse(await done).status;
  } catch (error) {
    status = -1;
    console.log(`  [dead] ${error.message}`);
  }
  check('unreachable target -> 502', status === 502, `status ${status}`);
}

publisher.close();
caller.close();
target.close();
hub?.kill();

if (failures) {
  console.error(`MAP E2E FAILED: ${failures} check(s)`);
  process.exit(1);
}
console.log('E2E OK: mapped service served HTTP and WebSocket through a real Hub');
process.exit(0);
