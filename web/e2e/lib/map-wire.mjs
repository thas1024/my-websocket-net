// The wire-level helpers shared by the two mapped-service e2e tests.
//
// `test-map-service.mjs` replaces the arm with Node's own `fetch`/`WebSocket`
// and `test-map-background.mjs` uses the real extension arm inside an offscreen
// document. Everything *around* that arm is identical — the caller speaks raw
// HTTP/1.1 to a service stream, and a WebSocket test has to write its own
// masked frame — so the bytes live here once rather than in two copies that can
// drift apart.
import { waitForHub, stopFixture } from './fixture-process.cjs';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
// `lib/` is one level deeper than the tests that import it.
export const ROOT = path.resolve(HERE, '../../..');

// ---- the Hub fixture -------------------------------------------------------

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

export async function waitForPort(port, label, ms = 15000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (await portOpen(port)) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`timed out waiting for ${label} on :${port}`);
}

/// Starts the fixture Hub unless the caller supplied one. `web/e2e/hub-map.toml`
/// is two nodes and two `connect_service` grants, which is the whole
/// authorisation a mapped service needs.
export async function startHub(hubPort, { config = 'web/e2e/hub-map.toml' } = {}) {
  if (process.env.HUB_URL) return null;
  if (await portOpen(hubPort)) throw new Error(`Hub port ${hubPort} already occupied`);
  const binary = process.platform === 'win32' ? 'wsnet.exe' : 'wsnet';
  const exe = path.resolve(process.env.HUB_EXE ?? path.join(ROOT, 'target/debug', binary));
  const child = spawn(exe, ['hub', 'serve', '--config', config], {
    cwd: ROOT,
    env: { ...process.env, RUST_LOG: 'info' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', () => {});
  child.stderr.on('data', (data) => process.stderr.write(`[hub] ${data}`));
  try {
    await waitForHub(child, hubPort);
    return child;
  } catch (error) {
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      await stopFixture(child, 'Hub');
    }
    throw error;
  }
}

// ---- HTTP request/response over a service stream ---------------------------

/// A complete HTTP/1.1 request. The mapped service parses exactly this: request
/// line, CRLF headers, `Content-Length` body.
export function httpRequest(
  method,
  requestPath,
  { headers = {}, body = '', host = '127.0.0.1' } = {},
) {
  const lines = [`${method} ${requestPath} HTTP/1.1`, `Host: ${host}`];
  for (const [name, value] of Object.entries(headers)) lines.push(`${name}: ${value}`);
  const payload = Buffer.from(body);
  if (payload.length) lines.push(`Content-Length: ${payload.length}`);
  lines.push('Connection: close', '', '');
  return Buffer.concat([Buffer.from(lines.join('\r\n'), 'latin1'), payload]);
}

/// Binds the request writer to one authority. A test that claims to speak raw
/// HTTP/1.1 should name the port it dialled: `Host` carries the authority, and
/// the default `127.0.0.1` claimed port 80 while the target listened on 18799.
/// The mapped service drops this header and lets `fetch` re-derive it from the
/// target URL, so nothing downstream can observe the difference — this is about
/// the request being what it says it is, not about a behaviour under test.
export function requestWriter(authority) {
  return (method, requestPath, options = {}) =>
    httpRequest(method, requestPath, { host: authority, ...options });
}

export function parseResponse(bytes) {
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
export async function exchange(link, node, service, raw, onData) {
  const stream = link.openService(node, service, onData);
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

export function clientFrame(opcode, payload) {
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
export function takeFrame(buffer) {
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

export async function waitFor(predicate, label, ms = 8000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const value = predicate();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`timed out waiting for ${label}`);
}
