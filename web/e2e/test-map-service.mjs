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

import crypto from 'node:crypto';
import { stopFixture } from './lib/fixture-process.cjs';

import * as core from '../portal/pkg/wsnet_web.js';
import { SessionLink } from '../portal/session-link.js';
import { createBrowserServices } from '../portal/services.js';
import { startTarget, BLOB } from './lib/exit-target.cjs';
import {
  clientFrame,
  exchange,
  parseResponse,
  requestWriter,
  startHub,
  takeFrame,
  waitFor,
} from './lib/map-wire.mjs';

const HUB_PORT = Number(process.env.HUB_PORT ?? 18702);
const TARGET_PORT = Number(process.env.MAP_TARGET_PORT ?? 18799);
// Every request carries the authority the target actually listens on.
const request = requestWriter(`127.0.0.1:${TARGET_PORT}`);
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

// ---- the run ---------------------------------------------------------------

const hub = await startHub(HUB_PORT);
let target;
try {
  target = await startTarget(TARGET_PORT);
  await exerciseMapping();
} finally {
  target?.close();
  await stopFixture(hub, 'mapping Hub');
}

async function exerciseMapping() {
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
    const response = parseResponse(await exchange(caller, NODE, SERVICE, request('GET', '/')));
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
        NODE,
        SERVICE,
        request('POST', '/echo', {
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
    const response = parseResponse(
      await exchange(caller, NODE, SERVICE, request('GET', '/blob')),
    );
    check('GET /blob -> 200', response.status === 200, `status ${response.status}`);
    check(
      'binary body is intact',
      response.body.length === BLOB.length && response.body.equals(BLOB),
      `${response.body.length} bytes`,
    );
  }

  // 4. target 404 is passed through, not invented
  {
    const response = parseResponse(
      await exchange(caller, NODE, SERVICE, request('GET', '/missing')),
    );
    check('GET /missing -> 404 from the target', response.status === 404, `status ${response.status}`);
  }

  // 5. a large body exercises the write-retry path (flow credit is not unlimited)
  {
    const body = 'x'.repeat(200 * 1024);
    const response = parseResponse(
      await exchange(
        caller,
        NODE,
        SERVICE,
        request('POST', '/echo', {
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
      stream.send(request('GET', '/'));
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
}

if (failures) {
  console.error(`MAP E2E FAILED: ${failures} check(s)`);
  process.exit(1);
}
console.log('E2E OK: mapped service served HTTP and WebSocket through a real Hub');
process.exit(0);
