// A tiny target + harness for the exit-arm tests.
//
// The arm can only be trusted to do three things, so the target does exactly
// three things: echo a request (method, headers, body), return a 256-byte blob
// with every byte value in it, and echo WebSocket frames.
//
// The harness page also carries `window.__arm(frame, bodyB64)`, which speaks to
// the content script the same way `web/portal/main.js` does — so a test can
// drive the arm without a Hub, a wasm client, or the portal UI.
const crypto = require('node:crypto');
const http = require('node:http');

const BLOB = Buffer.from(Array.from({ length: 256 }, (_, i) => i));

const DRIVER = `
window.__arm = (frame, bodyB64) =>
  new Promise((resolve) => {
    const ARM = 'wsnet-exit-arm';
    const sid = Math.floor(Math.random() * 1e9);
    const parts = [];
    let meta = null;
    const onMsg = (ev) => {
      const d = ev.data;
      if (!d || d.source !== ARM) return;
      const p = d.payload;
      if (p.stream_id !== sid) return;
      if (p.op === 'META') meta = { status: p.status, headers: p.headers || [] };
      // Decode each chunk on its own: concatenating base64 strings and decoding
      // once is not the same thing, and silently shifts the bytes.
      else if (p.op === 'DATA') parts.push(atob(p.data));
      else if (p.op === 'EOF' || p.op === 'RESET') {
        window.removeEventListener('message', onMsg);
        resolve({ meta, b64: btoa(parts.join('')), error: p.op === 'RESET' ? p.why : null });
      }
    };
    window.addEventListener('message', onMsg);
    const post = (f) =>
      window.postMessage({ target: ARM, frame: { ...f, stream_id: sid } }, location.origin);
    post({ op: 'DIAL', ...frame });
    if (bodyB64) post({ op: 'DATA', data: bodyB64 });
    post({ op: 'EOF' });
  });

/// A WebSocket round-trip: open, send one text frame on META, resolve on echo.
window.__armWs = (addr, text) =>
  new Promise((resolve) => {
    const ARM = 'wsnet-exit-arm';
    const sid = Math.floor(Math.random() * 1e9);
    const got = [];
    let meta = null;
    const onMsg = (ev) => {
      const d = ev.data;
      if (!d || d.source !== ARM) return;
      const p = d.payload;
      if (p.stream_id !== sid) return;
      if (p.op === 'META') {
        meta = p.status;
        post({ op: 'DATA', data: btoa(text) });
      } else if (p.op === 'DATA') {
        got.push(atob(p.data));
        post({ op: 'RESET' });
        window.removeEventListener('message', onMsg);
        resolve({ meta, got });
      } else if (p.op === 'RESET') {
        window.removeEventListener('message', onMsg);
        resolve({ meta, got, error: p.why });
      }
    };
    window.addEventListener('message', onMsg);
    const post = (f) =>
      window.postMessage({ target: ARM, frame: { ...f, stream_id: sid } }, location.origin);
    post({ op: 'DIAL', addr, kind: 'ws' });
  });

/// The eager version: send the first frame **without waiting for META**, i.e.
/// while the worker's socket is still handshaking. A caller that sends as soon
/// as its stream opens does exactly this, and an implementation that drops
/// frames while CONNECTING loses frame #1 — which is indistinguishable from a
/// flaky network unless it is tested on purpose.
window.__armWsEager = (addr, text) =>
  new Promise((resolve) => {
    const ARM = 'wsnet-exit-arm';
    const sid = Math.floor(Math.random() * 1e9);
    const got = [];
    let meta = null;
    const post = (f) =>
      window.postMessage({ target: ARM, frame: { ...f, stream_id: sid } }, location.origin);
    const onMsg = (ev) => {
      const d = ev.data;
      if (!d || d.source !== ARM) return;
      const p = d.payload;
      if (p.stream_id !== sid) return;
      if (p.op === 'META') meta = p.status;
      else if (p.op === 'DATA') {
        got.push(atob(p.data));
        post({ op: 'RESET' });
        window.removeEventListener('message', onMsg);
        resolve({ meta, got });
      } else if (p.op === 'RESET') {
        window.removeEventListener('message', onMsg);
        resolve({ meta, got, error: p.why });
      }
    };
    window.addEventListener('message', onMsg);
    post({ op: 'DIAL', addr, kind: 'ws' });
    post({ op: 'DATA', data: btoa(text) });
  });
`;

const PAGE = `<!doctype html><meta charset="utf-8"><title>arm harness</title>
<body>arm harness<script>${DRIVER}</script>`;

function sendFrame(socket, payload, opcode = 0x1) {
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode;
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode;
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  socket.write(Buffer.concat([head, payload]));
}

/// Just enough of RFC 6455 to accept a browser socket and echo its frames.
function onUpgrade(req, socket) {
  const key = req.headers['sec-websocket-key'];
  const accept = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  let buf = Buffer.alloc(0);
  socket.on('data', (d) => {
    buf = Buffer.concat([buf, d]);
    for (;;) {
      if (buf.length < 2) return;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2));
        off = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (buf.length < off + maskLen + len) return;
      const mask = masked ? buf.subarray(off, off + 4) : null;
      const payload = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      buf = buf.subarray(off + maskLen + len);
      if (opcode === 0x8) {
        socket.end();
        return;
      }
      if (opcode === 0x1 || opcode === 0x2) sendFrame(socket, payload);
    }
  });
  socket.on('error', () => {});
}

/// Start the target on `port`. Resolves with the server.
function startTarget(port, host = '127.0.0.1') {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/' || url.pathname === '/index.html') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(PAGE);
      return;
    }
    if (url.pathname === '/echo') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks);
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(
            JSON.stringify({
              method: req.method,
              contentType: req.headers['content-type'] ?? null,
              custom: req.headers['x-arm-test'] ?? null,
              bytes: body.length,
              body: body.toString('utf8'),
            }),
          );
      });
      return;
    }
    if (url.pathname === '/blob') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' }).end(BLOB);
      return;
    }
    res.writeHead(404).end();
  });
  server.on('upgrade', onUpgrade);
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve(server);
    });
  });
}

module.exports = { startTarget, BLOB, PAGE };
