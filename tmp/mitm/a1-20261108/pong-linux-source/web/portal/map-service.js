// Serving a *mapped* local service: this browser is the server.
//
// The difference from `exit-service.js` is who picks the target. An exit peer
// writes `{"method":…,"url":…}` and names any URL it likes; a mapped service is
// reached with ordinary request bytes (`GET /path HTTP/1.1`), and the target
// configured here decides where they go. Everything below the request line is
// therefore ours: parse the request, fetch `target + path` through the arm, and
// write back a complete HTTP/1.1 response.
//
// What a mapped service can never be, and USAGE.md states instead of hiding: a
// TCP tunnel. A browser has `fetch` and `WebSocket` and nothing else, so a
// mapped service speaks HTTP/1.1 and WebSocket, on the ports those APIs allow,
// with the shapes those APIs can express. The limits are the exit's limits
// (one request per connection, `Connection: close`, no chunked request bodies,
// a WebSocket flattened to binary messages) and they are listed in one place.
//
// The arm does the dialling (`arm.js` -> MV3 worker), so nothing here knows
// about CORS, certificates or the extension's trust grants.

import { armStream, armCall } from './arm.js';
import { b64, concat } from './bytes.js';

/// The largest request head accepted before the stream is failed with 431.
const MAX_HEAD = 32 * 1024;
/// The largest request body buffered for one request, in bytes.
const MAX_BODY = 8 * 1024 * 1024;
/// A write that returns 0 is backpressure, not loss: yield and retry, because
/// the flow credit comes back on the next inbound frame. One second is far more
/// than a credit round trip needs, and short enough that a dead stream is not
/// left looking like a hang.
const WRITE_RETRY_MS = 10;
const WRITE_RETRIES = 100;

/// Status lines a mapped service can produce on its own. Anything the target
/// answered with is passed through verbatim, reason phrase included.
const REASONS = new Map([
  [200, 'OK'],
  [201, 'Created'],
  [202, 'Accepted'],
  [204, 'No Content'],
  [206, 'Partial Content'],
  [301, 'Moved Permanently'],
  [302, 'Found'],
  [303, 'See Other'],
  [304, 'Not Modified'],
  [307, 'Temporary Redirect'],
  [308, 'Permanent Redirect'],
  [400, 'Bad Request'],
  [401, 'Unauthorized'],
  [403, 'Forbidden'],
  [404, 'Not Found'],
  [405, 'Method Not Allowed'],
  [408, 'Request Timeout'],
  [409, 'Conflict'],
  [413, 'Payload Too Large'],
  [414, 'URI Too Long'],
  [429, 'Too Many Requests'],
  [431, 'Request Header Fields Too Large'],
  [500, 'Internal Server Error'],
  [501, 'Not Implemented'],
  [502, 'Bad Gateway'],
  [503, 'Service Unavailable'],
  [504, 'Gateway Timeout'],
]);

/// Headers a mapped service must not copy onto the outgoing request: they
/// describe *our* hop, or `fetch` owns them. Forwarding `content-length` or
/// `host` would either be ignored (silently changing the request) or throw.
const REQUEST_DROP = new Set([
  'accept-encoding',
  'connection',
  'content-length',
  'expect',
  'host',
  'keep-alive',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/// Response headers the browser has already invalidated: it decoded the body,
/// so the length and encoding describe bytes that no longer exist.
const RESPONSE_DROP = new Set([
  'connection',
  'content-encoding',
  'content-length',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
]);

// ---------------------------------------------------------------------------
// byte helpers
// ---------------------------------------------------------------------------

/// Header text is ISO-8859-1 on the wire. `TextDecoder('iso-8859-1')` is
/// actually windows-1252 in every browser, which remaps 0x80–0x9F; a header
/// value with those bytes is rare but a byte-for-byte decode is free.
function fromLatin1(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return s;
}

function toLatin1(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

function utf8(text) {
  return new TextEncoder().encode(text);
}

/// Offset just past the blank line that ends the head, or -1 if it is not in
/// `bytes` yet. Only CRLF is accepted: HTTP/1.1 requires it, and tolerating a
/// bare LF LF would let a body that starts with two newlines cut the head short.
function headEnd(bytes) {
  for (let i = 0; i + 3 < bytes.length; i++) {
    if (bytes[i] === 13 && bytes[i + 1] === 10 && bytes[i + 2] === 13 && bytes[i + 3] === 10) {
      return i + 4;
    }
  }
  return -1;
}

// ---------------------------------------------------------------------------
// HTTP/1.1 request parsing
// ---------------------------------------------------------------------------

function headerOf(head, name) {
  const want = name.toLowerCase();
  for (const [key, value] of head.headers) {
    if (key.toLowerCase() === want) return value;
  }
  return null;
}

function parseHead(bytes) {
  const lines = fromLatin1(bytes).split('\r\n');
  const request = /^([A-Za-z]+)[ \t]+(\S+)[ \t]+HTTP\/1\.[01]$/.exec((lines[0] || '').trim());
  if (!request) return null;
  const headers = [];
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const at = line.indexOf(':');
    if (at <= 0) return null;
    headers.push([line.slice(0, at).trim(), line.slice(at + 1).trim()]);
  }
  return { method: request[1].toUpperCase(), path: request[2], headers };
}

/// `content-length`, or -1 for a chunked body (which a mapped service cannot
/// express: one `fetch` sends one body of known length), or -2 when the value
/// is not a number.
function bodyLength(head) {
  const encoding = headerOf(head, 'transfer-encoding');
  if (encoding && /chunked/i.test(encoding)) return -1;
  const raw = headerOf(head, 'content-length');
  if (raw === null) return 0;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 0 ? n : -2;
}

function isWsUpgrade(head) {
  const upgrade = headerOf(head, 'upgrade');
  if (!upgrade || !/websocket/i.test(upgrade)) return false;
  const connection = headerOf(head, 'connection') || '';
  return /(^|,)\s*upgrade\s*(,|$)/i.test(connection);
}

// ---------------------------------------------------------------------------
// HTTP/1.1 response writing
// ---------------------------------------------------------------------------

function buildResponse(status, headers, body, { keepLength = false } = {}) {
  const lines = [`HTTP/1.1 ${status} ${REASONS.get(status) || 'Unknown'}`];
  let lengthKept = false;
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (RESPONSE_DROP.has(lower)) {
      if (lower === 'content-length' && keepLength) {
        lines.push(`${name}: ${value}`);
        lengthKept = true;
      }
      continue;
    }
    lines.push(`${name}: ${value}`);
  }
  if (!lengthKept && !keepLength) lines.push(`content-length: ${body.length}`);
  // One request per connection: the caller reads to EOF, which is also what
  // makes a response without a length unambiguous.
  lines.push('connection: close');
  return concat([toLatin1(lines.join('\r\n') + '\r\n\r\n'), body]);
}

// ---------------------------------------------------------------------------
// WebSocket framing
// ---------------------------------------------------------------------------

const OP_CONTINUATION = 0x0;
const OP_TEXT = 0x1;
const OP_BINARY = 0x2;
const OP_CLOSE = 0x8;
const OP_PING = 0x9;
const OP_PONG = 0xa;

/// One server-to-client frame (never masked: RFC 6455 §5.1).
function encodeFrame(opcode, payload) {
  const length = payload.length;
  let header;
  if (length < 126) {
    header = new Uint8Array([0x80 | opcode, length]);
  } else if (length < 65536) {
    header = new Uint8Array([0x80 | opcode, 126, (length >> 8) & 0xff, length & 0xff]);
  } else {
    header = new Uint8Array(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    new DataView(header.buffer).setBigUint64(2, BigInt(length));
  }
  return concat([header, payload]);
}

/// Incremental client-to-server frame reader.
///
/// It reassembles fragmented messages before handing them on: the arm's socket
/// turns each `send` into one message, so forwarding half a message would show
/// the target a boundary the client never wrote. Control frames are answered
/// here and never reach the target (the arm's own socket owns its ping/pong).
function createFrameReader({ onMessage, onClose, onError }) {
  let buffer = new Uint8Array(0);
  let fragmentOpcode = 0;
  let fragments = [];
  let failed = false;

  function fail(why) {
    if (failed) return;
    failed = true;
    onError(why);
  }

  return function push(bytes) {
    if (failed) return;
    buffer = buffer.length ? concat([buffer, bytes]) : bytes;
    for (;;) {
      if (buffer.length < 2) return;
      const first = buffer[0];
      const second = buffer[1];
      const fin = (first & 0x80) !== 0;
      const opcode = first & 0x0f;
      const masked = (second & 0x80) !== 0;
      let length = second & 0x7f;
      let offset = 2;
      if (length === 126) {
        if (buffer.length < 4) return;
        length = (buffer[2] << 8) | buffer[3];
        offset = 4;
      } else if (length === 127) {
        if (buffer.length < 10) return;
        const view = new DataView(buffer.buffer, buffer.byteOffset + 2, 8);
        const big = view.getBigUint64(0);
        if (big > BigInt(Number.MAX_SAFE_INTEGER)) return fail('frame too large');
        length = Number(big);
        offset = 10;
      }
      if (!masked) return fail('client frame is not masked');
      if (buffer.length < offset + 4 + length) return;
      const mask = buffer.subarray(offset, offset + 4);
      offset += 4;
      const payload = new Uint8Array(length);
      for (let i = 0; i < length; i++) payload[i] = buffer[offset + i] ^ mask[i & 3];
      buffer = buffer.subarray(offset + length);

      if (opcode === OP_CLOSE) {
        onClose(payload);
        return;
      }
      if (opcode === OP_PING) {
        onMessage({ control: OP_PONG, payload });
        continue;
      }
      if (opcode === OP_PONG) continue;
      if (opcode === OP_CONTINUATION) {
        if (fragmentOpcode === 0) return fail('continuation without a start frame');
        fragments.push(payload);
        if (fin) {
          const whole = concat(fragments);
          const kind = fragmentOpcode;
          fragmentOpcode = 0;
          fragments = [];
          onMessage({ control: 0, opcode: kind, payload: whole });
        }
        continue;
      }
      if (opcode === OP_TEXT || opcode === OP_BINARY) {
        if (fin) {
          onMessage({ control: 0, opcode, payload });
        } else {
          fragmentOpcode = opcode;
          fragments = [payload];
        }
        continue;
      }
      return fail(`unsupported opcode ${opcode}`);
    }
  };
}

// ---------------------------------------------------------------------------
// the service
// ---------------------------------------------------------------------------

/// @param {object} deps
/// @param {string} deps.target           publisher-side URL, e.g. `http://127.0.0.1:8080`
/// @param {(line: string) => void} deps.log
/// @param {(text: string) => void} deps.setState
/// @param {() => boolean} deps.isPaired  may the arm dial at all?
/// @param {{call: Function, stream: Function}} [deps.dial]  test seam
export function createMapService({
  target,
  log = () => {},
  setState = () => {},
  isPaired = () => true,
  dial = null,
}) {
  if (!target) throw new Error('a mapped service needs a target URL');
  const arm = dial ?? { call: armCall, stream: armStream };
  const base = String(target).trim().replace(/\/+$/, '');

  /// Writes every byte, yielding while flow credit is exhausted. A short write
  /// from the engine is backpressure ("retry after a Progress"), and a mapped
  /// response is exactly the shape that hits it: one large body, one stream.
  async function writeAll(info, bytes) {
    let offset = 0;
    let stalls = 0;
    while (offset < bytes.length) {
      const accepted = info.write(bytes.subarray(offset));
      if (accepted > 0) {
        offset += accepted;
        stalls = 0;
        continue;
      }
      if (++stalls > WRITE_RETRIES) throw new Error('flow credit stalled');
      await new Promise((resolve) => setTimeout(resolve, WRITE_RETRY_MS));
    }
  }

  function finish(info, bytes) {
    writeAll(info, bytes)
      .catch((error) => log(`映射：写回失败——${error.message}`))
      .finally(() => info.fin());
  }

  function reply(info, status, text) {
    const body = utf8(text);
    finish(
      info,
      buildResponse(status, [['content-type', 'text/plain; charset=utf-8']], body),
    );
    log(`映射：${status} ${text}`);
  }

  /// The publisher's target plus the caller's path. An absolute-form request
  /// target (`GET http://host/p`) keeps its own authority — that is what the
  /// caller wrote, and a mapped service is not a proxy.
  function urlFor(path) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) return path;
    return base + (path.startsWith('/') ? path : `/${path}`);
  }

  function wsUrlFor(path) {
    return urlFor(path).replace(/^http(s?):\/\//i, (_, secure) => `ws${secure}://`);
  }

  // ---- HTTP ---------------------------------------------------------------

  async function serveHttp(info, head, body) {
    if (!isPaired()) {
      reply(info, 502, 'map arm not paired — cannot make a CORS-exempt request');
      return;
    }
    const url = urlFor(head.path);
    const headers = {};
    for (const [name, value] of head.headers) {
      if (REQUEST_DROP.has(name.toLowerCase())) continue;
      headers[name] = value;
    }
    log(`映射：${head.method} ${url}${body.length ? `（请求体 ${body.length} B）` : ''}`);
    setState(`${head.method} ${url}——正在通过扩展臂请求`);

    const controller = new AbortController();
    info.onError = () => controller.abort();
    let res;
    try {
      res = await arm.call(
        { op: 'DIAL', addr: url, kind: 'http', method: head.method, headers },
        body.length ? body : null,
        controller.signal,
      );
    } catch (error) {
      info.onError = null;
      if (controller.signal.aborted) return;
      reply(info, 502, `map error: ${error.message}`);
      return;
    }
    if (controller.signal.aborted) return; // old session: no reply into a freed client
    info.onError = null;
    if (res.error) {
      reply(info, 502, `map error: ${res.error}`);
      return;
    }
    const responseBody = res.body ?? new Uint8Array(0);
    // A HEAD response carries the target's real length but no body, so its
    // `content-length` is the one header worth keeping as the target wrote it.
    const headOnly = head.method === 'HEAD';
    finish(
      info,
      buildResponse(res.status, res.headers ?? [], headOnly ? new Uint8Array(0) : responseBody, {
        keepLength: headOnly,
      }),
    );
    log(`映射：${url} -> ${res.status}（${responseBody.length} 字节）`);
    setState(`已服务 ${url} -> ${res.status}`);
  }

  // ---- WebSocket ----------------------------------------------------------

  async function serveWs(info, head, leftover) {
    if (!isPaired()) {
      reply(info, 502, 'map arm not paired — cannot open a WebSocket');
      return;
    }
    const key = headerOf(head, 'sec-websocket-key');
    if (!key) {
      reply(info, 400, 'websocket upgrade without Sec-WebSocket-Key');
      return;
    }
    let accept;
    try {
      const digest = await crypto.subtle.digest(
        'SHA-1',
        utf8(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`),
      );
      accept = b64(new Uint8Array(digest));
    } catch (error) {
      reply(info, 502, `cannot compute the handshake accept key: ${error.message}`);
      return;
    }

    const url = wsUrlFor(head.path);
    log(`映射：WS ${url} 经扩展臂`);
    setState(`WS ${url}——正在通过扩展臂转发`);

    let closed = false;
    const close = () => {
      if (closed) return;
      closed = true;
      try {
        info.fin();
      } catch {
        /* the stream may already be gone */
      }
    };

    const up = arm.stream(
      { op: 'DIAL', addr: url, kind: 'ws' },
      {
        onMeta: (meta) => log(`映射：ws 已打开（状态 ${meta.status}）`),
        onData: (bytes) => {
          if (!closed) writeAll(info, encodeFrame(OP_BINARY, bytes)).catch(close);
        },
        onDone: (error) => {
          log(`映射：ws 已关闭${error ? `——${error}` : ''}`);
          if (closed) return;
          closed = true;
          writeAll(info, encodeFrame(OP_CLOSE, new Uint8Array([0x03, 0xe8]))) // 1000 normal
            .catch(() => {})
            .finally(() => info.fin());
        },
      },
    );

    // The 101 has to go out before the target's first frame can be forwarded:
    // the caller is still waiting for a handshake answer.
    try {
      await writeAll(
        info,
        toLatin1(
          'HTTP/1.1 101 Switching Protocols\r\n' +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n' +
            `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
        ),
      );
    } catch (error) {
      up.reset();
      return;
    }

    const read = createFrameReader({
      onMessage: ({ control, opcode, payload }) => {
        if (closed) return;
        if (control) {
          // Our own answer to a client ping; the target's socket has its own.
          writeAll(info, encodeFrame(control, payload)).catch(close);
          return;
        }
        // The arm turns each `send` into one message, so a reassembled client
        // message goes out in exactly one call: splitting it would show the
        // target a boundary the client never wrote.
        up.send(payload);
        log(`映射：ws 客户端 -> 目标 ${payload.length} 字节（opcode ${opcode}）`);
      },
      onClose: (payload) => {
        writeAll(info, encodeFrame(OP_CLOSE, payload)).catch(() => {}).finally(close);
        up.fin();
      },
      onError: (why) => {
        log(`映射：ws 客户端帧错误——${why}`);
        up.reset();
        closed = true;
        info.fin();
      },
    });

    info.onData = (chunk) => read(chunk);
    info.onEnd = () => up.fin();
    info.onError = () => {
      closed = true;
      up.reset();
    };
    // Bytes the client sent after its handshake request are already frames.
    if (leftover.length) read(leftover);
  }

  // ---- inbound stream -----------------------------------------------------

  function handleInboundOpen(info) {
    info.accept();
    setState(`入站流 ${info.streamId}——等待请求`);
    log(`映射：入站流 ${info.streamId} 已接受（目标 ${base}）`);

    const st = { head: null, need: 0, have: 0, chunks: [] };

    const begin = () => {
      info.onData = null;
      const body = st.need ? concat(st.chunks).subarray(0, st.need) : new Uint8Array(0);
      if (isWsUpgrade(st.head)) {
        // A WebSocket request has no body: whatever followed the head is frames.
        serveWs(info, st.head, concat(st.chunks));
      } else {
        serveHttp(info, st.head, body);
      }
    };

    info.onData = (chunk, all) => {
      if (st.head === null) {
        const end = headEnd(all);
        if (end < 0) {
          if (all.length > MAX_HEAD) {
            info.onData = null;
            reply(info, 431, 'request head too large');
          }
          return;
        }
        const head = parseHead(all.subarray(0, end));
        if (!head) {
          info.onData = null;
          reply(info, 400, 'bad request line');
          return;
        }
        st.head = head;
        st.need = bodyLength(head);
        if (st.need === -1) {
          info.onData = null;
          reply(info, 501, 'a mapped service cannot carry a chunked request body');
          return;
        }
        if (st.need === -2) {
          info.onData = null;
          reply(info, 400, 'bad content-length');
          return;
        }
        if (st.need > MAX_BODY) {
          info.onData = null;
          reply(info, 413, `request body larger than ${MAX_BODY} bytes`);
          return;
        }
        const rest = all.subarray(end);
        if (rest.length) {
          st.chunks.push(rest);
          st.have = rest.length;
        }
      } else {
        st.chunks.push(chunk);
        st.have += chunk.length;
      }
      if (st.head && st.have >= st.need) begin();
    };

    // A caller that half-closes before the body is complete still gets an
    // answer: a mapped service has no way to ask for the rest, and leaving the
    // stream open would look like a hang on the other side.
    info.onEnd = () => {
      if (st.head && info.onData) begin();
    };
  }

  return { handleInboundOpen, target: base };
}
