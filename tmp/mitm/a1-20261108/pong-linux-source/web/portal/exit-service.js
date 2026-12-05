// Serving inbound service streams: this browser is the exit.
//
// A peer opened a stream to our published service through the Hub; the request
// arrives as one JSON line plus exactly `body_len` bytes, and the answer goes
// back as one JSON line plus **raw** bytes. The actual dialling is the arm's
// job (arm.js -> MV3 worker), so nothing here knows about CORS, cookies or
// certificates.
//
// Extracted from the portal so the offscreen document can run the exact same
// code when the session is hosted in the background.

import { armStream, armCall } from './arm.js';
import { concat } from './bytes.js';

/**
 * @param {object} deps
 * @param {(line: string) => void} deps.log        driver log sink
 * @param {(text: string) => void} deps.setState   one-line status sink
 * @param {() => boolean} deps.isPaired            may the arm dial at all?
 */
export function createExitService({ log, setState, isPaired }) {
  function writeReply(info, meta, body) {
    const bytes =
      typeof body === 'string' ? new TextEncoder().encode(body) : (body ?? new Uint8Array());
    const head = new TextEncoder().encode(
      JSON.stringify({ status: meta.status, headers: meta.headers }) + '\n',
    );
    info.write(concat([head, bytes]));
    info.fin();
  }

  // Service wire protocol (B -> A), one JSON line then exactly `body_len` bytes:
  //   {"method":"POST","url":"https://…","headers":{…},"body_len":42}
  //   {"kind":"ws","url":"wss://…"}                  bidirectional relay
  // A bare `GET <url>` line is still accepted, so an older portal and a newer
  // exit node keep talking.
  // Reply (A -> B): {"status":..,"headers":[..]}\n then raw body bytes.
  function handleInboundOpen(info) {
    info.accept();
    setState(`入站流 ${info.streamId}——等待请求`);
    log(`出口：入站流 ${info.streamId} 已接受`);

    const st = { head: null, need: 0, have: 0, chunks: [] };

    const takeHead = (all) => {
      const nl = all.indexOf(0x0a);
      if (nl < 0) return false; // request line not complete yet
      const line = new TextDecoder().decode(all.subarray(0, nl));
      let head;
      try {
        head = JSON.parse(line);
      } catch {
        const [method, url] = line.trim().split(/\s+/);
        head = { method, url };
      }
      if (!head || !head.url) {
        info.onData = null;
        writeReply(info, { status: 400, headers: [] }, 'bad request line');
        return false;
      }
      st.head = head;
      st.need = head.body_len | 0;
      // Bytes after the newline are already body — an earlier version dropped
      // them, which is why a small POST arrived empty.
      const rest = all.subarray(nl + 1);
      if (rest.length) {
        st.chunks.push(rest);
        st.have = rest.length;
      }
      return true;
    };

    info.onData = (chunk, all) => {
      if (!st.head) {
        if (!takeHead(all)) return;
      } else {
        st.chunks.push(chunk);
        st.have += chunk.length;
      }
      if (!st.head || st.have < st.need) return;
      info.onData = null;
      const body = st.need ? concat(st.chunks).subarray(0, st.need) : null;
      const head = st.head;
      if (head.kind === 'ws' || /^wss?:\/\//i.test(head.url)) {
        serveWs(info, head.url);
      } else {
        serveHttp(info, head.method || 'GET', head.url, head.headers || {}, body);
      }
    };
  }

  async function serveHttp(info, method, url, headers, body) {
    if (!isPaired()) {
      writeReply(
        info,
        { status: 502, headers: [] },
        'exit arm not paired — cannot make a CORS-exempt request',
      );
      log(`出口：拒绝了 ${url}（出口臂未配对）`);
      return;
    }
    log(`出口：${method} ${url} 经出口臂${body ? `（请求体 ${body.length} B）` : ''}`);
    setState(`${method} ${url}——正在通过扩展臂请求`);
    let res;
    const controller = new AbortController();
    info.onError = () => controller.abort();
    try {
      res = await armCall({ op: 'DIAL', addr: url, kind: 'http', method, headers }, body, controller.signal);
    } catch (e) {
      if (controller.signal.aborted) return;
      info.onError = null;
      // Never let a driver-side throw look like a hang: the caller is waiting
      // on a reply, so say what broke instead of going quiet.
      writeReply(info, { status: 502, headers: [] }, 'exit error: ' + e.message);
      log(`出口：${url} 抛出异常——${e.message}`);
      return;
    }
    if (controller.signal.aborted) return; // old session: no reply into a freed client
    info.onError = null;
    if (res.error) {
      writeReply(info, { status: 502, headers: [] }, 'exit error: ' + res.error);
      log(`出口：${url} 失败——${res.error}`);
      return;
    }
    // Raw bytes, never a UTF-8 round-trip: images, gzip and wasm must survive.
    writeReply(info, { status: res.status, headers: res.headers }, res.body);
    log(`出口：${url} -> ${res.status}（${res.body.length} 字节）`);
    setState(`已服务 ${url} -> ${res.status}`);
  }

  /// WebSocket/WSS: the arm holds a live socket, so bytes are relayed both ways
  /// until either side closes.
  function serveWs(info, url) {
    if (!isPaired()) {
      writeReply(
        info,
        { status: 502, headers: [] },
        'exit arm not paired — cannot open a WebSocket',
      );
      log(`出口：拒绝了 ${url}（出口臂未配对）`);
      return;
    }
    log(`出口：WS ${url} 经出口臂`);
    setState(`WS ${url}——正在通过扩展臂转发`);
    let closed = false;
    const up = armStream(
      { op: 'DIAL', addr: url, kind: 'ws' },
      {
        onMeta: (p) => log(`出口：ws 已打开（状态 ${p.status}）`),
        onData: (bytes) => {
          if (!closed) info.write(bytes);
        },
        onDone: (error) => {
          log(`出口：ws 已关闭${error ? `——${error}` : ''}`);
          if (closed) return;
          closed = true;
          info.fin();
        },
      },
    );
    info.onData = (chunk) => up.send(chunk);
    info.onEnd = () => up.fin();
    info.onError = () => { closed = true; up.reset(); };
  }

  return { handleInboundOpen };
}
