// wsnet session link — the WebSocket ↔ engine pump, shared by the portal UI
// (browser) and the e2e suite (Node 22's native WebSocket).
//
// One file, two hosts: whatever the browser does here is exactly what
// `web/e2e/test-proxy-flow.mjs` proves against a real Hub process. The host
// injects the wasm module namespace (`core`) because the glue differs:
//   - browser: `await import('./pkg-web/wsnet_web.js')` (async init, named exports)
//   - Node:    `import * as core from './pkg/wsnet_web.js'` (sync, named exports)
//
// Wire flow (all crypto inside wasm, see crates/wsnet-web/src/wasm_bindings.rs):
//   text `{"t":"auth",…}` -> text `{"t":"auth",…}` (AuthOk) -> session_start
//   -> session_hello -> HelloOk (Ready barrier lifts) -> open/send/fin on streams
// Text frames both ways after the bootstrap (carrier=ws sealed envelopes).
//
// Both phases use the same shape — `{"t":"<kind>","d":"<base64>"}` — because a
// socket that opens with one JSON object and then switches to raw octets is a
// fingerprint (docs/TRAFFIC.md §6 item 6). A browser application sends text.

import { b64, unb64 } from './bytes.js';

/// The subprotocol the Hub selects. It is negotiated in the clear, so it is one of
/// the few strings an observer reads for free; a generic word says nothing about
/// who is on the other end.
const PROTOCOL = 'chat';

const CAPABILITIES =
  'flow.credit,carrier.ws,client.browser,recovery.challenge,transport.liability';

// The Auth record AND the Hello must both carry the liability REQUIRED pair,
// or the Hub refuses to lift Ready ("peer lacks the liability capabilities").
// 250 ms is the native driver's own `LIABILITY_TICK_INTERVAL`: the engine's 1 s
// prompt gate absorbs the extra rounds, and the same tick keeps an MV3 service
// worker from being killed for idleness.
const TICK_MS = 250;

export class SessionLink {
  constructor({
    core, // wasm module namespace exposing BrowserClient
    hubUrl,
    pskHex,
    hubId = 'hub-a',
    keyId,
    nodeId,
    exitService = '', // publish this service name: the browser becomes an exit node
    /// The browser's whole published catalogue: `[{name, kind: 'exit'|'map',
    /// target}]`. Takes precedence over `exitService`, which stays as the
    /// one-service shorthand older callers (and `probe-liability.mjs`) use.
    services = [],
    /// The deployment's gate key, for a Hub whose front door is closed.
    ///
    /// It goes straight into the upgrade URL: `WebSocket` cannot set a header, so
    /// the query string is where a browser presents the same deployment's gate
    /// key the native client carries as an `Authorization: Bearer` token.
    /// Nothing is minted and nothing expires, so a
    /// reconnect — including the extension's background session after a Hub
    /// restart — presents the same key again and works.
    gateKey = '',
    onLog = () => {},
    onState = () => {},
    onEvent = () => {}, // raw engine events ({type, ...}) for UIs that care
    onInboundOpen = null, // (info) => void — see accept()/write()/fin() below
  }) {
    this.core = core;
    this.hubUrl = hubUrl;
    this.pskHex = pskHex;
    this.hubId = hubId;
    this.keyId = keyId;
    this.nodeId = nodeId;
    this.exitService = exitService;
    this.services = normaliseServices(services, exitService);
    this.gateKey = gateKey;
    this.onLog = onLog;
    this.onState = onState;
    this.onEvent = onEvent;
    this.onInboundOpen = onInboundOpen;
    this.client = null;
    this.ws = null;
    this.ticker = null;
    this.ready = false;
    // streamId -> { chunks, opened: {resolve,reject}, done: {resolve,reject} }
    this.streams = new Map();
    // streamId -> { info, onData, onEnd } for streams the PEER opened to us
    this.inbound = new Map();
    this.readyGate = null; // { resolve, reject } while connecting
    this.closed = false;
    this.settled = new WeakSet();
    this.generation = 0;
  }

  /// Connects, authenticates and registers. Resolves once the HelloOk barrier
  /// lifts (engine state Ready) — before that, open() throws.
  connect() {
    if (this.ready) return Promise.resolve();
    if (this.readyGate) return this.readyGate.promise;
    this.closed = false;
    const generation = ++this.generation;
    const promise = new Promise((resolve, reject) => {
      this.readyGate = { resolve, reject, promise: null, settled: false, generation };
      this.onState('正在连接…', 'connecting');
      let client;
      try {
        client = new this.core.BrowserClient(
          this.pskHex.trim(),
          this.hubId,
          this.keyId,
          this.nodeId,
          CAPABILITIES,
        );
      } catch (e) {
        this.readyGate = null;
        reject(e);
        return;
      }
      this.client = client;
      let authHex;
      let ws;
      try {
        authHex = client.begin_auth(BigInt(Math.floor(Date.now() / 1000)));
        // `WebSocket` cannot set a header, so the gate key rides in the URL. It is
        // the same key the native client authenticates with (as a `Bearer` token), and the Hub
        // ignores it on an ungated deployment.
        ws = new WebSocket(gateUrl(this.hubUrl, this.gateKey), [PROTOCOL]);
      } catch (e) {
        this.client = null;
        this.readyGate = null;
        this.ready = false;
        try { client.free?.(); } catch { /* partially initialized */ }
        reject(e);
        return;
      }
      this.ws = ws;
      ws.onopen = () => {
        if (this.closed || generation !== this.generation) return;
        this.onLog(`载体已连接：${this.hubUrl}`);
        ws.send(textFrame('auth', hexToBytes(authHex)));
        this.onState('正在认证…', 'authenticating');
      };
      ws.onmessage = (ev) => {
        if (this.closed || generation !== this.generation) return;
        try { this.onFrame(ev); }
        catch (error) { this.fail(error instanceof Error ? error : new Error(String(error)), 'carrier-error'); }
      };
      ws.onclose = (ev) => {
        if (generation !== this.generation) return;
        this.fail(new Error(`Hub carrier closed (code=${ev.code}, reason=${ev.reason || 'none'})`), 'closed');
      };
      ws.onerror = () => {
        if (generation !== this.generation || this.closed) return;
        // WebSocket.onerror is intentionally generic: it cannot prove auth denial,
        // even when a gate token was supplied. Keep the failure retryable.
        this.fail(new Error('WebSocket transport error'), 'carrier-error');
      };
      this.ticker = setInterval(() => {
        try {
          client.session_tick(Date.now());
          // The tick QUEUES liability proof frames; it does not send them. The
          // native driver flushes its outbound channel continuously, so it must
          // be drained here too — otherwise the Hub declares the independent
          // liability scope expired and closes a perfectly healthy session
          // ("carrier grace expired" / silent `closed` a few seconds later).
          this.pump();
        } catch {
          /* a dead socket tears everything down via onclose */
        }
      }, TICK_MS);
    });
    // Construction may reject synchronously and clear readyGate. Return the
    // original promise, never dereference a gate already torn down on failure.
    if (this.readyGate) this.readyGate.promise = promise;
    return promise;
  }

  /// Opens a Hub-exit TCP stream to `host:port`.
  ///
  /// Returns `{ id, opened, done, send, fin }`:
  ///   - `opened` resolves when the Hub accepts (OpenResult Ok),
  ///     rejects with the refusal detail otherwise;
  ///   - `done` resolves with ALL inbound bytes once the target half-closes
  ///     (Fin event), rejects on Reset / Bye / carrier close — the shape of a
  ///     one-shot request/response (e.g. HTTP over the tunnel).
  open(host, port) {
    if (!this.ready || this.client == null) {
      throw new Error('会话尚未就绪（还没收到 HelloOk）');
    }
    const requestId = crypto.randomUUID().replaceAll('-', '');
    const id = Number(this.client.session_open_address(host, port, requestId));
    const stream = { chunks: [] };
    this.streams.set(id, stream);
    stream.opened = new Promise((resolve, reject) => {
      stream.openedResolve = resolve;
      stream.openedReject = reject;
    });
    stream.done = new Promise((resolve, reject) => {
      stream.doneResolve = resolve;
      stream.doneReject = reject;
    });
    this.onLog(`打开 ${host}:${port} -> 流 ${id}`);
    this.pump();
    return {
      id,
      opened: stream.opened,
      done: stream.done,
      send: (bytes) => this.send(id, bytes),
      fin: () => this.fin(id),
    };
  }

  /// Opens a stream to a **published service** on another node — the client
  /// side of the browser-exit architecture: `openService('browser-1',
  /// 'web-exit')` routes the stream through the Hub to that browser, which
  /// serves it with a CORS-exempt fetch.
  ///
  /// `onData(bytes)` is optional and fires as each inbound chunk lands — a
  /// WebSocket relay needs that, a one-shot HTTP call does not.
  openService(node, name, onData) {
    if (!this.ready || this.client == null) {
      throw new Error('会话尚未就绪（还没收到 HelloOk）');
    }
    const requestId = crypto.randomUUID().replaceAll('-', '');
    const id = Number(this.client.session_open_service(node, name, requestId));
    const stream = { chunks: [], onData };
    this.streams.set(id, stream);
    stream.opened = new Promise((resolve, reject) => {
      stream.openedResolve = resolve;
      stream.openedReject = reject;
    });
    stream.done = new Promise((resolve, reject) => {
      stream.doneResolve = resolve;
      stream.doneReject = reject;
    });
    this.onLog(`打开服务 ${node}/${name} -> 流 ${id}`);
    this.pump();
    return {
      id,
      opened: stream.opened,
      done: stream.done,
      send: (bytes) => this.send(id, bytes),
      fin: () => this.fin(id),
    };
  }

  /// Ordered bytes onto a stream; returns the accepted count (short count =
  /// backpressure, not an error). wasm-bindgen maps u64 params to BigInt.
  send(id, bytes) {
    const n = this.client.session_send_data(toBigInt(id), bytes);
    this.pump();
    return n;
  }

  /// Half-closes the caller's side (the target usually answers with its Fin).
  fin(id) {
    this.client.session_fin(toBigInt(id));
    this.pump();
  }

  close() {
    this.generation += 1;
    this.fail(new Error('SessionLink closed'), 'closed');
    try { this.ws?.close(); } catch { /* already closing */ }
  }

  // ---- internals ------------------------------------------------------------

  settleStream(st, error, bytes) {
    if (this.settled.has(st)) return;
    this.settled.add(st);
    if (!st.openedSettled) {
      st.openedSettled = true;
      if (error) st.openedReject?.(error);
      else st.openedResolve?.();
    }
    if (!st.doneSettled) {
      st.doneSettled = true;
      if (error) st.doneReject?.(error);
      else st.doneResolve?.(bytes);
    }
  }

  fail(error, kind = 'closed') {
    if (this.closed) return;
    this.closed = true;
    this.ready = false;
    this.teardown();
    if (this.readyGate && !this.readyGate.settled) {
      this.readyGate.settled = true;
      this.readyGate.reject(error);
      this.readyGate = null;
    }
    for (const st of this.streams.values()) this.settleStream(st, error);
    this.streams.clear();
    for (const inbound of this.inbound.values()) {
      try { inbound.info?.onError?.(error); } catch { /* continue releasing all owners */ }
    }
    this.inbound.clear();
    const ws = this.ws;
    this.ws = null;
    if (ws) ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
    try { ws?.close(); } catch { /* already closed */ }
    const client = this.client;
    this.client = null;
    try { client?.free?.(); } catch { /* wasm already freed */ }
    this.onState(kind === 'closed' ? '已断开' : '载体出错', kind);
  }

  teardown() {
    if (this.ticker) clearInterval(this.ticker);
    this.ticker = null;
  }

  onFrame(ev) {
    if (this.closed || !this.client) return;
    // Everything the Hub sends is a JSON text frame. A binary frame would be the
    // version-1 carrier, i.e. a Hub this build cannot talk to.
    if (typeof ev.data !== 'string') {
      this.onLog('载体：Hub 发来了二进制帧（协议 v1？）');
      return;
    }
    const frame = parseFrame(ev.data);
    if (!frame) {
      this.onLog('载体：Hub 发来一个本构建读不了的帧');
      return;
    }
    if (frame.kind === 'auth') {
      // Bootstrap: the AuthOk. Hand the keys to the engine and register (Hello).
      // From here ALL sealing belongs to the engine.
      const info = JSON.parse(this.client.finalize_authok(bytesToHex(frame.bytes)));
      this.onLog(`AuthOk 校验通过——会话 ${info.session_id}`);
      this.client.session_start();
      const specs = this.services.map((service) => `${service.kind}\t${service.name}`);
      if (specs.length) {
        this.client.session_hello_services(specs);
        this.onLog(
          `Hello 已入队——发布 ${specs.length} 个服务：` +
            this.services.map((s) => `${s.name}（${s.kind === 'map' ? '映射' : '出口'}）`).join('、'),
        );
      } else {
        this.client.session_hello();
        this.onLog('Hello 已入队（能力：' + CAPABILITIES + '）');
      }
      this.pump();
      return;
    }
    // Session phase: one sealed envelope in, events out, frames back out.
    const report = JSON.parse(this.client.session_feed(frame.bytes));
    for (const event of report.events) this.dispatch(event);
    this.pump();
  }

  dispatch(event) {
    this.onEvent(event);
    switch (event.type) {
      case 'hello_ok': {
        this.ready = true;
        this.onLog('HelloOk——Ready 屏障已解除');
        this.onState('已就绪（代理生效）', 'ready');
        if (this.readyGate && !this.readyGate.settled) {
          this.readyGate.settled = true;
          this.readyGate.resolve();
          this.readyGate = null;
        }
        break;
      }
      case 'open_result': {
        const st = this.streams.get(event.stream_id);
        if (st) {
          if (event.status === 'Ok') {
            if (!st.openedSettled) { st.openedSettled = true; st.openedResolve(event.stream_id); }
            this.onLog(`Hub 已接受流 ${event.stream_id}`);
          } else {
            const e = new Error(`打开被拒绝：${event.detail || event.status}`);
            this.settleStream(st, e);
            this.streams.delete(event.stream_id);
          }
        }
        break;
      }
      case 'open': {
        // The peer dialled OUR published service: this browser is the exit.
        const streamId = event.stream_id;
        const inbound = {
          info: {
            streamId,
            requestId: event.request_id,
            destination: event.destination,
            accept: () => {
              this.client.session_accept(toBigInt(streamId), event.request_id);
              this.pump();
              this.onLog(`入站流 ${streamId} 已接受`);
            },
            reject: (status = 'refused', detail = '') => {
              this.client.session_reject(
                toBigInt(streamId),
                event.request_id,
                status,
                detail,
              );
              this.pump();
              this.inbound.delete(streamId);
              this.onLog(`入站流 ${streamId} 被拒绝（${status}）`);
            },
            /// Returns the accepted count, and callers must use it: a short
            /// count is backpressure, not loss (engine `send_data` stops at the
            /// peer's unacknowledged retention floor). Dropping the value made
            /// every response look like a stall, because `undefined > 0` is
            /// false — the exit path never noticed only because it writes once
            /// and ignores the remainder.
            write: (bytes) => {
              if (this.closed || !this.client) return 0;
              const accepted = this.client.session_send_data(toBigInt(streamId), bytes);
              this.pump();
              return accepted;
            },
            fin: () => {
              if (this.closed || !this.client) return;
              this.client.session_fin(toBigInt(streamId));
              this.pump();
              this.inbound.delete(streamId);
            },
            onData: null,
            onEnd: null,
          },
          chunks: [],
        };
        this.inbound.set(streamId, inbound);
        this.onLog(`收到针对某个服务的入站打开（流 ${streamId}）`);
        if (this.onInboundOpen) this.onInboundOpen(inbound.info);
        else inbound.info.reject('refused', 'no exit handler');
        break;
      }
      case 'data': {
        const inbound = this.inbound.get(event.stream_id);
        if (inbound) {
          const bytes = hexToBytes(event.payload_hex);
          inbound.chunks.push(bytes);
          if (inbound.info.onData) inbound.info.onData(bytes, concat(inbound.chunks));
          break;
        }
        const st = this.streams.get(event.stream_id);
        if (st) {
          const bytes = hexToBytes(event.payload_hex);
          st.chunks.push(bytes);
          // Live consumers (a WebSocket relay) need the chunk as it lands, not
          // the whole thing at Fin.
          st.onData?.(bytes);
        }
        break;
      }
      case 'fin': {
        const inbound = this.inbound.get(event.stream_id);
        if (inbound) {
          if (!inbound.remoteEnded) {
            inbound.remoteEnded = true;
            if (inbound.info.onEnd) inbound.info.onEnd(concat(inbound.chunks));
          }
          // A peer FIN only closes its request half. Keep ownership until our
          // response FIN/reset so carrier loss can still abort the pending arm.
          break;
        }
        const st = this.streams.get(event.stream_id);
        if (st) {
          if (!st.openedSettled) { st.openedSettled = true; st.openedResolve(event.stream_id); }
          if (!st.doneSettled) { st.doneSettled = true; st.doneResolve(concat(st.chunks)); }
          this.settled.add(st);
          this.streams.delete(event.stream_id);
          this.onLog(`流 ${event.stream_id} 已关闭（目标半关闭）`);
        }
        break;
      }
      case 'reset': {
        const inbound = this.inbound.get(event.stream_id);
        if (inbound) {
          try { inbound.info?.onError?.(new Error(`流被重置：${event.reason}`)); } catch {}
          this.inbound.delete(event.stream_id);
        }
        const st = this.streams.get(event.stream_id);
        if (st) {
          const e = new Error(`流被重置：${event.reason}`);
          this.settleStream(st, e);
          this.streams.delete(event.stream_id);
        }
        break;
      }
      case 'bye': {
        this.fail(new Error(`Hub 说了 bye：${event.reason}`), 'closed');
        break;
      }
      default:
        break;
    }
  }

  /// Drains the engine's outbound lanes (control first) onto the socket.
  pump() {
    if (this.closed || !this.client || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    for (;;) {
      const frame = this.client.session_poll_outgoing();
      if (frame == null) break;
      this.ws.send(textFrame('msg', new Uint8Array(frame)));
    }
  }
}

// ---- byte helpers -------------------------------------------------------------

/// The catalogue actually registered, from either input shape.
///
/// `services` wins when it has anything usable; `exitService` is the older
/// one-service shorthand and is folded in only when the list is empty, so a
/// caller that passes both never publishes the same exit twice. Unknown kinds
/// are treated as `exit`: a typo must not silently publish a map that serves
/// nothing.
function normaliseServices(services, exitService) {
  const list = (Array.isArray(services) ? services : [])
    .filter((service) => service && typeof service.name === 'string' && service.name.trim())
    .map((service) => ({
      name: service.name.trim(),
      kind: service.kind === 'map' ? 'map' : 'exit',
      target: typeof service.target === 'string' ? service.target.trim() : '',
    }));
  if (list.length) return list;
  return exitService ? [{ name: exitService, kind: 'exit', target: '' }] : [];
}

/// The upgrade URL, with the gate credential in the query string when there is one.
///
/// `WebSocket` cannot set headers, so this is the one presentation a page can
/// make. Since R1-d the value is the `/enter` ticket the Hub handed over, not
/// the deployment key — a value with its own expiry, though still one a
/// deployment that logs query strings will log. An existing query string is
/// preserved; an ungated Hub gets the URL unchanged, byte for byte.
export function gateUrl(hubUrl, gateKey) {
  if (!gateKey) return hubUrl;
  const separator = hubUrl.includes('?') ? '&' : '?';
  return `${hubUrl}${separator}gate=${encodeURIComponent(gateKey)}`;
}

/// One text frame: `{"t":"<kind>","d":"<base64>"}`, the shape the Hub decodes.
function textFrame(kind, bytes) {
  return JSON.stringify({ t: kind, d: b64(bytes) });
}

/// Parses a text frame, or returns `null` for anything that is not one.
function parseFrame(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof value?.t !== 'string' || typeof value?.d !== 'string') return null;
  return { kind: value.t, bytes: unb64(value.d) };
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function toBigInt(id) {
  return typeof id === 'bigint' ? id : BigInt(id);
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function concat(chunks) {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}
