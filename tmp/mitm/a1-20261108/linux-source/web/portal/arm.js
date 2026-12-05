// The exit arm's transport: frames out, frames back, one stream per call.
//
// A "frame" here is the opaque envelope from docs/RESEARCH-BROWSER-CLIENT.md
// §10.2 — `{stream_id, op, …}`. This module never touches the PSK or the wsnet
// session; it only moves bytes between whoever drives the arm and the MV3
// worker that dials.
//
// The same code runs in two very different hosts, which is why the transport is
// just `window.postMessage`:
//   - the portal page: a content script picks the frames up and relays them
//     over a `chrome.runtime` Port;
//   - the offscreen document (background exit): a bridge script inside the
//     extension does the same thing, one hop shorter.
// Both answer with `window.postMessage({source: ARM, payload})`, so nothing
// below needs to know which host it is in.

import { b64, unb64, concat } from './bytes.js';

export const ARM = 'wsnet-exit-arm';

let seq = 1;
const streams = new Map(); // stream_id -> { onMeta, onData, onDone }
let control = () => {};

/// Request/response calls to the extension itself (`op: 'CTL'`), keyed by a
/// local id. They are not exit streams: no bytes cross, and the answer is a
/// single message. Kept separate from `streams` so a control call can never be
/// confused with a dial.
let ctlSeq = 1;
const ctlPending = new Map(); // req_id -> resolve

/// Frames that carry a `stream_id` we opened belong to that stream; everything
/// else (`ARM_PRESENT`, `PAIRED`, …) is control and goes to the host's handler.
export function installArmRouter() {
  window.addEventListener('message', (ev) => {
    if (ev.source !== window) return;
    const d = ev.data;
    if (!d || d.source !== ARM) return;
    const p = d.payload;
    if (!p) return;
    // A control answer belongs to whoever is waiting on it, not to the host's
    // control handler — the host would only see a message it cannot attribute.
    if (p.op === 'CTL_REPLY') {
      const resolve = ctlPending.get(p.req_id);
      if (resolve) {
        ctlPending.delete(p.req_id);
        resolve(p);
      }
      return;
    }
    if (p.stream_id !== undefined && streams.has(p.stream_id)) return dispatch(p);
    control(p);
  });
}

export function setArmControlHandler(fn) {
  control = fn;
}

export function armSend(frame) {
  window.postMessage({ target: ARM, frame }, window.location.origin);
}

/// One control call to the extension: `{op: 'session.start' | 'session.stop' |
/// 'session.status' | 'session.autostart', …}`. Resolves with the worker's
/// reply, or with `{ok: false}` if nothing answers — a page must never hang on
/// an extension that was reloaded out from under it.
export function armCtl(payload, timeoutMs = 15000) {
  const req_id = ctlSeq++;
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (ctlPending.delete(req_id)) resolve({ ok: false, why: 'no answer from the extension' });
    }, timeoutMs);
    ctlPending.set(req_id, (reply) => {
      clearTimeout(timer);
      resolve(reply);
    });
    armSend({ op: 'CTL', req_id, payload });
  });
}

/// Open one arm stream. Returns a handle that can push bytes and close.
export function armStream(frame, handlers = {}) {
  const stream_id = seq++;
  streams.set(stream_id, handlers);
  const send = (f) => armSend({ ...f, stream_id });
  send({ op: 'DIAL', ...frame });
  return {
    id: stream_id,
    send: (bytes) => send({ op: 'DATA', data: b64(bytes) }),
    fin: () => send({ op: 'EOF' }),
    reset: () => {
      send({ op: 'RESET' });
      streams.delete(stream_id);
    },
  };
}

function dispatch(p) {
  const h = streams.get(p.stream_id);
  if (!h) return;
  if (p.op === 'META') h.onMeta?.(p);
  else if (p.op === 'DATA') h.onData?.(unb64(p.data));
  else if (p.op === 'EOF') {
    streams.delete(p.stream_id);
    h.onDone?.(null);
  } else if (p.op === 'RESET') {
    streams.delete(p.stream_id);
    h.onDone?.(p.why || 'exit reset');
  }
}

/// One full exit call: DIAL, stream the body, collect META/DATA until EOF.
export function armCall(frame, body, signal) {
  if (signal?.aborted) return Promise.resolve({ error: 'exit call cancelled' });
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', cancel);
      resolve(result);
    };
    const cancel = () => { h.reset(); finish({ error: 'exit call cancelled' }); };
    const chunks = [];
    let meta = null;
    const h = armStream(
      { ...frame, body_len: body ? body.length : 0 },
      {
        onMeta: (p) => {
          meta = { status: p.status, headers: p.headers || [] };
        },
        onData: (bytes) => chunks.push(bytes),
        onDone: (error) => {
          if (error) return finish({ error });
          finish({
            status: meta?.status ?? 0,
            headers: meta?.headers ?? [],
            body: concat(chunks),
          });
        },
      },
    );
    signal?.addEventListener('abort', cancel, { once: true });
    if (signal?.aborted) { cancel(); return; }
    // Body first, then EOF: the worker parks the fetch until `body_len` bytes
    // are in, so ordering here is the whole contract.
    if (body && body.length) h.send(body);
    h.fin();
  });
}
