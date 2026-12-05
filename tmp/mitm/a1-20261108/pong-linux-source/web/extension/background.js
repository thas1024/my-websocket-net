// wsnet Exit Arm — MV3 background service worker.
//
// This is the "exit dial arm" from docs/RESEARCH-BROWSER-CLIENT.md §10.2: the
// portal page cannot make cross-origin requests, but a `host_permissions`
// extension can. The portal hands us sealed-carrier frames over a
// `chrome.runtime` Port; we dial the target with CORS-exempt `fetch` (or a raw
// `WebSocket`) and stream the result back.
//
// Security model (§10.3): the arm is an open CORS proxy for whoever can drive
// it, so the gate is an explicit, per-origin grant the user makes once in the
// popup. Loopback origins (`wsnet portal`, dev servers) are trusted implicitly —
// they are the user's own machine — and everything else has to be granted.
// Without a grant the only thing an origin can learn is "the extension is
// installed"; every dial is refused. The PSK and the wsnet session live in the
// page and never cross this boundary — we see only opaque exit frames.
//
// Frame schema (base64 JSON envelope, matching wsnet's Open/Data/Fin/Reset):
//   { stream_id, seq, op, ... }
//   op = DIAL  { addr, kind: "http" | "ws", method?, headers?, body_len? }
//   op = DATA  { data }              // base64 body chunk / ws frame
//   op = EOF                        // request body finished
//   op = RESET                      // abort the stream
// `body_len` is the request body's exact size: DIAL parks until that many DATA
// bytes have arrived (0 or absent = no body, fetch immediately). Replies use the
// same envelope with op in { META, DATA, EOF, RESET }.
//   META carries { status, headers } as the first reply for http streams.

'use strict';

const TRUSTED_KEY = 'wsnet.trustedOrigins';
const PENDING_KEY = 'wsnet.pendingOrigins';

/// Origins that are the user's own machine and need no grant.
const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost', 'portal.local', '[::1]', '::1']);

/// Our own pages (the popup, the offscreen document). They are the extension,
/// so they are trusted by construction — and they must be, or the background
/// session's arm would refuse its own dials.
const OWN_ORIGIN = chrome.runtime.getURL('').replace(/\/+$/, '');

/// Upper bound on remembered requests, so a hostile page cannot grow storage.
const MAX_PENDING = 8;

/** Live streams: stream_id -> { controller?, ws?, port }. */
const streams = new Map();

/// Live arm connections: port -> { tabId, origin, paired, since, dials, lastTarget }.
///
/// The portal's own `paired` flag lives in the page and dies with the page, so
/// the popup had no way to answer "is the arm actually in use in this tab?".
/// This map is that answer: one entry per open Port, keyed by the Port itself
/// (never by origin — two tabs of the same origin are two independent arms).
/// It is deliberately in-memory: if the worker is recycled the Ports die with
/// it, the content script posts `ARM_DISCONNECTED`, and the portal re-pairs.
const arms = new Map();

function armFor(port) {
  let arm = arms.get(port);
  if (!arm) {
    arm = {
      tabId: port.sender?.tab?.id ?? null,
      origin: port.sender?.origin ?? '',
      paired: false,
      since: Date.now(),
      dials: 0,
      lastTarget: null,
    };
    arms.set(port, arm);
  }
  return arm;
}

// ---- trust -----------------------------------------------------------------

function hostOf(origin) {
  try {
    return new URL(origin).hostname;
  } catch {
    return null;
  }
}

function isLocalOrigin(origin) {
  return LOCAL_HOSTS.has(hostOf(origin));
}

/// Is this one of our own extension pages? A different extension has a
/// different id, so matching the exact origin is enough.
function isOwnPage(origin) {
  return typeof origin === 'string' && origin.replace(/\/+$/, '') === OWN_ORIGIN;
}

async function trustedOrigins() {
  const stored = await chrome.storage.local.get(TRUSTED_KEY);
  return Array.isArray(stored[TRUSTED_KEY]) ? stored[TRUSTED_KEY] : [];
}

async function isTrusted(origin) {
  if (!origin) return false;
  if (isOwnPage(origin)) return true;
  if (isLocalOrigin(origin)) return true;
  return (await trustedOrigins()).includes(origin);
}

async function grant(origin) {
  if (!origin || isLocalOrigin(origin)) return;
  const list = await trustedOrigins();
  if (!list.includes(origin)) {
    list.push(origin);
    await chrome.storage.local.set({ [TRUSTED_KEY]: list });
  }
  await forgetPending(origin);
}

async function revoke(origin) {
  const list = await trustedOrigins();
  const next = list.filter((o) => o !== origin);
  if (next.length !== list.length) await chrome.storage.local.set({ [TRUSTED_KEY]: next });
  // The handshake survives a revoke, the permission does not. Drop the paired
  // flag on live arms of that origin so the popup never claims "paired" for a
  // tab whose every dial is now answered with `UNAUTHORIZED`.
  for (const arm of arms.values()) if (arm.origin === origin) arm.paired = false;
}

async function pendingOrigins() {
  const stored = await chrome.storage.local.get(PENDING_KEY);
  return Array.isArray(stored[PENDING_KEY]) ? stored[PENDING_KEY] : [];
}

/// Remember that this origin asked to drive the arm, so the popup can offer a
/// one-click grant instead of making the user copy an origin around.
async function notePending(origin) {
  if (!origin) return;
  const list = await pendingOrigins();
  if (list.includes(origin)) return;
  list.push(origin);
  await chrome.storage.local.set({ [PENDING_KEY]: list.slice(-MAX_PENDING) });
}

async function forgetPending(origin) {
  const list = await pendingOrigins();
  const next = list.filter((o) => o !== origin);
  if (next.length !== list.length) await chrome.storage.local.set({ [PENDING_KEY]: next });
}

// ---- popup-facing commands -------------------------------------------------

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // `chrome.runtime.sendMessage` reaches EVERY extension context, so a command
  // meant for the offscreen document arrives here too. Answering it (even with
  // "unknown op") would win the race against the document and starve it — the
  // first listener to call `sendResponse` is the only answer the caller gets.
  // Returning false leaves the message alone without holding the channel open.
  if (msg?.target === 'offscreen') return false;
  (async () => {
    // Trust may only be granted from the extension's own pages (the popup),
    // never from a content script. The origin is the discriminator: a content
    // script always reports the *page's* origin (http/https/file), while the
    // popup reports `chrome-extension://<id>`. `sender.tab` would be wrong here
    // — an extension page opened in a tab has one too.
    const fromPopup = (sender.origin ?? '').startsWith('chrome-extension://');
    switch (msg?.op) {
      case 'ARM_STATUS':
        // The origin the answer is about is the one the content script runs on,
        // not anything the message claims.
        sendResponse({
          trusted: await isTrusted(sender.origin),
          local: isLocalOrigin(sender.origin),
        });
        break;
      case 'GRANT':
        if (!fromPopup) return sendResponse({ ok: false, why: 'popup-only' });
        await grant(msg.origin);
        sendResponse({ ok: true });
        break;
      case 'REVOKE':
        if (!fromPopup) return sendResponse({ ok: false, why: 'popup-only' });
        await revoke(msg.origin);
        sendResponse({ ok: true });
        break;
      case 'LIST':
        if (!fromPopup) return sendResponse({ ok: false, why: 'popup-only' });
        sendResponse({
          trusted: await trustedOrigins(),
          pending: await pendingOrigins(),
        });
        break;
      case 'ARM_STATE': {
        // Per tab, because a pair is per page: the same origin in two tabs is
        // two arms, and only one of them may be live.
        if (!fromPopup) return sendResponse({ ok: false, why: 'popup-only' });
        const arm = [...arms.values()].find((a) => a.tabId === msg.tabId);
        sendResponse(
          arm
            ? {
                connected: true,
                paired: arm.paired,
                since: arm.since,
                dials: arm.dials,
                lastTarget: arm.lastTarget,
                origin: arm.origin,
              }
            : { connected: false },
        );
        break;
      }
      case 'CTL': {
        // The portal drives the background session through the content script.
        // It is a page, so the origin gate applies — same rule as the arm.
        sendResponse(await handleCtl(sender.origin, msg.payload));
        break;
      }
      default:
        sendResponse({ ok: false, why: 'unknown-op' });
    }
  })();
  return true; // async response
});

// ---- background session (offscreen document) -------------------------------

// The wasm core, the Hub WebSocket and the PSK used to live in the portal tab,
// so closing the tab ended the session. The offscreen document outlives tabs
// and has no UI; this worker only creates it, forwards commands and hands the
// status back. It never holds the credential itself.

const OFFSCREEN_URL = 'offscreen.html';
let creatingOffscreen = null;
let closingOffscreen = null;

async function hasOffscreen() {
  const contexts = await chrome.runtime.getContexts({
    contextTypes: ['OFFSCREEN_DOCUMENT'],
    documentUrls: [chrome.runtime.getURL(OFFSCREEN_URL)],
  });
  return contexts.length > 0;
}

async function ensureOffscreen() {
  if (closingOffscreen) await closingOffscreen;
  const exists = await hasOffscreen();
  // The contexts query may have raced a Stop beginning an irreversible close.
  // Join that close before a new intent creates/reuses a document.
  if (closingOffscreen) { await closingOffscreen; return ensureOffscreen(); }
  if (exists) return;
  if (!creatingOffscreen) {
    creatingOffscreen = chrome.offscreen
      .createDocument({
        url: OFFSCREEN_URL,
        // `WORKERS` is the reason that fits: the document runs a wasm core and
        // a live WebSocket, and has no audio/video/display job of its own.
        reasons: ['WORKERS'],
        justification:
          'Keeps the wsnet session (wasm core + Hub WebSocket) alive after the portal tab is closed.',
      })
      .finally(() => {
        creatingOffscreen = null;
      });
  }
  return creatingOffscreen;
}

/// Talk to the offscreen document, tolerating the race where the document
/// exists but its module has not registered its listener yet.
async function offscreenCall(op, cfg, current = () => true) {
  if (!current()) return { ok: false, why: 'session intent superseded' };
  if (op === 'status') {
    // Observation must not create a new document after a racing Stop.
    try {
      return (await chrome.runtime.sendMessage({ target: 'offscreen', op })) ?? { ok: true, status: idleStatus() };
    } catch { return { ok: true, status: idleStatus() }; }
  }
  await ensureOffscreen();
  let lastError = null;
  for (let attempt = 0; attempt < 5; attempt += 1) {
    // Document creation and listener retries can outlive Stop or a takeover.
    // Never send an old start after the cancelling command has already won.
    if (!current()) return { ok: false, why: 'session intent superseded' };
    try {
      const reply = await chrome.runtime.sendMessage({ target: 'offscreen', op, cfg });
      if (reply) return reply;
    } catch (e) {
      lastError = e;
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  return { ok: false, why: lastError?.message ?? 'offscreen did not answer', status: null };
}

/// The last configuration that worked, so a browser restart can put the session
/// back without the user re-typing a key.
///
/// This keeps the PSK in `chrome.storage.local`, i.e. in the extension's own
/// profile storage. That is the same secret, in the same profile, as the copy
/// the portal already keeps in `localStorage` — it is not a new exposure class,
/// but it is why auto-start is opt-in: an exit node that comes back by itself is
/// a convenience, not something to switch on behind someone's back.
const BG_CFG_KEY = 'wsnet.bgCfg';
const BG_AUTO_KEY = 'wsnet.bgAutoStart';
/// A background restart is in flight (one at a time), and the last failure that
/// made one, so the popup can show a real reason instead of "restarting" forever.
let restarting = false;
let restartError = null;
let sessionIntent = 0;
let restartIntent = 0;
let configMutation = Promise.resolve();
function mutateConfig(intent, operation) {
  // Once a storage write/remove is issued it cannot be revoked. Order later
  // intents behind it, checking authority again before issuing the next write.
  const result = configMutation.catch(() => {}).then(() => {
    if (intent === sessionIntent) return operation();
  });
  configMutation = result.catch(() => {});
  return result;
}

/// One implementation for both entry points: `chrome.runtime.sendMessage`
/// (content script → worker) and the arm Port (page → worker). The origin gate
/// is here, not at the call sites.
async function handleCtl(origin, payload) {
  if (!(await isTrusted(origin))) return { ok: false, why: 'origin-not-trusted' };
  const op = payload?.op;
  if (op === 'session.start') {
    const intent = ++sessionIntent;
    restartIntent += 1;
    restarting = false;
    restartError = null;
    if (!payload.cfg?.hubUrl || !payload.cfg?.psk) return { ok: false, why: 'need hubUrl and psk' };
    const reply = await offscreenCall('start', payload.cfg, () => intent === sessionIntent);
    if (intent !== sessionIntent) return { ok: false, why: 'session start superseded' };
    if (reply?.ok && payload.persist !== false) {
      // The gate key IS remembered, like the PSK beside it. It is the deployment's
      // long-lived credential, not something the Hub minted, so storing it is what
      // lets a browser restart bring a gated Hub's session back without a portal
      // page to re-authorise it. It is the same secret, in the same storage, as the
      // PSK already kept here — no new exposure class, and still behind the
      // opt-in autostart switch.
      await mutateConfig(intent, () =>
        chrome.storage.local.set({ [BG_CFG_KEY]: { ...payload.cfg } }),
      );
    }
    return reply;
  }
  if (op === 'session.stop') {
    const intent = ++sessionIntent;
    restartIntent += 1;
    restarting = false;
    restartError = null;
    const auto = Boolean((await chrome.storage.local.get(BG_AUTO_KEY))[BG_AUTO_KEY]);
    // Revoke first (above), then join an already-started document creation so
    // it cannot finish after Stop and escape document closure.
    if (creatingOffscreen) await creatingOffscreen.catch(() => {});
    if (intent !== sessionIntent) return { ok: false, why: 'session stop superseded' };
    const exists = await hasOffscreen();
    if (intent !== sessionIntent) return { ok: false, why: 'session stop superseded' };
    const reply = exists ? await offscreenCall('stop', undefined, () => intent === sessionIntent) : { ok: true, status: null };
    if (intent !== sessionIntent) return { ok: false, why: 'session stop superseded' };
    const remains = await hasOffscreen();
    if (intent !== sessionIntent) return { ok: false, why: 'session stop superseded' };
    if (remains) {
      const pending = chrome.offscreen.closeDocument();
      closingOffscreen = pending;
      try { await pending; }
      finally { if (closingOffscreen === pending) closingOffscreen = null; }
    }
    if (intent !== sessionIntent) return { ok: false, why: 'session stop superseded' };
    // A stopped session must not come back by itself: the remembered
    // configuration and the autostart opt-in are what a browser restart would
    // read, and "stop" means stop.
    await mutateConfig(intent, () => chrome.storage.local.remove([BG_CFG_KEY, BG_AUTO_KEY]));
    return auto ? { ...reply, autostart: false } : reply;
  }
  if (op === 'session.status') {
    // Bind authority before ANY storage/context await, not after an obsolete
    // configuration snapshot returns (otherwise a poll can adopt Stop's epoch).
    const requestedIntent = sessionIntent;
    const requestedRestart = restartIntent;
    // `autostart` is the worker's own knowledge, not the document's — the
    // document only knows whether a session is live. Merging it here means the
    // page can render the whole panel from one answer.
    const auto = Boolean((await chrome.storage.local.get(BG_AUTO_KEY))[BG_AUTO_KEY]);
    if (!(await hasOffscreen())) {
      // A remembered configuration with no document means the worker was
      // restarted (MV3 idle kill, extension reload) or the document was lost
      // while a background session was supposed to be running. Rebuilding it
      // here — not only on `onStartup`, which fires once per browser launch — is
      // what makes the session outlive the worker. It is the same user-enabled
      // autostart switch; nothing is resurrected that the user turned off.
      const remembered = auto ? await rememberedConfig() : null;
      if (requestedIntent !== sessionIntent || requestedRestart !== restartIntent) {
        return { ok: true, autostart: false, status: idleStatus() };
      }
      if (!remembered) {
        // A failed restart is reported instead of being hidden behind
        // "restarting" forever; the most recent failure is the useful one.
        return {
          ok: true,
          autostart: auto,
          status: { ...idleStatus(), state: restartError ?? 'idle' },
        };
      }
      if (restarting || restartError) {
        return { ok: true, autostart: auto, status: { ...idleStatus(), state: restartError ?? 'restarting' } };
      }
      restarting = true;
      const intent = sessionIntent;
      const retry = ++restartIntent;
      // Not awaited: a status poll must answer even while the Hub is slow.
      (async () => {
        if (intent !== sessionIntent || retry !== restartIntent) return;
        await hasOffscreen();
        if (intent !== sessionIntent || retry !== restartIntent) return;
        const reply = await offscreenCall('start', remembered,
          () => intent === sessionIntent && retry === restartIntent);
        if (intent !== sessionIntent || retry !== restartIntent) return;
        restartError = reply?.ok ? null : (reply?.why ?? 'offscreen did not answer');
      })().catch((error) => {
        if (intent === sessionIntent && retry === restartIntent) restartError = error?.message ?? String(error);
      }).finally(() => {
        if (retry === restartIntent) restarting = false;
      });
      return { ok: true, autostart: auto, status: { ...idleStatus(), state: 'restarting' } };
    }
    return { ...(await offscreenCall('status', undefined, () => requestedIntent === sessionIntent)), autostart: auto };
  }
  if (op === 'session.autostart') {
    const intent = sessionIntent;
    restartIntent += 1;
    await mutateConfig(intent, () => chrome.storage.local.set({ [BG_AUTO_KEY]: Boolean(payload.on) }));
    return { ok: true, autostart: Boolean(payload.on) };
  }
  return { ok: false, why: 'unknown-op' };
}

function idleStatus() {
  return { running: false, state: 'idle', exitState: '', nodeId: null, log: [] };
}

/// The configuration a background session would restart with, if it is complete.
async function rememberedConfig() {
  const cfg = (await chrome.storage.local.get(BG_CFG_KEY))[BG_CFG_KEY];
  return cfg?.hubUrl && cfg?.psk ? cfg : null;
}

/// Put the session back after a browser restart. `onStartup` fires once per
/// browser launch, which is exactly the moment the offscreen document no longer
/// exists and the remembered configuration is the only thing left.
async function autostart() {
  const intent = sessionIntent;
  const retry = restartIntent;
  const stored = await chrome.storage.local.get([BG_CFG_KEY, BG_AUTO_KEY]);
  const cfg = stored[BG_CFG_KEY];
  if (!stored[BG_AUTO_KEY] || !cfg?.hubUrl || !cfg?.psk) return;
  if (await hasOffscreen()) return;
  await offscreenCall('start', cfg, () => intent === sessionIntent && retry === restartIntent);
}

chrome.runtime.onStartup.addListener(() => {
  autostart().catch(() => {});
});

// ---- portal-facing port ----------------------------------------------------

// A connection from an untrusted origin may still ask to be trusted (`PAIR` is
// recorded as a pending request and surfaced in the popup), but it can never
// drive a frame. `PAIR` from an already-trusted origin is the portal's own
// "arm is active" bookkeeping — it grants nothing, so it cannot escalate.
chrome.runtime.onConnect.addListener((port) => {
  const origin = port.sender?.origin;
  if (!origin) {
    port.disconnect();
    return;
  }
  armFor(port);
  port.onDisconnect.addListener(() => {
    // Mandatory read: when the page holding its end of the port is navigated
    // into the back/forward cache (or closed), Chrome disconnects with an
    // error — leaving it unread logs "Unchecked runtime.lastError: The page
    // keeping the extension port is moved into back/forward cache…" here.
    void chrome.runtime.lastError;
    arms.delete(port);
    // Every stream dialled through this port is now undeliverable. Abort the
    // live fetch/socket and drop the bookkeeping, or the response pumps keep
    // writing into a dead channel until the target closes on its own.
    for (const [stream_id, s] of streams) {
      if (s.port !== port) continue;
      streams.delete(stream_id);
      try {
        s.controller?.abort();
        s.ws?.close();
      } catch {}
    }
  });
  port.onMessage.addListener(async (msg) => {
    // Control calls come back on the same Port as the frames, so a page needs
    // one channel and one trust decision for both. `handleCtl` does the gate.
    if (msg?.op === 'CTL') {
      const reply = await handleCtl(origin, msg.payload);
      post(port, { op: 'CTL_REPLY', req_id: msg.req_id, ...reply });
      return;
    }
    if (msg?.op === 'PAIR') {
      if (!(await isTrusted(origin))) {
        await notePending(origin);
        post(port, { op: 'PAIR_FAILED', why: 'origin-not-trusted', origin });
        return;
      }
      // The portal's pairing code is a UI affordance, not a credential: the
      // real gesture is the origin grant above, which no page can forge. So
      // there is nothing to persist here — but the fact that *this tab's* arm
      // went live is worth remembering, because the popup reports it.
      armFor(port).paired = true;
      post(port, { op: 'PAIRED', origin });
      return;
    }
    if (!(await isTrusted(origin))) {
      post(port, { op: 'UNAUTHORIZED', origin });
      return;
    }
    routeFrame(port, msg);
  });
});

// ---- frame routing ---------------------------------------------------------

/// Deliver one message over an arm Port. The page's end can die at any moment
/// between our frames (navigation, back/forward cache, tab close) — posting to
/// such a port throws, and every late pump below this point (response body
/// chunks, WebSocket relays, control replies) would surface as unhandled
/// errors. A dead port has no one left to tell; swallow and move on.
function post(port, msg) {
  try {
    port.postMessage(msg);
  } catch {}
}

async function routeFrame(port, frame) {
  const { stream_id, op } = frame;
  if (op === 'DIAL') {
    // Visible in the popup, so "the arm is on" can be told apart from "the arm
    // is on *and* something actually went through it".
    const arm = armFor(port);
    arm.dials += 1;
    arm.lastTarget = frame.addr ?? null;
  }
  try {
    switch (op) {
      case 'DIAL':
        await dial(port, stream_id, frame);
        break;
      case 'DATA':
        await onData(stream_id, frame);
        break;
      case 'EOF':
        await onEof(stream_id);
        break;
      case 'RESET':
        await reset(stream_id);
        break;
      default:
        post(port, { stream_id, seq: frame.seq, op: 'RESET', why: 'unknown-op' });
    }
  } catch (err) {
    post(port, { stream_id, seq: frame.seq, op: 'RESET', why: String(err) });
  }
}

// ---- http exit (CORS-exempt fetch) -----------------------------------------

async function dial(port, stream_id, frame) {
  const { addr, kind } = frame;
  if (kind === 'ws') {
    return dialWs(port, stream_id, addr);
  }
  const controller = new AbortController();
  // A request body cannot be known when DIAL arrives — the portal sends it in
  // the following DATA frames — so a DIAL that promises `body_len` bytes parks
  // here until they are all in. `need === 0` (GET/HEAD) fetches immediately.
  const need = frame.body_len | 0;
  const state = { controller, port, chunks: [], got: 0, need, eof: false, start: null };
  if (need > 0) state.bodyReady = new Promise((resolve) => (state.start = resolve));
  streams.set(stream_id, state);
  if (need > 0) await state.bodyReady;
  const body = need > 0 ? concatAll(state.chunks) : undefined;
  // redirect:'manual' so 3xx is surfaced to the portal rather than followed
  // silently; credentials:'omit' so the browser never attaches its own
  // credentials to a request made on a portal's behalf. The exit fetches with
  // exactly the headers the DIAL frame carried and nothing else — there is no
  // ambient credential to add, and nothing here should invent one.
  let res;
  try {
    res = await fetch(addr, {
      method: frame.method || 'GET',
      redirect: 'manual',
      credentials: 'omit',
      signal: controller.signal,
      headers: frame.headers || {},
      body,
    });
  } catch (err) {
    // A DIAL that never produces a response has to release its slot: `streams`
    // holds the whole buffered request body, so a refused / blocked / aborted
    // fetch would otherwise leave one entry behind per attempt for as long as
    // the exit tab lives. `pumpResponse`'s `finally` cannot cover this — it
    // only runs once there is a response to pump.
    streams.delete(stream_id);
    throw err;
  }
  sendMeta(port, stream_id, res);
  pumpResponse(port, stream_id, res);
}

async function sendMeta(port, stream_id, res) {
  const headers = [];
  res.headers.forEach((v, k) => headers.push([k, v]));
  post(port, { stream_id, op: 'META', status: res.status, headers });
}

async function pumpResponse(port, stream_id, res) {
  const reader = res.body?.getReader();
  if (!reader) {
    // A response can legitimately have no body: `HEAD`, 204/205/304, and the
    // opaque redirect a `redirect: 'manual'` fetch produces. The stream still
    // has to *end* — the caller resolves on EOF, and without this it waits for
    // a body that will never arrive while the peer on the other side of the
    // exit waits for a reply that never comes.
    post(port, { stream_id, op: 'EOF' });
    streams.delete(stream_id);
    return;
  }
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      post(port, { stream_id, op: 'DATA', data: b64(value) });
    }
    post(port, { stream_id, op: 'EOF' });
  } catch (err) {
    // A body that breaks mid-stream has to end the stream too, or the caller
    // sits on the reply timeout instead of learning that the fetch failed.
    post(port, { stream_id, op: 'RESET', why: String(err) });
  } finally {
    // Both directions are finished: the request body was complete before the
    // response began, so nothing else will arrive for this id. Keeping the
    // entry (and the buffered request body inside it) until the tab goes away
    // meant one leaked entry per request on a long-lived exit tab.
    streams.delete(stream_id);
  }
}

async function onData(stream_id, frame) {
  const s = streams.get(stream_id);
  if (!s) return;
  const chunk = unb64(frame.data);
  // A WebSocket stream is a live socket, not a buffered request body: push the
  // bytes straight through, in both directions.
  if (s.ws) {
    // …but a socket that is still handshaking cannot take a frame, and `send()`
    // on a CONNECTING socket throws. Queue instead of dropping: the caller's
    // stream is already open at the Hub by the time it sends, so its very first
    // frame routinely arrives before this socket is OPEN. Dropping it looked
    // like "the WebSocket relay is flaky" — it was losing frame #1 every time
    // the target was slower than the Hub.
    if (s.ws.readyState === WebSocket.OPEN) s.ws.send(chunk);
    else if (s.ws.readyState === WebSocket.CONNECTING) s.queue.push(chunk);
    return;
  }
  s.chunks.push(chunk);
  s.got += chunk.length;
  // Release the fetch parked in `dial` exactly once, as soon as the promised
  // body is complete (a DIAL with `body_len: 0` never parked).
  if (s.start && s.got >= s.need) {
    const start = s.start;
    s.start = null;
    start();
  }
}

async function onEof(stream_id) {
  const s = streams.get(stream_id);
  if (!s) return;
  if (s.ws) {
    try {
      s.ws.close();
    } catch {}
    return;
  }
  s.eof = true;
  // A DIAL that promised more bytes than it got must not hang: fetch with what
  // arrived rather than never answering the portal at all.
  if (s.start) {
    const start = s.start;
    s.start = null;
    start();
  }
}

async function reset(stream_id) {
  const s = streams.get(stream_id);
  if (!s) return;
  try {
    s.controller?.abort();
    s.ws?.close();
  } catch {}
  // Wake a DIAL still parked on a request body that will now never arrive. With
  // the controller already aborted its `fetch` rejects at once, which is what
  // frees the slot; without this the promise simply hung for the tab's lifetime.
  s.start?.();
  streams.delete(stream_id);
}

// ---- websocket exit (direct, no CORS on the WS handshake) -------------------

function dialWs(port, stream_id, addr) {
  const ws = new WebSocket(addr);
  ws.binaryType = 'arraybuffer';
  // `queue` holds frames that arrived while the socket was still handshaking
  // (see `onData`); `onopen` flushes them in order, so the target sees exactly
  // what the caller sent, in the order it sent it.
  const state = { ws, port, queue: [] };
  streams.set(stream_id, state);
  ws.onopen = () => {
    post(port, { stream_id, op: 'META', status: 101, headers: [] });
    for (const bytes of state.queue.splice(0)) {
      try {
        ws.send(bytes);
      } catch {
        break;
      }
    }
  };
  ws.onmessage = (ev) => {
    // Text frames arrive as `string` even with binaryType set — a target that
    // answers in text would otherwise be forwarded as zero bytes.
    const bytes =
      typeof ev.data === 'string' ? new TextEncoder().encode(ev.data) : new Uint8Array(ev.data);
    post(port, { stream_id, op: 'DATA', data: b64(bytes) });
  };
  // A failed handshake fires `error` and then `close`; dropping the entry here
  // as well keeps the WS arm on the same discipline as the HTTP one, so a
  // browser that only ever reports the error cannot leave the slot behind.
  ws.onerror = () => {
    post(port, { stream_id, op: 'RESET', why: 'ws-error' });
    streams.delete(stream_id);
  };
  ws.onclose = () => {
    post(port, { stream_id, op: 'EOF' });
    streams.delete(stream_id);
  };
}

// ---- tiny helpers ----------------------------------------------------------

function b64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s);
}
function unb64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function concatAll(chunks) {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

// The MV3 service worker is killed after ~30s idle. wsnet's 1 Hz
// responsibility-proof tick keeps resetting that timer (§10.2); if we are still
// killed, every open stream is aborted and the portal re-dials via its normal
// reconnect logic.
self.addEventListener('activate', () => {});
