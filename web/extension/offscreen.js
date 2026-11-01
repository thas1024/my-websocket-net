// wsnet Exit Arm — the background session host.
//
// Why this exists: the wasm core, the Hub WebSocket, the PSK and the 1 Hz
// responsibility proof all used to live in the portal tab, so closing the tab
// ended the session. An offscreen document is a real document (DOM, timers,
// WebSocket, WebAssembly) that outlives tabs and has no UI, which is exactly
// the host this role needs.
//
// What it does NOT do: it never runs the "reach a target through someone else's
// exit" flow. That is interactive by nature — you are looking at the result —
// so it stays in the portal page.
//
// It runs the same modules as the portal (`shared/`), copied in at build time
// by scripts/build-wasm.sh so there is one implementation, not two.

import { SessionLink } from './shared/session-link.js';
import { installArmRouter } from './shared/arm.js';
import { createBrowserServices } from './shared/services.js';

const MAX_LOG = 200;

let core = null;
let link = null;
let lifecycleGeneration = 0;
let coreLoad = null;
let state = 'idle';
/// The service this document publishes, if any. Kept separately from the
/// status line because the exit service overwrites that line with live
/// activity on every request — and a background session with no tab in front
/// of it has to keep saying what it is *for*.
let serviceName = '';
let activity = '';
let exitState = 'not an exit node';

let lines = [];

/// The configuration of the session this document was asked to keep alive.
///
/// Held so a dropped carrier can be re-established without a tab: nothing else
/// in the extension knows the key, and re-asking the portal would be asking a
/// page that may already be closed.
let liveCfg = null;
/// The session did not end because we stopped it or because the Hub rejected it.
/// This is the flag a retry loop must consult before reconnecting.
let shouldReconnect = false;
/// Bounded exponential backoff for that retry, with a jittered ceiling so two
/// arms on one Hub do not resynchronise after a Hub restart.
const RECONNECT_BASE_MS = 500;
const RECONNECT_MAX_MS = 30_000;
/// Attempts that grow the delay. The cap has to be low enough that a Hub who
/// comes back inside a normal outage wait (a restart, a redeploy) is retried at
/// the ceiling — 30 s of waiting must not turn into tens of minutes.
/// Bound so a session that can never come back cannot retry forever.
const RECONNECT_GROWTH_STEPS = 6;
/// Bound so a session that can never come back cannot retry forever. It is a
/// *duration*, not a count: at the 30 s ceiling a count would stop a background
/// session in about two minutes, which is shorter than an ordinary Hub
/// maintenance window and would break the very contract this exists for.
const RECONNECT_STOP_AFTER_MS = 30 * 60 * 1000;
/// When the current outage (degraded period) started.
let outageStartedAt = null;
let reconnectAttempt = 0;
let reconnectTimer = null;
/// Set once the Hub has answered with an unrecoverable verdict (bad PSK, a
/// rejected gate token). Retrying cannot fix it, so it must not be retried.
let terminalFailure = false;

function clearReconnect() {
  if (reconnectTimer) clearTimeout(reconnectTimer);
  reconnectTimer = null;
}

function scheduleReconnect() {
  if (!shouldReconnect || terminalFailure || !liveCfg) return;
  if (reconnectTimer) return; // one pending attempt at a time
  const now = Date.now();
  if (outageStartedAt === null) outageStartedAt = now;
  if (now - outageStartedAt >= RECONNECT_STOP_AFTER_MS) {
    // The outage outlived the budget. Say so once and stop: a popup that keeps
    // reading "connecting" forever is the state this batch exists to remove.
    terminalFailure = true;
    shouldReconnect = false;
    const seconds = Math.round((now - outageStartedAt) / 1000);
    state = `自动重连已停止：连续失败 ${seconds} 秒，请检查 Hub 地址与凭据`;
    log('session: ' + state);
    refreshExitState();
    return;
  }
  const exponent = Math.min(reconnectAttempt, RECONNECT_GROWTH_STEPS);
  const ceiling = Math.min(RECONNECT_MAX_MS, RECONNECT_BASE_MS * 2 ** exponent);
  // Jitter inside [50%, 100%] of the ceiling keeps two arms from synchronising
  // without ever exceeding it: the delay is the shorter of the two, not longer.
  const delay = Math.round(ceiling * (0.5 + Math.random() * 0.5));
  reconnectAttempt += 1;
  log(`session: carrier lost, retrying in ${delay} ms (attempt ${reconnectAttempt})`);
  reconnectTimer = setTimeout(async () => {
    reconnectTimer = null;
    await reconnect();
  }, delay);
}

/// One retry of the live session. A failure here keeps the backoff running; a
/// terminal verdict stops it for good.
async function reconnect() {
  if (!shouldReconnect || terminalFailure || !liveCfg) return;
  const generation = lifecycleGeneration;
  const cfg = { ...liveCfg };
  detachLink();
  try {
    state = 'reconnecting…';
    await connectLink(cfg, generation);
    if (generation !== lifecycleGeneration || !shouldReconnect) return;
    reconnectAttempt = 0;
    // A healthy session ends the outage: the next one gets a fresh budget.
    outageStartedAt = null;
    log('session: reconnected');
  } catch (e) {
    if (generation !== lifecycleGeneration || !shouldReconnect) return;
    if (e && e.terminal) {
      terminalFailure = true;
      shouldReconnect = false;
      state = '认证失败，已停止重试: ' + e.message;
      log('session: ' + state);
      refreshExitState();
      return;
    }
    state = 'reconnect failed: ' + e.message;
    refreshExitState();
    scheduleReconnect();
  }
}

/// Drops this document's reference to a link without re-triggering recovery.
function detachLink() {
  const old = link;
  link = null;
  if (old) {
    try {
      old.close();
    } catch {
      /* already closing */
    }
  }
}

function log(line) {
  lines.push(line);
  if (lines.length > MAX_LOG) lines.shift();
}

function refreshExitState() {
  exitState = serviceName
    ? `serving ${serviceName}` + (activity ? ` · ${activity}` : '')
    : activity || 'no published services';
}

/// The catalogue this session publishes, and the handler that serves it.
///
/// Built per connection rather than once: the list arrives with the
/// configuration, and the Hub was told exactly these names — a handler built
/// from an older list would accept a service nobody registered.
function buildServices(cfg) {
  const services =
    Array.isArray(cfg.services) && cfg.services.length
      ? cfg.services
      : cfg.exitService
        ? [{ name: cfg.exitService, kind: 'exit', target: '' }]
        : [];
  const handler = createBrowserServices({
    services,
    log,
    setState: (text) => {
      activity = text;
      refreshExitState();
    },
    // There is no page origin to grant here: the offscreen document *is* the
    // extension, and the session only starts because a trusted portal asked for
    // it. The arm's own origin gate still applies to real pages.
    isPaired: () => true,
  });
  return { services, handler };
}

async function loadCore() {
  if (!coreLoad) coreLoad = import('./pkg/wsnet_web.js').then(async (mod) => {
  // Two wasm-bindgen targets are shipped: `--target web` (the browser) exports
  // an async `default` initializer, `--target nodejs` (the e2e suite) initializes
  // on import. The portal and this document therefore have to accept both, or a
  // Node host fails the first hand-over with "mod.default is not a function".
  if (typeof mod.default === 'function') await mod.default();
  return mod;
  });
  try { return await coreLoad; } catch (error) { coreLoad = null; throw error; }
}

async function start(cfg) {
  const generation = ++lifecycleGeneration;
  shouldReconnect = false;
  clearReconnect();
  detachLink();
  liveCfg = { ...cfg };
  terminalFailure = false;
  reconnectAttempt = 0;
  outageStartedAt = null;
  try {
    if (!core) core = await loadCore();
    if (generation !== lifecycleGeneration) throw new Error('start superseded');
    await connectLink(cfg, generation);
    if (generation !== lifecycleGeneration) throw new Error('start superseded');
    shouldReconnect = true;
  } catch (e) {
    if (generation === lifecycleGeneration) {
      if (e && e.terminal) terminalFailure = true;
      liveCfg = null;
      shouldReconnect = false;
    }
    throw e;
  }
}

/// Builds the link, wires its drop hook and completes the Ready barrier.
///
/// A rejected promise means "this attempt failed": the caller decides whether
/// that is retryable, so nothing here loops on its own.
async function connectLink(cfg, generation = lifecycleGeneration) {
  if (!core) core = await loadCore();
  if (generation !== lifecycleGeneration || !liveCfg) throw new Error('connection superseded');
  state = 'connecting…';
  const { services, handler } = buildServices(cfg);
  serviceName = services
    .map((service) => `${service.name}（${service.kind === 'map' ? '映射' : '出口'}）`)
    .join('、');
  activity = '';
  refreshExitState();
  const attempt = new SessionLink({
    core,
    hubUrl: cfg.hubUrl,
    pskHex: cfg.psk,
    hubId: cfg.hubId || 'hub-a',
    keyId: cfg.keyId,
    nodeId: cfg.nodeId,
    services,
    // This document is `chrome-extension://…`, so it has no cookie for the Hub's
    // origin and `WebSocket` cannot set a header — the gate key, which the portal
    // handed over and this document keeps, goes in the upgrade URL instead.
    gateKey: cfg.gateKey || '',
    onLog: (entry) => { if (generation === lifecycleGeneration && attempt === link) log(entry); },
    onState: (s, kind) => {
      if (generation !== lifecycleGeneration || attempt !== link) return;
      state = s;
      if ((kind === 'closed' || kind === 'carrier-error') && shouldReconnect) scheduleReconnect();
    },
    onInboundOpen: handler.handleInboundOpen,
  });
  link = attempt;
  try {
    await attempt.connect();
    if (generation !== lifecycleGeneration || attempt !== link) {
      attempt.close();
      throw new Error('connection superseded');
    }
    refreshExitState();
  } catch (e) {
    try { attempt.close(); } catch {}
    // A closed carrier during the handshake is a retryable attempt failure; an
    // explicit refusal of our credential is not. The link already classifies it.
    if (generation === lifecycleGeneration && link === attempt) {
      // A refused credential is terminal and must not be retried; anything else
      // (Hub restarting, socket refused, timeout) is what the backoff is for.
      // During `start()` the caller is told first and recovery is armed after.
      const terminal = isTerminalFailure(e);
      e.terminal = terminal;
      link = null;
      if (terminal) {
        terminalFailure = true;
      } else if (shouldReconnect) {
        // Still running: keep retrying. During `start()` the caller is told
        // first and retry is armed only once the hand-over succeeded.
        scheduleReconnect();
      }
    }
    throw e;
  }
}

/// Whether the Hub's own verdict says retrying cannot help.
///
/// Only a refusal that names *our credential* is terminal. A socket that fails
/// while the Hub is restarting produces exactly the generic "the Hub refused the
/// WebSocket" wording (a browser reports a failed handshake as an `error` with no
/// status and no reason), so that case stays retryable — treating it as final
/// would make every Hub restart permanent.
function isTerminalFailure(error) {
  return error?.code === 'AUTH_REJECTED' || error?.code === 'CONFIG_REJECTED';
}

async function stop() {
  lifecycleGeneration += 1;
  shouldReconnect = false;
  terminalFailure = false;
  reconnectAttempt = 0;
  outageStartedAt = null;
  clearReconnect();
  liveCfg = null;
  detachLink();
  state = 'idle';
  serviceName = '';
  activity = '';
  refreshExitState();
}

function snapshot() {
  return {
    running: Boolean(link && link.ready),
    state,
    exitState,
    nodeId: link?.nodeId ?? null,
    reconnectAttempt,
    retrying: Boolean(reconnectTimer),
    terminalFailure,
    log: lines.slice(-40),
  };
}

// Registered synchronously, before the wasm loads: the worker may message us
// the instant `chrome.offscreen.createDocument` resolves.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.target !== 'offscreen') return;
  (async () => {
    try {
      switch (msg.op) {
        case 'start':
          await start(msg.cfg);
          sendResponse({ ok: true, status: snapshot() });
          break;
        case 'stop':
          await stop();
          sendResponse({ ok: true, status: snapshot() });
          break;
        case 'status':
          sendResponse({ ok: true, status: snapshot() });
          break;
        default:
          sendResponse({ ok: false, why: 'unknown-op', status: snapshot() });
      }
    } catch (e) {
      sendResponse({ ok: false, why: e.message, status: snapshot() });
    }
  })();
  return true; // async response
});

installArmRouter();
log('offscreen host ready');

