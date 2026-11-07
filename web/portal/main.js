// wsnet portal — JS driver.
//
// Two roles, one page (docs/RESEARCH-BROWSER-CLIENT.md §10):
//
//   A) EXIT NODE — this browser publishes a service on the Hub. A peer's
//      `Open(Service{node,name})` arrives here, and the exit arm (MV3
//      extension) performs the real CORS-exempt fetch. The browser is the
//      egress; the Hub only relays sealed frames.
//
//   B) VIA EXIT — this page opens a stream to A's service
//      (`session_open_service`) and sends one JSON line
//      `{"method":…,"url":…,"body_len":…}` plus the body. A answers with a JSON
//      header line then the raw body. `ws(s)://` targets stay open and relay
//      bytes both ways.
//
// The session pump lives in `./session-link.js` (shared with the e2e suite).

import { SessionLink } from './session-link.js';
import { ARM, installArmRouter, setArmControlHandler, armCtl } from './arm.js';
import { createBrowserServices } from './services.js';
import { concat } from './bytes.js';

const $ = (id) => document.getElementById(id);
const log = (line) => {
  const el = $('driver-log');
  el.textContent += line + '\n';
};

/// Writes a status line: the Chinese text a person reads, plus a stable English
/// token on `data-state`.
///
/// The two are separate on purpose. The e2e suite asserts on the token, so a
/// wording change here can never break it, and a translation never has to keep
/// an English substring alive just to keep a test green.
function setState(id, text, token) {
  const el = $(id);
  el.textContent = text;
  if (token) el.dataset.state = token;
}

// ---- wasm core -------------------------------------------------------------

const CONN_KEY = 'wsnet-conn'; // localStorage slot: last successful connection

/// Reads a bootstrap link: `#hub=…&node=…&key=…&psk=…&exit=…&svc=…`.
///
/// Every field is optional, and only the ones actually present come back. That
/// matters for the Hub's own links: the Hub cannot know its public URL, so
/// `wsnet hub node add` prints a link without `hub` and the page fills it in from
/// its own origin. A missing field must therefore *not* erase what another source
/// supplied.
///
/// `svc` is repeatable and carries the published catalogue in one string each:
/// `svc=exit:web-exit` or `svc=map:local-web:http://127.0.0.1:8080`. It is
/// additive with the older single `exit=`, which still works.
///
/// The fragment is cleared immediately after reading. It never reaches a server
/// (browsers do not send it), and clearing it keeps the key out of screenshots,
/// history entries and any link copied from the address bar.
function applyBootstrap() {
  if (!location.hash || location.hash.length < 2) return null;
  const p = new URLSearchParams(location.hash.slice(1));
  const cfg = {};
  for (const [param, field] of [
    ['hub', 'hubUrl'],
    ['key', 'keyId'],
    ['node', 'nodeId'],
    ['psk', 'psk'],
    ['exit', 'exitService'],
    // `/enter` answers with this: a ticket it minted for this visit (R1-d),
    // handed over in the fragment rather than in a cookie. A fragment is never
    // sent to a server, so unlike a query parameter it cannot reach a proxy
    // log — which is the whole reason it is the fragment and not `?gate=`.
    ['gate', 'gateKey'],
  ]) {
    const value = p.get(param);
    if (value) cfg[field] = value;
  }
  const services = p
    .getAll('svc')
    .map(parseServiceSpec)
    .filter(Boolean);
  if (services.length) cfg.services = services;
  history.replaceState(null, '', location.pathname + location.search);
  return Object.keys(cfg).length ? cfg : null;
}

/// `kind:name` or `kind:name:target` → `{name, kind, target}`. The target is
/// everything after the second colon, because a URL contains colons of its own.
function parseServiceSpec(spec) {
  const [kind, name, ...rest] = String(spec).split(':');
  if (!name) return null;
  return {
    name: name.trim(),
    kind: kind === 'map' ? 'map' : 'exit',
    target: rest.join(':').trim(),
  };
}

/// Remembers a working configuration for this origin.
///
/// `localStorage` is already scoped to the origin, so this is "the last
/// connection to *this* Hub" — which is the only thing that may be reused
/// without asking.
///
/// A patch, not a replacement. Callers learn one field at a time — the gate key
/// when `/enter` hands it over, the rest when a connection succeeds — and a
/// whole-record write blanks everything the caller did not mention. That is
/// exactly how the gate key used to disappear: the successful connect wrote the
/// record from the form fields, which do not include it.
function rememberConfig(patch) {
  const next = { ...(rememberedConfig() || {}), ...patch };
  if (!next.hubUrl && !next.gateKey) return;
  localStorage.setItem(
    CONN_KEY,
    JSON.stringify({
      hubUrl: next.hubUrl || '',
      keyId: next.keyId || '',
      nodeId: next.nodeId || '',
      psk: next.psk || '',
      exitService: next.exitService || '',
      // The whole catalogue, not a patch: it is a snapshot of the table the
      // person is looking at, and merging two catalogues would publish services
      // nobody asked for.
      services: Array.isArray(next.services) ? next.services : [],
      // The gate credential, on purpose. Since R1-d that is an `/enter` ticket
      // the Hub minted for this browser — not the deployment key, which never
      // reaches the page at all. It is the same storage the PSK has always
      // used, with the same exposure, and the alternative is sending the
      // operator back through `/enter` on every reload. The ticket expires on
      // its own (24 h) and is refreshed by re-entering `/enter`.
      gateKey: next.gateKey || '',
    }),
  );
}

function fillForm(cfg) {
  if (cfg.hubUrl) $('hub-url').value = cfg.hubUrl;
  if (cfg.keyId) $('key-id').value = cfg.keyId;
  if (cfg.nodeId) $('node-id').value = cfg.nodeId;
  if (cfg.psk) $('psk').value = cfg.psk;
  if (cfg.gateKey) $('gate-key').value = cfg.gateKey;
  if (Array.isArray(cfg.services) && cfg.services.length) {
    renderServices(cfg.services);
  } else if (cfg.exitService) {
    // Older records (and `#exit=`) only know the one-service shape.
    renderServices([{ name: cfg.exitService, kind: 'exit', target: '' }]);
  }
  // Programmatic `.checked` fires no `change` event, so the panel toggle has
  // to be re-run by hand (bootstrap runs before the listener exists anyway).
  if (typeof syncArmPanel === 'function') syncArmPanel();
}

function rememberedConfig() {
  try {
    return JSON.parse(localStorage.getItem(CONN_KEY) || 'null');
  } catch {
    return null;
  }
}

// ---- published services ----------------------------------------------------

/// The Hub's own rule (`wsnet_routing::dest::is_slug`). Checking it here means
/// a typo is a sentence in the status line instead of a `Hello` the Hub refuses
/// without saying which name was wrong.
function isSlug(value) {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value);
}

/// One table row. Built in JS because the catalogue is a list the user grows at
/// runtime; the static markup above carries no user input, and every value is
/// written through `.value`/`.textContent`, never into `innerHTML`.
function serviceRow(spec = {}) {
  const row = document.createElement('tr');
  row.innerHTML =
    '<td><input type="checkbox" class="svc-on" checked /></td>' +
    '<td><input class="svc-name" placeholder="web-exit" /></td>' +
    '<td><select class="svc-kind">' +
    '<option value="exit">出口</option><option value="map">映射</option></select></td>' +
    '<td><input class="svc-target" placeholder="http://127.0.0.1:8080" /></td>' +
    '<td><button type="button" class="svc-del">删除</button></td>';
  row.querySelector('.svc-on').checked = spec.enabled !== false;
  row.querySelector('.svc-name').value = spec.name || '';
  row.querySelector('.svc-kind').value = spec.kind === 'map' ? 'map' : 'exit';
  row.querySelector('.svc-target').value = spec.target || '';
  // Every control that changes *whether* a row counts has to re-run the panel
  // toggle: unticking the last service means nothing is published, and the arm
  // section exists only for a browser that publishes something.
  row.querySelector('.svc-on').addEventListener('change', syncArmPanel);
  row.querySelector('.svc-kind').addEventListener('change', syncArmPanel);
  row.querySelector('.svc-del').addEventListener('click', () => {
    row.remove();
    syncArmPanel();
  });
  return row;
}

function renderServices(list) {
  $('svc-body').replaceChildren(...list.map(serviceRow));
  syncArmPanel();
}

/// The catalogue the form currently describes.
///
/// A row with no name is not a service, and a duplicate name is dropped: the Hub
/// keys services by name, so the second registration of one name would either be
/// refused or shadow the first, and the person would never learn which won.
function readServices() {
  const seen = new Set();
  const out = [];
  for (const row of $('svc-body').querySelectorAll('tr')) {
    if (!row.querySelector('.svc-on').checked) continue;
    const name = row.querySelector('.svc-name').value.trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    const kind = row.querySelector('.svc-kind').value === 'map' ? 'map' : 'exit';
    out.push({
      name,
      kind,
      target: kind === 'map' ? row.querySelector('.svc-target').value.trim() : '',
    });
  }
  return out;
}

/// Why this catalogue cannot be published, or `null` when it can.
function serviceProblem(list) {
  for (const service of list) {
    if (!isSlug(service.name)) {
      return `服务名“${service.name}”不是合法 slug（字母或数字开头，只含字母、数字、. _ -）`;
    }
    if (service.kind !== 'map') continue;
    let url;
    try {
      url = new URL(service.target);
    } catch {
      return `映射服务“${service.name}”的目标“${service.target}”不是完整 URL（例：http://127.0.0.1:8080）`;
    }
    if (!/^https?:$/.test(url.protocol)) {
      return `映射服务“${service.name}”的目标必须是 http:// 或 https://`;
    }
  }
  return null;
}

let core = null; // the wasm module namespace
async function loadCore() {
  try {
    const mod = await import('./pkg-web/wsnet_web.js');
    await mod.default();
    core = mod;
    log('wasm 核心已加载');
    // The sources are layered rather than tried in turn, because they answer
    // different questions: the origin says *where the Hub is*, the fragment says
    // *who this browser is*, `/bootstrap.json` says both (loopback `wsnet
    // portal`), and `localStorage` says what worked last time. Later layers win,
    // and each one only contributes the fields it actually has.
    const hash = applyBootstrap();
    const served = await servedBootstrap();
    const here = sameOriginConfig();
    const cfg = { ...(here || {}), ...(served || {}), ...(hash || {}) };
    // The fragment was the only copy of the gate key and it has just been
    // cleared, so write it down before anything else can happen. Deliberately
    // independent of the PSK: `/enter` hands over its credential on its own,
    // and requiring a complete node config here is what made a reload forget it.
    if (cfg.gateKey) rememberConfig(cfg);
    // R1-d: the credential is now a 24-hour ticket. Say so once, in hours, so
    // an operator is not surprised by a refusal tomorrow — and so "why did it
    // stop working" has an answer in the log before it is asked.
    if (cfg.gateKey) {
      const expiry = gateTicketExpiry();
      if (expiry !== null) {
        const hoursLeft = Math.round((expiry * 1000 - Date.now()) / 3_600_000);
        if (hoursLeft <= 0) {
          log('闸门凭据（/enter 票据）已过期：连接会被拒，请打开 /enter 重新进入');
        } else if (hoursLeft <= 1) {
          log('闸门凭据（/enter 票据）将在一小时内过期，建议尽快打开 /enter 重新进入');
        } else {
          log(`闸门凭据为 /enter 票据，约 ${hoursLeft} 小时后过期`);
        }
      }
    }
    if (cfg.hubUrl || cfg.psk || cfg.gateKey) {
      cfg.source =
        cfg.source || (hash ? '引导链接' : served ? 'wsnet portal' : '本页面');
      fillForm(cfg);
      // The first `refreshPeers()` runs at module load, before this function has
      // filled the key in, so it reports the "no key" 404. Ask again now that the
      // page actually holds one — otherwise a reload looks like the key did not
      // take effect for five seconds.
      if (cfg.gateKey) refreshPeers();
      if (cfg.hubUrl && cfg.psk) {
        rememberConfig(cfg);
        // Ask the extension before connecting: if it already holds a session for
        // this node, connecting here too would put two sessions behind one node
        // id. The arm probe runs at module load and the wasm import takes far
        // longer, so `armPresent` is settled by the time we get here.
        const bg = await probeBackground();
        if (bgActive(bg) && (!bg.nodeId || bg.nodeId === bgConfig().nodeId)) {
          releaseLocalSession();
          log('该节点已在扩展中连接——本页不再重复连接');
          return true;
        }
        log(`连接参数来自 ${cfg.source}——开始连接`);
        connectHub();
      } else {
        log(`Hub 地址已从 ${cfg.source} 预填；粘贴密钥后即可连接`);
      }
    }
    return true;
  } catch (e) {
    log('wasm 核心加载失败（需重新生成胶水代码，见 web/README.md）：' + e.message);
    setState('conn-state', '核心缺失', 'error');
    return false;
  }
}

/// `/bootstrap.json` is served by `wsnet portal --config`: it carries this
/// machine's Hub URL, node id and key, so the page opens already connected.
/// Loopback-only and `no-store` on the server side. A Hub-served portal has no
/// such file (the Hub will not hand out a key), which is why
/// `sameOriginConfig()` follows this source rather than replacing it.
async function servedBootstrap() {
  // The Hub never serves `/bootstrap.json` (it will not hand out a key), so on a
  // Hub-served page the fetch is a guaranteed 404 — and a 404 in the console on
  // every load teaches people to ignore console errors. The mount path already
  // says which of the two deployments this is.
  if (location.pathname.startsWith('/portal')) return null;
  try {
    const response = await fetch('./bootstrap.json', { cache: 'no-store' });
    if (!response.ok) return null;
    const body = await response.json();
    if (!body || !body.hub || !body.psk) return null;
    return {
      hubUrl: wsUrlFrom(body.hub),
      keyId: body.key_id || '',
      nodeId: body.node_id || '',
      psk: body.psk,
      exitService: body.exit_service || '',
      // `wsnet portal --map` fills this in, one `kind:name[:target]` per entry.
      services: Array.isArray(body.services)
        ? body.services.map(parseServiceSpec).filter(Boolean)
        : [],
      source: 'wsnet 门户',
    };
  } catch {
    return null;
  }
}

/// `client.toml` carries the Hub's HTTP base URL; the carrier needs the
/// WebSocket endpoint derived from it (`https://h:p` → `wss://h:p/ws`).
function wsUrlFrom(hub) {
  const trimmed = String(hub).trim().replace(/\/+$/, '');
  if (/^wss?:\/\//i.test(trimmed)) {
    return /\/ws$/.test(trimmed) ? trimmed : `${trimmed}/ws`;
  }
  const scheme = trimmed.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://');
  return `${scheme.replace(/\/+$/, '')}/ws`;
}

/// The page was served by the Hub, so the Hub is this origin.
///
/// This is what makes a deployment self-contained: `wsnet hub serve` hands out
/// the portal from `/portal/`, the page derives `wss://<same host>/ws` from where
/// it came from, and the only thing left to supply is the node's key — which the
/// operator can put in the fragment (`#node=…&key=…&psk=…`, never sent to any
/// server) to make the whole thing one click.
///
/// The mount path is the test, not the origin: the Hub always serves the page
/// under `/portal/`, so anything else (`python -m http.server` in `web/portal`
/// during development) is a static host whose origin is not a Hub. Those keep
/// working from `localStorage` alone.
///
/// A remembered key is reused, because `localStorage` is already scoped to this
/// origin: coming back to the same Hub should not mean pasting the key again.
/// The remembered *Hub URL* is deliberately overridden when the mount matches —
/// the origin is the authority on where the Hub is, and a stale remembered URL
/// would silently connect somewhere else.
function sameOriginConfig() {
  if (!/^https?:$/.test(location.protocol)) return null;
  const remembered = rememberedConfig();
  if (!location.pathname.startsWith('/portal')) {
    return remembered ? { ...remembered, source: '上次连接' } : null;
  }
  return {
    ...(remembered || {}),
    hubUrl: wsUrlFrom(location.origin),
    source: '本 Hub',
  };
}

// ---- session link ----------------------------------------------------------

let link = null;
/// Bumped whenever this tab gives a session up. A closed link still reports
/// `closed` through its state callback, and without this the status line of
/// whatever replaced it would be overwritten by the corpse.
let linkEpoch = 0;

/// The inbound handler for the session this tab runs, built from the form.
///
/// Per connection rather than module-level: the catalogue is what the table
/// says at the moment Connect is pressed, and a handler holding a stale list
/// would accept a name the Hub was never told about.
function buildServices() {
  const services = readServices();
  const handler = createBrowserServices({
    services,
    log,
    setState: (text) => {
      $('exit-state').textContent = text;
    },
    isPaired: () => armPaired,
  });
  return { services, handler };
}

/// What the status line says once the session is Ready.
function describeServices(served, specs) {
  if (!served.length) return '未发布任何服务';
  const maps = specs.filter((s) => s.kind === 'map' && served.includes(s.name)).length;
  const exits = served.length - maps;
  const kinds = [];
  if (maps) kinds.push(`${maps} 个映射`);
  if (exits) kinds.push(`${exits} 个出口`);
  return `正在发布 ${served.join('、')}（${kinds.join(' + ')}）`;
}

async function connectHub() {
  if (!core) {
    if (!(await loadCore())) return;
  }
  if (link) link.close();
  const { services, handler } = buildServices();
  const problem = serviceProblem(services);
  if (problem) {
    log(problem);
    setState('conn-state', problem, 'error');
    return;
  }
  // A `WebSocket` cannot carry a header, so the gate key goes in the upgrade URL —
  // the same key this page already holds, with nothing to mint and nothing to
  // expire. An ungated Hub ignores it, so both cases use one code path.
  const epoch = ++linkEpoch;
  link = new SessionLink({
    core,
    hubUrl: $('hub-url').value.trim(),
    gateKey: gateKey(),
    pskHex: $('psk').value.trim(),
    hubId: 'hub-a', // TODO: hub selection UI once multi-hub portals matter
    keyId: $('key-id').value.trim() || 'browser-client-1',
    nodeId: $('node-id').value.trim() || 'browser-portal',
    services,
    onLog: log,
    onState: (s, token) => {
      if (epoch === linkEpoch) setState('conn-state', s, token);
    },
    onInboundOpen: handler.handleInboundOpen,
  });
  try {
    await link.connect(); // Auth -> AuthOk -> Hello -> HelloOk (Ready)
    // The key that just worked is the one worth keeping, and it has to be part
    // of the record: writing it out by hand here is what used to drop `gateKey`
    // and leave the next reload with an empty field.
    rememberConfig({
      hubUrl: link.hubUrl,
      keyId: link.keyId,
      nodeId: link.nodeId,
      psk: $('psk').value.trim(),
      services,
      exitService: services.find((s) => s.kind === 'exit')?.name || '',
      gateKey: gateKey(),
    });
    setState(
      'exit-state',
      describeServices(handler.names, services),
      handler.names.length ? 'serving' : 'idle',
    );
  } catch (e) {
    log('连接失败：' + e.message);
    setState('conn-state', '出错', 'error');
  }
}

// ---- exit arm (MV3 extension) ----------------------------------------------

let armPaired = false;
let armPresent = false;
/// The extension's version, as announced. `0.3.0` is the first one that can
/// host the session in an offscreen document, so everything below asks first.
let armVersion = '0';
/// One "may I?" per page load — the extension remembers it as a pending request.
let armAsked = false;
/// `pair` grants nothing (the origin grant is the real gate), so ask once per
/// page load instead of making the user click a button for it.
let armAutoPair = false;

function listenArm() {
  // arm.js owns the window listener; what lands here is only control.
  setArmControlHandler((payload) => {
    const d = { payload };
    if (d.payload.op === 'ARM_PRESENT') {
      armPresent = true;
      armVersion = d.payload.version || '0';
      // The extension injects into every page, so "present" alone says nothing
      // about whether this origin may drive it — the user grants that in the
      // extension popup. Reporting the two states differently is the whole
      // point: "not trusted" is actionable, "no extension" is not.
      if (d.payload.trusted === false) {
        setState(
          'arm-state',
          '扩展已安装，但本站点未受信任——请打开扩展弹窗，点“信任本站点”',
          'untrusted',
        );
        $('pair-ui').hidden = true;
        // Say so out loud, once. The refusal is recorded by the extension and
        // surfaced as a "Requested access" row, so the user does not have to
        // work out which origin to grant.
        if (!armAsked) {
          armAsked = true;
          window.postMessage(
            { target: ARM, frame: { op: 'PAIR', code: 'request' } },
            window.location.origin,
          );
        }
        return;
      }
      setState('arm-state', '扩展已安装——正在激活出口臂…', 'activating');
      // Until now the background panel said "needs the extension"; find out what
      // is actually there. Once per page — a live session starts its own poll.
      if (!bgProbed) {
        bgProbed = true;
        probeBackground();
      }
      if (!armAutoPair) {
        armAutoPair = true;
        window.postMessage(
          { target: ARM, frame: { op: 'PAIR', code: 'auto' } },
          window.location.origin,
        );
      }
    } else if (d.payload.op === 'PAIRED') {
      armPaired = true;
      setState('arm-state', '已配对——跨域限制已解除', 'paired');
      $('pair-ui').hidden = true;
    } else if (d.payload.op === 'PAIR_FAILED') {
      // Same wording as the untrusted announcement above: the page says one
      // thing, whichever message happens to arrive last.
      setState(
        'arm-state',
        d.payload.why === 'origin-not-trusted'
          ? '扩展已安装，但本站点未受信任——请打开扩展弹窗，点“信任本站点”'
          : '配对失败——配对码不一致',
        d.payload.why === 'origin-not-trusted' ? 'untrusted' : 'pair-failed',
      );
      // Only offer the manual code UI when pairing failed for a reason the user
      // can retry; on an untrusted origin there is nothing a code would fix.
      if (d.payload.why !== 'origin-not-trusted' && $('pair-ui').hidden) showPairing();
    } else if (d.payload.op === 'ARM_DISCONNECTED') {
      armPaired = false;
      // Allow the next `ARM_PRESENT` to auto-pair again: a re-announce (e.g.
      // after the page returns from the back/forward cache, or after the
      // worker was recycled) comes with a brand-new Port that is not paired,
      // so the once-per-page guard must not suppress the fresh handshake.
      armAutoPair = false;
      setState('arm-state', '扩展已断开', 'disconnected');
      // A background session cannot outlive the extension, so stop pretending
      // it might: the next status poll would only time out.
      if (bgTimer) {
        clearInterval(bgTimer);
        bgTimer = null;
      }
      renderBackground(null);
    }
  });
  installArmRouter();
  probeArm();
}

/// The content script announces itself at `document_start`, which is before
/// this module runs, so the announcement is usually lost. Probe for a while
/// instead of waiting passively.
function probeArm() {
  const deadline = Date.now() + 5000;
  const tick = () => {
    if (armPresent) return;
    window.postMessage({ target: ARM, frame: { op: 'ARM_PROBE' } }, window.location.origin);
    if (Date.now() < deadline) setTimeout(tick, 300);
    else if (!armPresent) {
      setState(
        'arm-state',
        '没有检测到扩展——可从 /download/extension.zip 安装，或只跑 TCP 出口',
        'missing',
      );
      // Say the same thing on the background panel instead of leaving it at the
      // neutral "no background session", which reads like "installed, idle".
      renderBackground(null);
    }
  };
  tick();
}

function pairingCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(3));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function showPairing() {
  $('pair-ui').hidden = false;
  $('pair-code').textContent = pairingCode();
}

function pairArm() {
  window.postMessage(
    { target: ARM, frame: { op: 'PAIR', code: $('pair-code').textContent } },
    window.location.origin,
  );
}

// ---- background session (offscreen document) ------------------------------

// Why this exists: the wasm core, the Hub WebSocket, the PSK and the 1 Hz
// responsibility proof all used to live in this tab, so closing the tab ended
// the session. An offscreen document is a real document that outlives tabs and
// has no UI, so the extension can host the session and the tab can go back to
// being what it should have been: a launcher and a status view (§10.8).
//
// The page never holds the background session's credential after the handover —
// it hands the configuration over once and then talks to the extension about
// state, not bytes.

/// `0.3.0` is where the offscreen host landed. Compared numerically, because
/// string comparison puts "0.10.0" before "0.3.0".
function versionAtLeast(version, want) {
  const a = String(version).split('.').map((n) => parseInt(n, 10) || 0);
  const b = String(want).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const d = (a[i] || 0) - (b[i] || 0);
    if (d !== 0) return d > 0;
  }
  return true;
}

function canRunInBackground() {
  return armPresent && versionAtLeast(armVersion, '0.3.0');
}

let bgStatus = null;
let bgTimer = null;
/// Whether this page has already asked the extension about a background
/// session. `ARM_PRESENT` can arrive several times (it is re-announced when the
/// origin grant changes), and each answer would cost a round trip.
let bgProbed = false;

/// A session exists if it is Ready *or* still connecting: "connecting…" is just
/// as much a session this tab must not duplicate.
function bgActive(status) {
  return Boolean(status && (status.running || (status.state && status.state !== 'idle')));
}

function bgConfig() {
  return {
    hubUrl: $('hub-url').value.trim(),
    keyId: $('key-id').value.trim() || 'browser-client-1',
    nodeId: $('node-id').value.trim() || 'browser-portal',
    psk: $('psk').value.trim(),
    services: readServices(),
  };
}

function renderBackground(status) {
  bgStatus = status ?? null;
  const line = $('bg-state');
  const logEl = $('bg-log');
  if (!status) {
    line.className = 'state';
    // Three different problems, three different actions: nothing installed,
    // installed but too old, or installed and simply not running. Saying
    // "no background session" for all three would send people to the wrong fix.
    if (!armPresent) {
      line.textContent = '需要扩展——可从 /download/extension.zip 安装';
      line.dataset.state = 'needs-extension';
    } else if (!canRunInBackground()) {
      line.textContent = `当前扩展（${armVersion}）无法承载后台会话——请从 /download/extension.zip 重装`;
      line.dataset.state = 'too-old';
    } else {
      line.textContent = '没有后台会话';
      line.dataset.state = 'none';
    }
    logEl.textContent = '';
    return;
  }
  if (!bgActive(status)) {
    line.className = 'state';
    line.textContent = '没有后台会话';
    line.dataset.state = 'none';
    logEl.textContent = '';
    return;
  }
  line.className = status.running ? 'state' : 'state warn';
  line.dataset.state = status.running ? 'running' : 'connecting';
  line.textContent =
    (status.running ? `正在扩展中运行，节点“${status.nodeId}”` : status.state) +
    (status.exitState ? ` —— ${status.exitState}` : '') +
    ' · 本标签页可以关闭了';
  logEl.textContent = (status.log || []).slice(-10).join('\n');
}

/// The extension owns the node now, so this tab has to let go of it: one node
/// is one session, and two would fight over the same id at the Hub.
function releaseLocalSession() {
  // Invalidate first: `close()` reports `closed` through the state callback, and
  // that must not land on top of the line written below.
  linkEpoch += 1;
  if (link) {
    try {
      link.close();
    } catch {}
    link = null;
  }
  setState('conn-state', '在后台运行中', 'background');
  setState('exit-state', '由后台会话提供服务', 'background');
}

async function probeBackground() {
  if (!canRunInBackground()) {
    renderBackground(null);
    return null;
  }
  const reply = await armCtl({ op: 'session.status' }, 6000);
  if (!reply || reply.ok === false) {
    renderBackground(null);
    return null;
  }
  $('bg-autostart').checked = Boolean(reply.autostart);
  renderBackground(reply.status);
  if (bgActive(reply.status)) startBgPoll();
  return reply.status;
}

/// Poll only while a background session exists. Polling unconditionally would
/// wake the service worker every couple of seconds for a session that is not
/// there, which is exactly the battery cost MV3 exists to avoid.
function startBgPoll() {
  if (bgTimer) return;
  bgTimer = setInterval(async () => {
    if (!canRunInBackground()) return;
    const reply = await armCtl({ op: 'session.status' }, 6000);
    if (!reply?.ok) return;
    renderBackground(reply.status);
    if (!bgActive(reply.status)) {
      clearInterval(bgTimer);
      bgTimer = null;
    }
  }, 2000);
}

/// The gate credential this page holds, or '' if it has none.
///
/// Since R1-d this is normally an `/enter` ticket: the Hub minted it in the
/// redirect's fragment, with a fresh sid per entry and a 24-hour expiry. An
/// operator may also paste the raw key here (older flows, direct admin use).
/// Either way it is kept in `localStorage` next to the PSK. Tickets expire —
/// see `gateTicketExpiry()` and the `/enter` re-entry link in the peers panel.
function gateKey() {
  return $('gate-key').value.trim();
}

/// When the stored credential stops working, if it is an `/enter` ticket.
///
/// The ticket's first dot-separated field is its expiry in unix seconds — the
/// Hub minted it that way and until now the page had no use for the field. A
/// raw key never matches the shape, which is the exact discrimination needed:
/// only a ticket can expire, so only a ticket gets an expiry hint and a
/// re-entry link. Returns `null` for anything that is not a ticket.
function gateTicketExpiry() {
  const match = /^(\d+)\.[0-9a-f]{32}\.[0-9a-f]{64}$/.exec(gateKey());
  return match ? Number(match[1]) : null;
}

/// Whether the stored ticket is expired or will be within the hour.
///
/// Used to add one honest sentence to the peers/join panels when a 404 arrives:
/// the gate answers a stale ticket with the same 404 as an unpublished list or
/// a missing path, and that is by design — so the page cannot *detect* the
/// expiry, but it can see the possibility and say so.
function gateTicketStale() {
  const expiry = gateTicketExpiry();
  return expiry !== null && expiry * 1000 < Date.now() + 3_600_000;
}

/// `Authorization` for a request the Hub's gate will see.
///
/// The value is the `/enter` ticket (or a pasted raw key) sent as `Basic` with
/// an empty username — the same shape `curl -u :key` sends, and the Hub accepts
/// either half of the pair. Unlike a `WebSocket` handshake a page can set
/// headers, so there is nothing to work around; the value is bounded in time
/// rather than being the deployment secret.
function gateHeaders() {
  const key = gateKey();
  if (!key) return {};
  // `btoa` is Latin-1 only. A key is hex in practice, but it does not have to be.
  const bytes = new TextEncoder().encode(':' + key);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return { authorization: 'Basic ' + btoa(binary) };
}

async function startBackground() {
  const cfg = bgConfig();
  if (!cfg.hubUrl || !cfg.psk) {
    setState('bg-state', '请先填好 Hub 地址和密钥', 'error');
    return;
  }
  const problem = serviceProblem(cfg.services);
  if (problem) {
    setState('bg-state', problem, 'error');
    return;
  }
  // Give up the tab's own session *before* starting the other one. Two sessions
  // behind one node id would leave the Hub choosing between them, and it would
  // be choosing at random.
  const hadLocal = Boolean(link);
  releaseLocalSession();
  setState('bg-state', '正在扩展里启动…', 'starting');
  // Starting compiles the wasm core in a fresh document, so this is the slow call.
  // There is nothing to re-mint if it fails: the gate key is the same value on
  // every attempt, so a retry would only repeat a real refusal.
  const reply = await armCtl({ op: 'session.start', cfg: { ...cfg, gateKey: gateKey() } }, 30000);
  if (reply?.ok) {
    renderBackground(reply.status);
    startBgPoll();
    return;
  }
  setState('bg-state', `启动失败：${reply?.why ?? '扩展没有回应'}`, 'error');
  // Put the tab back the way it was rather than leaving the user with nothing.
  if (hadLocal) connectHub();
}

async function stopBackground() {
  const reply = await armCtl({ op: 'session.stop' }, 15000);
  if (bgTimer) {
    clearInterval(bgTimer);
    bgTimer = null;
  }
  if (!reply?.ok) {
    setState('bg-state', `停止失败：${reply?.why ?? '扩展没有回应'}`, 'error');
    return;
  }
  renderBackground(null);
  setState('conn-state', '空闲', 'idle');
  setState('exit-state', '未发布任何服务', 'idle');
}

async function takeOverInTab() {
  await armCtl({ op: 'session.stop' }, 15000);
  if (bgTimer) {
    clearInterval(bgTimer);
    bgTimer = null;
  }
  renderBackground(null);
  connectHub();
}

// ---- B: reach a target through an exit node --------------------------------

/// The exit relay is open; kept so the ws panel's buttons can push frames.
let wsStream = null;

function looksJson(text) {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

async function viaExitNode() {
  const out = $('result');
  if (!link || !link.ready) {
    out.textContent = bgActive(bgStatus)
      ? '会话正在扩展里运行，不在本标签页——想在这里用，请按“在本标签页接管”'
      : '尚未就绪——请先连接 Hub';
    return;
  }
  const node = $('exit-node').value.trim();
  const service = $('exit-service-name').value.trim();
  const url = $('exit-url').value.trim();
  if (!node || !service || !url) {
    out.textContent = '出口节点、服务名和 URL 都要填';
    return;
  }
  if (/^wss?:\/\//i.test(url)) {
    return openWsThroughExit(node, service, url);
  }

  const method = $('exit-method').value || 'GET';
  const bodyText = $('exit-body').value;
  const body =
    method === 'GET' || method === 'HEAD' ? null : new TextEncoder().encode(bodyText);
  const headers = {};
  if (body && body.length) {
    headers['content-type'] = looksJson(bodyText)
      ? 'application/json'
      : 'text/plain; charset=utf-8';
  }

  out.textContent = `正在打开 ${node}/${service}…`;
  let stream;
  try {
    stream = link.openService(node, service);
    await stream.opened;
  } catch (e) {
    // `session-link` already prefixes a refusal from the Hub, so adding the
    // prefix unconditionally produced "打开被拒绝：打开被拒绝：no acl rule
    // permits this access" — the one sentence an operator reads when a rule is
    // missing, saying everything twice.
    out.textContent = e.message.startsWith('打开被拒绝')
      ? e.message
      : '打开被拒绝：' + e.message;
    return;
  }
  const head =
    JSON.stringify({ method, url, headers, body_len: body ? body.length : 0 }) + '\n';
  out.textContent = `流 ${stream.id} 已被接受——${method} ${url}…`;
  stream.send(concat([new TextEncoder().encode(head), body ?? new Uint8Array()]));
  try {
    const bytes = await stream.done;
    const nl = bytes.indexOf(0x0a);
    const meta =
      nl > 0
        ? JSON.parse(new TextDecoder().decode(bytes.subarray(0, nl)))
        : { status: 0, headers: [] };
    const payload = nl > 0 ? bytes.subarray(nl + 1) : bytes;
    const text = new TextDecoder('utf-8', { fatal: false }).decode(payload);
    const contentType =
      (meta.headers || []).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? 'unknown';
    const title = /<title[^>]*>([^<]{1,80})/i.exec(text)?.[1] ?? '';
    out.textContent =
      `[经 ${node}/${service}] ${method} ${url} · 状态 ${meta.status} · ${payload.length} 字节 · ${contentType}` +
      (title ? ` · 标题“${title}”` : '') +
      `\n\n${text.slice(0, 600)}`;
  } catch (e) {
    out.textContent = '流出错：' + e.message;
  }
}

/// WebSocket through the exit: the stream stays open and frames are appended as
/// they arrive, so the panel doubles as a live echo view.
async function openWsThroughExit(node, service, url) {
  const out = $('result');
  out.textContent = `正在打开 ${node}/${service}…`;
  let stream;
  try {
    stream = link.openService(node, service, (bytes) => {
      out.textContent += new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    });
    await stream.opened;
  } catch (e) {
    // `session-link` already prefixes a refusal from the Hub, so adding the
    // prefix unconditionally produced "打开被拒绝：打开被拒绝：no acl rule
    // permits this access" — the one sentence an operator reads when a rule is
    // missing, saying everything twice.
    out.textContent = e.message.startsWith('打开被拒绝')
      ? e.message
      : '打开被拒绝：' + e.message;
    return;
  }
  wsStream = stream;
  $('ws-panel').hidden = false;
  out.textContent = `[经 ${node}/${service}] WS ${url} · 流 ${stream.id}\n`;
  stream.send(new TextEncoder().encode(JSON.stringify({ kind: 'ws', url }) + '\n'));
  const stop = (note) => {
    out.textContent += `\n${note}`;
    wsStream = null;
    $('ws-panel').hidden = true;
  };
  stream.done.then(
    (bytes) => stop(`[已关闭] ${bytes.length} 字节`),
    (e) => stop(`[出错] ${e.message}`),
  );
}

// ---- who is online ---------------------------------------------------------

/// `GET /api/peers`, every few seconds, for as long as the page is open.
///
/// Three outcomes, and the difference between them is the whole answer: a `404`
/// means the Hub does not publish a list (`server.gate.expose_peers` is off,
/// which is the default and not an error); a `200` is a list; anything else is a
/// real refusal worth showing.
const PEERS_INTERVAL_MS = 5000;

async function refreshPeers() {
  const state = $('peers-state');
  const table = $('peers-table');
  try {
    // Absolute, not `./`: the page lives under `/portal/`, and a relative URL
    // would resolve to `/portal/api/peers`, which is a file the Hub does not have.
    const response = await fetch('/api/peers', {
      cache: 'no-store',
      headers: gateHeaders(),
      credentials: 'omit',
    });
    if (response.status === 404) {
      // Two different reasons produce the same 404 here, and guessing wrong sends
      // people to the wrong fix: a gated Hub answers 404 to a caller without the
      // key, and any Hub that has not been asked to publish answers 404 too.
      // R1-d adds a third possibility the page cannot distinguish — an expired
      // `/enter` ticket — so when the stored value is a ticket at or near its
      // expiry, say so instead of blaming the deployment's settings.
      if (gateKey() && gateTicketStale()) {
        state.innerHTML =
          '这个 Hub 不公开节点列表——不过该凭据是 /enter 票据，可能已经过期' +
          '（票据 24 小时有效）。<a href="/enter?next=%2Fportal%2F">重新进入 /enter</a>' +
          '换一张；若提示仍在，则是 server.gate.expose_peers 未开启。';
      } else {
        state.textContent = gateKey()
          ? '这个 Hub 不公开节点列表（server.gate.expose_peers 未开启）'
          : '没有列表：要么这个 Hub 需要闸门密钥（打开 /enter，或在上面粘贴），' +
            '要么它根本不公开（server.gate.expose_peers 未开启）';
      }
      table.hidden = true;
      return;
    }
    if (!response.ok) {
      state.textContent = `Hub 拒绝提供列表（HTTP ${response.status}）`;
      table.hidden = true;
      return;
    }
    const body = await response.json();
    const nodes = body.nodes || [];
    $('peers-body').innerHTML = nodes
      .map((node) => {
        const services = (node.services || [])
          .map((service) => `${service.service_name} (${service.proto})`)
          .join(', ');
        return `<tr><td>${escapeHtml(node.node_id)}</td><td>${escapeHtml(services) || '—'}</td></tr>`;
      })
      .join('');
    table.hidden = nodes.length === 0;
    state.textContent = nodes.length
      ? `${body.hub_id || '这个 Hub'} 上有 ${nodes.length} 个节点在线`
      : '现在没有节点在线';
  } catch (e) {
    state.textContent = '读不到列表：' + e.message;
  }
}

/// Text that came off the network must never become markup. A node id is not
/// attacker-controlled today, but the day it is, this is the whole defence.
function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (character) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character],
  );
}

// ---- join (self-service enrollment) ----------------------------------------

/// A random node id in the Hub's own shape.
///
/// A browser has no hardware identifier to derive one from — there is no
/// `MachineGuid` behind `navigator` — so this one is random, and whoever keeps
/// the resulting `client.toml` keeps the name stable. The Hub only asks that it
/// be unique and a slug.
function generateNodeId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return 'node-' + Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function askToJoin() {
  const state = $('join-state');
  const nodeId = $('join-node').value.trim();
  if (!nodeId) {
    state.textContent = '请先给这台机器一个节点 ID（或点“生成一个”）';
    return;
  }
  const button = $('join-btn');
  button.disabled = true;
  state.textContent = `正在为 ${nodeId} 提交申请…`;
  try {
    const response = await fetch('/enroll', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...gateHeaders() },
      credentials: 'omit',
      body: JSON.stringify({
        node_id: nodeId,
        platform: navigator.platform || 'browser',
        note: $('join-note').value.trim(),
      }),
    });
    if (response.status === 404) {
      state.textContent = gateKey()
        ? (gateTicketStale()
            ? '这个 Hub 不接受入网申请——或该 /enter 票据已过期（打开 /enter 重新进入）'
            : '这个 Hub 不接受入网申请')
        : '这个 Hub 不接受入网申请，或者它先要闸门密钥（打开 /enter，或在上面粘贴）';
      return;
    }
    const body = await response.json().catch(() => ({}));
    if (response.status === 202 && body.request_id) {
      state.textContent = `申请 ${body.request_id} 正在等运维方处理…`;
      await pollJoin(body.request_id);
      return;
    }
    state.textContent = `被拒绝：${body.error || response.status}`;
  } catch (e) {
    state.textContent = '申请失败：' + e.message;
  } finally {
    button.disabled = false;
  }
}

/// Waits for the operator's decision, and collects the key exactly once.
///
/// The PSK is handed over a single time by design, so a poll that fails to write
/// it down cannot be repeated. The fields are filled and the user is told to press
/// Connect rather than the page connecting on its own — a credential arriving
// unattended is one nobody watched arrive.
async function pollJoin(requestId) {
  const state = $('join-state');
  const nodeId = $('join-node').value.trim();
  for (let attempt = 0; attempt < 150; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    let body;
    try {
      const response = await fetch(`/enroll/${encodeURIComponent(requestId)}`, {
        cache: 'no-store',
        headers: gateHeaders(),
        credentials: 'omit',
      });
      body = await response.json();
    } catch (e) {
      state.textContent = '轮询失败：' + e.message;
      return;
    }
    if (body.status === 'approved' && body.psk) {
      $('key-id').value = body.key_id || '';
      $('psk').value = body.psk;
      $('node-id').value = nodeId;
      state.textContent = '已批准——密钥已填在上方，请按“连接”。';
      log('入网申请已批准；PSK 只领取了一次并已填入');
      return;
    }
    if (body.status === 'denied' || body.status === 'expired') {
      state.textContent = `${body.status}——请重新发起一次申请`;
      return;
    }
    state.textContent = `正在等运维方处理…（第 ${attempt + 1} 次）`;
  }
  state.textContent = '5 分钟过去仍未处理；请保持本标签页打开，或重新申请';
}

// ---- bootstrap -------------------------------------------------------------

listenArm();
// Only a publishing browser needs the arm: every published service — exit or
// map — is served by it, and a plain client would just be told "extension
// present" and offered a pairing code it has no use for.
function syncArmPanel() {
  $('arm').hidden = readServices().length === 0;
}
// Start with the shape the page had before the catalogue existed, so a first
// visit still shows one exit service instead of an empty table.
renderServices([{ name: 'web-exit', kind: 'exit', target: '' }]);
$('svc-add-exit').addEventListener('click', () => {
  $('svc-body').append(serviceRow({ name: '', kind: 'exit' }));
  syncArmPanel();
});
$('svc-add-map').addEventListener('click', () => {
  $('svc-body').append(serviceRow({ name: '', kind: 'map', target: 'http://127.0.0.1:8080' }));
  syncArmPanel();
});
$('connect-btn').addEventListener('click', connectHub);
// A pasted key has to survive a reload, and it is also the only thing standing
// between the panels above and a 404 — so save it and re-ask immediately rather
// than waiting for the next poll tick.
$('gate-key').addEventListener('change', () => {
  rememberConfig({ gateKey: gateKey() });
  refreshPeers();
});
$('join-generate').addEventListener('click', () => {
  $('join-node').value = generateNodeId();
  $('join-state').textContent = '已生成——可以改，然后提交申请';
});
$('join-btn').addEventListener('click', askToJoin);
// A page that already has a key stored is about to be handed it by `loadCore()`,
// which asks again the moment the field is filled. Asking now, with the field
// still empty, prints the "no key" 404 for a page that does have one — the exact
// message that reads as "the reload did not take". Ungated Hubs store no key, so
// they still get an immediate answer here.
if (!rememberedConfig()?.gateKey) refreshPeers();

/// A-5 / R2: whether this poll tick may emit a C>S request.
///
/// `GET /api/peers` is management-plane traffic, and until now it was the one
/// browser -> Hub request that ran entirely outside `LiabilityPhase`: a fixed
/// 5 s timer that kept producing uplink even while the browser leg had nothing
/// to say. An A-5 before capture with this page open showed 25 such requests
/// in a 120 s Idle window (median gap 5000 ms).
///
/// The timer itself is deliberately kept. Only the request is gated, so the
/// table starts refreshing again as soon as the phase returns to Active. The
/// one-shot refreshes at module load, in `loadCore()` and on a pasted key are
/// unchanged, so opening the page still shows the node list once.
///
/// Three cases:
///   - no live session (`link` / `client` absent): nothing is flowing, so the
///     periodic request stops. A page with no session has no liability clock
///     to consult; treating that as "Active" would reproduce the pollution.
///   - a live session: ask the wasm phase getter. `Idle` skips, `Active` polls.
///   - a client with no phase getter (mismatched / older wasm): fail open and
///     keep the old behaviour rather than silently losing the node list.
///
/// Availability cost: while no session is active the table no longer refreshes
/// on its own; connecting, reconnecting or pasting a key refreshes it at once.
function peersPollAllowed() {
  const client = link && link.client;
  if (!client) return false;
  if (typeof client.session_is_liability_active !== 'function') return true;
  try {
    return client.session_is_liability_active() !== false;
  } catch (e) {
    return true;
  }
}

setInterval(() => {
  if (peersPollAllowed()) refreshPeers();
}, PEERS_INTERVAL_MS);
$('pair-btn').addEventListener('click', pairArm);
$('fetch-btn').addEventListener('click', viaExitNode);
$('bg-start').addEventListener('click', startBackground);
$('bg-stop').addEventListener('click', stopBackground);
$('bg-takeover').addEventListener('click', takeOverInTab);
$('bg-autostart').addEventListener('change', () => {
  // Only a hint for the next browser launch; it is stored by the worker, not
  // here, because the worker is what has to act on it.
  armCtl({ op: 'session.autostart', on: $('bg-autostart').checked }, 6000);
});
$('ws-send-btn').addEventListener('click', () => {
  if (!wsStream) return;
  wsStream.send(new TextEncoder().encode($('ws-send-text').value));
});
$('ws-close-btn').addEventListener('click', () => {
  wsStream?.fin();
});
loadCore();
