#!/usr/bin/env node
'use strict';
// =============================================================================
// portal-idle-rig / portal-idle-capture.cjs
//
// 台架（尺子）层脚本，补齐 round4 §5.4 第 2 步要求的「真实浏览器打开
// /portal/ 的 ≥120 s Idle 解密 C>S 抓包」能力。
//
// 四要素：
//   (a) 真实 Microsoft Edge（playwright-core，HEADFUL=1 可配）；
//   (b) goto 带 gate 凭据的 /portal/，并采集 main.js 加载 + GET /api/peers
//       发出的可核验证据（网络事件 + DOM 凭据），不是只 goto；
//   (c) TLS MITM 解密 C>S 落到 http.log：复用 tmp/mitm/proxy.mjs 的
//       tee :8443 → mitm :8444 → 真实 Hub 链路（只读 spawn，绝不改动该文件）；
//   (d) Idle 窗口默认 120000 ms（≥120 s，非 baseline 的 95000 ms），统计
//       窗口内 GET /api/peers 的 C>S 次数、逐次时间戳与相邻 gap，输出
//       结构化 jsonl + 汇总文本。
//
// 立场：计数与判据只做观测，不下结论。本台架不实现任何判定阈值/断言，
// 不修改 verdict.py，不修改 test-camo-regression.cjs 的断言 4 / 4b / 13，
// 不动任何既有判定线。
//   >>> 台架产出需另经同口径判定与独立复核，不直接计入三视角 <<<
//
// 执行门控：不加 --run 时一律走 --dry-run 纯参数分支（打印配置，零网络、
// 零证据文件、零 hosts/代理改动）。真实抓包仅在显式传入 --run 时进入。
//   node --check portal-idle-capture.cjs
//   node portal-idle-capture.cjs --dry-run
//   GATE_KEY=<ticket> HEADFUL=1 PORTAL_IDLE_MS=120000 node ... --run
//
// 2026-11-07 before 基线前两次 --run 失败的根因与台架侧修复（只改台架，
// 不改产品、不改闸门、不改任何判定器/阈值/断言）：
//   - out-1794050565586-16796：上游硬编码 IP 125.121.183.196 已失效，
//     tls.jsonl = connect ETIMEDOUT；改为运行时用 HUB_HOST 注入当前 IPv4。
//   - out-1794050809365-6388：导航与 TLS 上游都成功，但 http.log 第 1-2 行是
//     「GET /portal/ HTTP/1.1」→「HTTP/1.1 404 Not Found」(947 B 同形页)，
//     浏览器只加载了该 404 页引用的 /style.css，main.js 从未请求，故
//     GET /api/peers = 0。原因：#gate= 在 URL fragment 里，浏览器不会把它
//     发给服务端；front_door 对无凭据的 /portal/ 回「同形 404」而不是 401，
//     gate.admits() 只认 header 中的 Basic / Bearer。真实浏览器是先带 Basic
//     访问 /enter，凭据被缓存到该 origin，再经 303 落到 /portal/ 的。
//   - 修复：台架用 context 级 Authorization: Basic <ticket> 等价呈递该
//     origin 级凭据（gate.admits() 对 /enter 票据同样接受，见 gate.rs:299），
//     并保留直接 goto /portal/#gate= 使 fragment 与 #gate-key 取值自洽。
//     这是「浏览器 Basic 凭据缓存」的台架侧等价替代，不是产品行为；差异
//     只影响凭据呈递路径，不影响本台架唯一观测目标（main.js 是否每 5 s
//     发 GET /api/peers）。已在 run-meta / summary / 循环账中如实登记，
//     该产出不得用于任何头形类判定，需另经同口径判定与独立复核。
//   - 同时新增更严的证据门槛：portal 文档响应必须 200（原只要求 main.js
//     200 + /api/peers >= 1）。这是收紧，不是放宽。
//   - 注意：proxy.mjs 的 http.log 是解密后的 C>S 原文，会含 Authorization
//     头（24h 短期票据、非永久 deployment key）。证据目录仅限工作区内，
//     不得外传；原始证据不改写、不脱敏覆盖。
//
// 复用（均为只读引用，绝对路径）：
//   - playwright-core : R/tmp/e2e-deps/node_modules/playwright-core
//   - proxy.mjs       : R/tmp/mitm/proxy.mjs  （spawn 子进程，OUT_DIR 指到本台架目录）
//   - server.pem/key  : R/tmp/mitm/server.pem / server-key.pem（proxy.mjs 自读）
// =============================================================================

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const HERE = __dirname;

const PROXY_MJS = path.join(ROOT, 'tmp', 'mitm', 'proxy.mjs');
const MITM_DIR = path.join(ROOT, 'tmp', 'mitm');
const PW_CORE = path.join(ROOT, 'tmp', 'e2e-deps', 'node_modules', 'playwright-core');

const HOSTS_PATH = process.env.PORTAL_IDLE_HOSTS || 'C:/Windows/System32/drivers/etc/hosts';
const HOST_LINE = '127.0.0.1 wsnet.thas.cc';

// 既有台架约定：清这六个代理变量，否则 hosts 改动不生效，流量直奔沙箱代理。
const PROXY_KEYS = [
  'http_proxy', 'HTTP_PROXY',
  'https_proxy', 'HTTPS_PROXY',
  'all_proxy', 'ALL_PROXY',
];

const DISCLAIMER = '台架产出需另经同口径判定与独立复核，不直接计入三视角';

const COUNT_RULE = [
  '计数口径（只观测，不下结论）：',
  '  · 数据源 = proxy.mjs 写出的 http.log（解密后的 C>S 请求；t_ms 为 proxy 进程相对毫秒）。',
  '  · 过滤条件 = dir==="C>S" && kind==="request" && method==="GET" && path(去 query)==="/api/peers"。',
  '  · 窗口 = [win_start_ms, win_end_ms]，由 Idle 起止 wall 时刻按 proxy 启动时刻折算到 t_ms。',
  '  · 逐次时间戳 = 窗口内命中的 t_ms（升序）；相邻 gap = 本条 t_ms - 上一条 t_ms（首条 gap=null）。',
  '  · 输出 api-peers-requests.jsonl（窗口内逐条）+ summary.txt（次数 / gap 统计 / 配置）。',
  '  · 另写 api-peers-all.jsonl（全时段逐条）供下游同口径自行重划窗口。',
  '  · 不应用任何 idle 判定线 / 断言 / 聚类判据，不产生 PASS/FAIL，不下结论。',
].join('\n');

const redact = (s) => (s ? `<set:len=${String(s).length}>` : '<unset>');
// page.goto 的异常栈、page.url() 都可能带完整 URL（含 #gate= 短时票据）。
// 任何写向 stderr / 事件日志 / run-meta 的文本必须先 scrub，避免凭据落盘。
const scrub = (s) => String(s).replace(/(#gate=)[^\s"')\]]+/g, '$1<redacted>');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- 配置（dry-run 与 run 共用同一份纯计算，无任何副作用） ---------------------

function buildConfig() {
  const GATE_KEY = process.env.GATE_KEY || process.env.PORTAL_IDLE_GATE || '';
  const BASE = (process.env.PORTAL_IDLE_BASE || 'https://wsnet.thas.cc:8443').replace(/\/+$/, '');
  const PORTAL_PATH = process.env.PORTAL_IDLE_PATH || '/portal/';
  const IDLE_MS = Number(process.env.PORTAL_IDLE_MS || 120000);
  const OUT_DIR = process.env.PORTAL_IDLE_OUT
    ? path.resolve(process.env.PORTAL_IDLE_OUT)
    : path.join(HERE, 'out-' + Date.now() + '-' + process.pid);
  const EDGE = process.env.EDGE_PATH || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
  const HEADFUL = process.env.HEADFUL === '1';
  const HUB_HOST = process.env.HUB_HOST || '125.121.183.196';
  const HUB_PORT = Number(process.env.HUB_PORT || 8443);
  const HUB_SNI = process.env.HUB_SNI || 'wsnet.thas.cc';
  const TEE_PORT = Number(process.env.TEE_PORT || 8443);
  const MITM_PORT = Number(process.env.MITM_PORT || 8444);

  // /enter 的真实落点形态：gate 凭据放在 fragment（不进服务端日志），
  // main.js 的 applyBootstrap -> fillForm 把 #gate-key 填好，refreshPeers 的
  // gateHeaders() 据此给 GET /api/peers 带上 Authorization。
  const fragment = GATE_KEY ? new URLSearchParams({ gate: GATE_KEY }).toString() : '';
  const PORTAL_URL = `${BASE}${PORTAL_PATH}${fragment ? '#' + fragment : ''}`;
  const displayURL = `${BASE}${PORTAL_PATH}#gate=${redact(GATE_KEY)}`;

  return {
    GATE_KEY, BASE, PORTAL_PATH, IDLE_MS, OUT_DIR, EDGE, HEADFUL,
    HUB_HOST, HUB_PORT, HUB_SNI, TEE_PORT, MITM_PORT,
    fragment, PORTAL_URL, displayURL,
  };
}

// ---- dry-run 纯参数解析分支 -------------------------------------------------

function printDryRun(cfg) {
  const p = (k, v) => console.log(`  ${String(k).padEnd(24)} ${v}`);
  console.log('====================================================================');
  console.log('  portal-idle-rig  DRY-RUN（纯参数解析，零副作用）');
  console.log('  本分支：不访问网络、不启动 Edge、不改 hosts/代理、不写 http.log、');
  console.log('          不连生产、不产生任何证据文件。');
  console.log('====================================================================');
  console.log('');
  console.log('[四要素配置]');
  console.log('  (a) 真实 Edge');
  p('playwright-core', PW_CORE);
  p('executablePath', cfg.EDGE);
  p('HEADFUL', cfg.HEADFUL ? '1 (headful)' : '0 (headless)  ← HEADFUL=1 可配');
  p('launch args', '--ignore-certificate-errors --no-proxy-server --disable-quic ...');
  console.log('  (b) /portal/ 加载与请求证据（不是只 goto）');
  p('goto URL', cfg.displayURL);
  p('gate 凭据', redact(cfg.GATE_KEY) + '  (置于 #gate= fragment)');
  p('凭据呈递', 'context 级 Authorization: Basic <ticket>  (#gate= 不随请求发送；台架侧补偿，产品未改)');
  p('加载证据', 'portal 文档 200 + main.js 200 响应 + #gate-key DOM 非空');
  p('请求证据', 'page.on(request/response) 捕获 GET /api/peers → portal-idle-events.jsonl');
  console.log('  (c) TLS MITM 解密 C>S');
  p('链路', `Edge --TLS--> tee 127.0.0.1:${cfg.TEE_PORT} --TCP--> mitm 127.0.0.1:${cfg.MITM_PORT} --TLS--> ${cfg.HUB_SNI}(${cfg.HUB_HOST}:${cfg.HUB_PORT})`);
  p('复用(只读 spawn)', PROXY_MJS);
  p('http.log', path.join(cfg.OUT_DIR, 'http.log'));
  console.log('  (d) Idle 窗口与计数');
  p('IDLE_MS', cfg.IDLE_MS + ' ms  ' + (cfg.IDLE_MS >= 120000 ? '(≥120000 ✓)' : '(WARN: <120000 ms)'));
  p('统计目标', 'GET /api/peers 的 C>S 次数 / 逐次 t_ms / 相邻 gap');
  console.log('');
  console.log('[输出路径]');
  p('OUT_DIR', cfg.OUT_DIR);
  p('events', path.join(cfg.OUT_DIR, 'portal-idle-events.jsonl'));
  p('load-proof', path.join(cfg.OUT_DIR, 'load-proof.json'));
  p('requests(jsonl)', path.join(cfg.OUT_DIR, 'api-peers-requests.jsonl'));
  p('all(jsonl)', path.join(cfg.OUT_DIR, 'api-peers-all.jsonl'));
  p('summary(文本)', path.join(cfg.OUT_DIR, 'summary.txt'));
  p('window / meta', 'window.json / run-meta.json');
  p('http.log/wire.log', '(由 proxy.mjs 写出到 OUT_DIR)');
  p('hosts 备份', 'hosts.before / hosts.after（逐字节复原校验）');
  p('proxy 日志', path.join(cfg.OUT_DIR, 'proxy.log'));
  console.log('');
  console.log('[计数规则]');
  console.log(COUNT_RULE);
  console.log('');
  console.log('[hosts / 六个 *_proxy / 收尾复原 计划]');
  p('hosts 文件', HOSTS_PATH);
  p('临时追加', HOST_LINE + '  (仅当不存在该条目时；否则拒跑)');
  p('清六个代理变量', PROXY_KEYS.join(', '));
  p('收尾复原', 'hosts 由原始 Buffer 逐字节写回 + Buffer.equals(原文) 校验；');
  p('', '六个 *_proxy 由启动前快照还原；校验 process.env 未被意外改动。');
  console.log('');
  console.log('[免责/立场] ' + DISCLAIMER);
  console.log('本台架只做观测，不下结论；产出需另经同口径判定与独立复核，');
  console.log('不直接计入三视角，不改动任何既有判定器 / 阈值 / 断言。');
  console.log('====================================================================');
  console.log('DRY-RUN OK (exit 0)');
}

// ---- hosts / 代理 helper ---------------------------------------------------

function hostEntryPresent(buf) {
  return buf.toString('utf8').split(/\r?\n/).some((line) => {
    const t = line.trim().toLowerCase();
    return t && !t.startsWith('#') && /(^|\s)wsnet\.thas\.cc(\s|$)/.test(t);
  });
}

function appendHostEntry(orig) {
  const needsLeadingNl = !(orig.length && orig[orig.length - 1] === 0x0a);
  const suffix = Buffer.from((needsLeadingNl ? '\r\n' : '') + HOST_LINE + '\r\n', 'utf8');
  return Buffer.concat([orig, suffix]);
}

function cleanEnv(extra) {
  const env = { ...process.env };
  for (const k of PROXY_KEYS) delete env[k];
  return extra ? { ...env, ...extra } : env;
}

function preflight(cfg) {
  const problems = [];
  if (!cfg.GATE_KEY) problems.push('缺少 gate 凭据：设置 GATE_KEY 或 PORTAL_IDLE_GATE');
  if (!Number.isFinite(cfg.IDLE_MS) || cfg.IDLE_MS <= 0) problems.push('PORTAL_IDLE_MS 非法');
  const required = [
    ['Edge', cfg.EDGE],
    ['proxy.mjs', PROXY_MJS],
    ['server-key.pem', path.join(MITM_DIR, 'server-key.pem')],
    ['server.pem', path.join(MITM_DIR, 'server.pem')],
    ['hosts', HOSTS_PATH],
  ];
  for (const [label, p] of required) {
    if (!fs.existsSync(p)) problems.push(`${label} 不存在: ${p}`);
  }
  try {
    require.resolve(PW_CORE);
  } catch {
    problems.push(`playwright-core 不可解析: ${PW_CORE}`);
  }
  if (problems.length) {
    for (const x of problems) console.error('[preflight] ' + x);
    throw new Error('preflight 未通过');
  }
}

function waitProxyReady(child, getOut) {
  const deadline = Date.now() + 10000;
  return (async () => {
    while (Date.now() < deadline) {
      if (child.exitCode !== null) {
        throw new Error('proxy.mjs 提前退出, code=' + child.exitCode + ', out=' + getOut());
      }
      const o = getOut();
      if (o.includes('tee on') && o.includes('mitm on')) return;
      await sleep(100);
    }
    throw new Error('proxy.mjs 就绪超时, out=' + getOut());
  })();
}

function stopChild(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    let settled = false;
    const done = () => { if (!settled) { settled = true; resolve(); } };
    child.once('exit', done);
    try { child.kill(); } catch { /* ignore */ }
    setTimeout(done, 3000);
  });
}

// ---- (d) 分析 http.log，只观测 ----------------------------------------------

function analyze(cfg, winStartMs, winEndMs) {
  const httpLogPath = path.join(cfg.OUT_DIR, 'http.log');
  if (!fs.existsSync(httpLogPath)) {
    fs.writeFileSync(
      path.join(cfg.OUT_DIR, 'summary.txt'),
      'http.log 缺失，无法统计（仅观测，不下结论）。\n\n' + DISCLAIMER + '\n',
    );
    return;
  }

  const rows = fs.readFileSync(httpLogPath, 'utf8')
    .split(/\r?\n/)
    .filter(Boolean)
    .map((line) => { try { return JSON.parse(line); } catch { return null; } })
    .filter(Boolean);

  const isPeers = (r) =>
    r.dir === 'C>S' &&
    r.kind === 'request' &&
    r.method === 'GET' &&
    typeof r.path === 'string' &&
    r.path.split('?')[0] === '/api/peers';

  const all = rows.filter(isPeers)
    .map((r) => ({ t_ms: r.t_ms, conn: r.conn, start_line: r.start_line }))
    .sort((a, b) => a.t_ms - b.t_ms);
  const inWin = all.filter((r) => r.t_ms >= winStartMs && r.t_ms <= winEndMs);

  const reqPath = path.join(cfg.OUT_DIR, 'api-peers-requests.jsonl');
  let prev = null;
  const gaps = [];
  const lines = inWin.map((r, i) => {
    const gap = prev === null ? null : r.t_ms - prev;
    if (gap !== null) gaps.push(gap);
    prev = r.t_ms;
    return JSON.stringify({
      seq: i + 1, t_ms: r.t_ms, gap_ms: gap, conn: r.conn, start_line: r.start_line,
    });
  });
  fs.writeFileSync(reqPath, lines.length ? lines.join('\n') + '\n' : '');

  fs.writeFileSync(
    path.join(cfg.OUT_DIR, 'api-peers-all.jsonl'),
    all.length
      ? all.map((r, i) => JSON.stringify({ seq: i + 1, t_ms: r.t_ms, conn: r.conn })).join('\n') + '\n'
      : '',
  );

  const stat = (a) => {
    if (!a.length) return { n: 0, min: 'n/a', max: 'n/a', mean: 'n/a', median: 'n/a' };
    const s = [...a].sort((x, y) => x - y);
    const m = Math.floor(s.length / 2);
    return {
      n: a.length,
      min: Math.min(...a),
      max: Math.max(...a),
      mean: +(a.reduce((sum, x) => sum + x, 0) / a.length).toFixed(1),
      median: s.length % 2 ? s[m] : +((s[m - 1] + s[m]) / 2).toFixed(1),
    };
  };
  const gs = stat(gaps);

  let loadProofBrief = 'load-proof.json 缺失/不可解析';
  try {
    const lp = JSON.parse(fs.readFileSync(path.join(cfg.OUT_DIR, 'load-proof.json'), 'utf8'));
    loadProofBrief = `portal_document_status=${lp.portal_document_status} main_js_200=${lp.main_js_200} ` +
      `api_peers_get_count(load-proof 时刻快照,非全流程)=${lp.api_peers_get_count} ` +
      `api_peers_last_status(同时刻)=${lp.api_peers_last_status} ` +
      `gate_key_field_set(同时刻)=${lp.gate_key_field_set}`;
  } catch { /* 只观测 */ }

  const summary = [
    'portal-idle-rig 抓包汇总（只观测，不下结论）',
    '========================================',
    `生成时间: ${new Date().toISOString()}`,
    `BASE: ${cfg.BASE}`,
    `PORTAL_PATH: ${cfg.PORTAL_PATH}`,
    `gate 凭据: ${redact(cfg.GATE_KEY)}`,
    `凭据呈递: context 级 Authorization: Basic <ticket>（台架侧等价替代 /enter 的浏览器 Basic 凭据缓存；产品/闸门/判定器均未改动）`,
    `凭据差异登记: 真实浏览器先带 Basic 访问 /enter 再经 303 落 /portal/；本台架由外部步骤取得票据后直接打开 /portal/，仅呈递路径不同，不影响 main.js 的 5 s 轮询观测`,
    `加载证据: ${loadProofBrief}`,
    `快照时机说明: load-proof 在导航后 ~20ms 取值，早于 async loadCore() 填 #gate-key（main.js:248-292）；false / 1 / null 属时机，不是全流程计数，也不是产品缺陷`,
    `HEADFUL: ${cfg.HEADFUL ? 1 : 0}`,
    `IDLE_MS: ${cfg.IDLE_MS} ms ${cfg.IDLE_MS >= 120000 ? '(≥120000)' : '(WARN <120000)'}`,
    `窗口(proxy t_ms): [${winStartMs}, ${winEndMs}]  (由 wall 按 proxy 启动时刻折算；误差限于进程启动延迟数十 ms，远小于 5 s 轮询与 120 s 窗口)`,
    `证据注意: http.log 为解密 C>S 原文，含 Authorization 头（24h 短期票据、非永久 deployment key）；证据仅限工作区内，不得外传；原始证据不改写`,
    '',
    `http.log 中 GET /api/peers C>S 总数(全时段): ${all.length}`,
    `窗口内 GET /api/peers C>S 次数: ${inWin.length}`,
    `窗口内首个 t_ms: ${inWin.length ? inWin[0].t_ms : 'n/a'}`,
    `窗口内末个 t_ms: ${inWin.length ? inWin[inWin.length - 1].t_ms : 'n/a'}`,
    `相邻 gap 统计(ms): n=${gs.n} min=${gs.min} max=${gs.max} mean=${gs.mean} median=${gs.median}`,
    '',
    '逐次时间戳与 gap 见 api-peers-requests.jsonl；全时段列表见 api-peers-all.jsonl。',
    '加载/请求证据见 portal-idle-events.jsonl / load-proof.json。',
    '',
    COUNT_RULE,
    '',
    '【免责】' + DISCLAIMER,
    '本台架不实现任何判定阈值/断言，不产生 PASS/FAIL；以上仅为观测数值。',
  ].join('\n');
  fs.writeFileSync(path.join(cfg.OUT_DIR, 'summary.txt'), summary + '\n');
  console.log(summary);
}

// ---- 真实抓包分支（本轮绝不调用；仅当显式 --run 时进入） ---------------------

async function runCapture(cfg) {
  preflight(cfg);

  // 启动前快照，供 finally 逐字节 / 逐变量复原。
  const proxySnapshot = {};
  for (const k of PROXY_KEYS) proxySnapshot[k] = process.env[k];
  let hostsOriginal = null;
  let proxyChild = null;
  let browser = null;

  const T0 = Date.now();
  const eventsPath = path.join(cfg.OUT_DIR, 'portal-idle-events.jsonl');
  const appendEvent = (o) => {
    fs.appendFileSync(eventsPath, JSON.stringify(o) + '\n');
  };
  const mark = (label, extra = {}) => {
    const row = { kind: 'rig_mark', t_ms: Date.now() - T0, label, ...extra };
    appendEvent(row);
    return row;
  };

  try {
    // 原始证据不可覆盖（循环铁律）：目标目录已存在直接拒跑。
    if (fs.existsSync(cfg.OUT_DIR)) {
      throw new Error('OUT_DIR 已存在，拒跑（不覆盖既有证据）: ' + cfg.OUT_DIR);
    }
    fs.mkdirSync(cfg.OUT_DIR, { recursive: true });
    fs.writeFileSync(eventsPath, '');

    fs.writeFileSync(path.join(cfg.OUT_DIR, 'run-meta.json'), JSON.stringify({
      base: cfg.BASE,
      portal_path: cfg.PORTAL_PATH,
      portal_url: cfg.displayURL,
      gate_key: redact(cfg.GATE_KEY),
      headful: cfg.HEADFUL,
      edge: cfg.EDGE,
      idle_ms: cfg.IDLE_MS,
      proxy_mjs: PROXY_MJS,
      pw_core: PW_CORE,
      tee_port: cfg.TEE_PORT,
      mitm_port: cfg.MITM_PORT,
      hub_host: cfg.HUB_HOST,
      hub_port: cfg.HUB_PORT,
      hub_sni: cfg.HUB_SNI,
      hosts_path: HOSTS_PATH,
      host_line: HOST_LINE,
      proxy_keys_cleared: PROXY_KEYS,
      out_dir: cfg.OUT_DIR,
      disclaimer: DISCLAIMER,
      credential_mode: 'context-level Authorization: Basic <ticket> (rig-side equivalent of the /enter Basic credential cache; product/gate unchanged)',
      credential_rationale: 'fragment #gate= is never sent to the server; front_door answers a credential-less /portal/ with a same-shape 404, not a 401 challenge',
      stricter_gate: 'portal document response must be 200 (added after the two failed before runs); main.js 200 + GET /api/peers >= 1 unchanged',
      evidence_caveat: 'http.log is decrypted C>S and contains the Authorization header (24h non-permanent /enter ticket); keep evidence inside the workspace, do not export',
    }, null, 2));

    // ---- hosts：原始 Buffer 备份 + 临时追加 + 收尾逐字节复原 ----------------
    hostsOriginal = fs.readFileSync(HOSTS_PATH); // Buffer：保真逐字节
    fs.writeFileSync(path.join(cfg.OUT_DIR, 'hosts.before'), hostsOriginal);
    if (hostEntryPresent(hostsOriginal)) {
      throw new Error('hosts 已含 wsnet.thas.cc 条目 — 请先手工复原后再跑，拒跑');
    }
    fs.writeFileSync(HOSTS_PATH, appendHostEntry(hostsOriginal));
    mark('hosts_appended', { line: HOST_LINE });

    // ---- 清六个 *_proxy（收尾由快照还原） ----------------------------------
    for (const k of PROXY_KEYS) delete process.env[k];
    mark('proxies_cleared', { keys: PROXY_KEYS });

    // ---- (c) 只读 spawn proxy.mjs；OUT_DIR 用相对路径指到本台架目录 --------
    // proxy.mjs 内部 OUT = path.join(其自身目录, OUT_DIR)。传相对路径
    // '..\portal-idle-rig\out-…'，确保解密 C>S 只写入本台架目录，绝不写回
    // 正在被独立只读复核的 tmp/mitm 证据树。
    const outRel = path.relative(MITM_DIR, cfg.OUT_DIR);
    const proxySpawnWall = Date.now();
    const proxyLogPath = path.join(cfg.OUT_DIR, 'proxy.log');
    fs.writeFileSync(proxyLogPath, '');
    let proxyOut = '';
    proxyChild = spawn(process.execPath, [PROXY_MJS], {
      cwd: ROOT,
      env: cleanEnv({
        OUT_DIR: outRel,
        HUB_HOST: cfg.HUB_HOST,
        HUB_PORT: String(cfg.HUB_PORT),
        HUB_SNI: cfg.HUB_SNI,
        TEE_PORT: String(cfg.TEE_PORT),
        MITM_PORT: String(cfg.MITM_PORT),
      }),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const onProxyData = (chunk) => {
      proxyOut += chunk.toString('utf8');
      try { fs.appendFileSync(proxyLogPath, chunk); } catch { /* ignore */ }
    };
    proxyChild.stdout.on('data', onProxyData);
    proxyChild.stderr.on('data', onProxyData);
    await waitProxyReady(proxyChild, () => proxyOut);
    mark('proxy_ready', { tee: cfg.TEE_PORT, mitm: cfg.MITM_PORT, out_rel: outRel });

    // ---- (a) 真实 Edge ----------------------------------------------------
    const { chromium } = require(PW_CORE);
    browser = await chromium.launch({
      executablePath: cfg.EDGE,
      headless: !cfg.HEADFUL,
      env: cleanEnv(), // 全量 env，六个 *_proxy 已剔除
      args: [
        '--ignore-certificate-errors', // 信任 proxy.mjs 的 MITM 证书
        '--no-proxy-server',
        '--disable-quic',
        '--disable-background-networking',
        '--no-first-run',
        '--no-default-browser-check',
      ],
    });
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      viewport: { width: 1440, height: 900 },
    });
    // 台架侧凭据补偿（见文件头）：真实浏览器在 /enter 输入 Basic 后会把凭据
    // 缓存到该 origin，/portal/ 文档请求因此带 Authorization。fragment 里的
    // #gate= 不会随请求发送，而 front_door 对无凭据回的是同形 404（不是
    // 401），所以「只 goto /portal/#gate=」结构上必然拿不到 main.js。
    // 用 context 级 Authorization 等价呈递该 origin 凭据；gate.admits()
    // 对 /enter 票据同样接受（gate.rs:296-301）。只改台架，不改产品。
    const BASIC = 'Basic ' + Buffer.from(':' + cfg.GATE_KEY, 'utf8').toString('base64');
    await context.setExtraHTTPHeaders({ Authorization: BASIC });
    mark('credential_mode', {
      mode: 'context-level Authorization (rig-side equivalent of /enter Basic credential cache)',
      product_changed: false,
      note: 'fragment #gate= is never sent to the server; front_door answers a credential-less /portal/ with a same-shape 404, not a 401 challenge',
    });
    const page = await context.newPage();
    mark('edge_started', { version: browser.version(), headful: cfg.HEADFUL });

    // ---- (b) goto 前先挂网络证据监听（不能只 goto） -------------------------
    let seenMainJs = false;
    let apiPeersGetCount = 0;
    let apiPeersLastStatus = null;
    let portalDocStatus = null;
    const mainJsRe = /\/portal\/main\.js(\?|$)/;
    const peersRe = /\/api\/peers(\?|$)/;
    page.on('request', (req) => {
      const u = req.url();
      if (mainJsRe.test(u) || peersRe.test(u)) {
        appendEvent({ kind: 'request', t_ms: Date.now() - T0, method: req.method(), url: scrub(u) });
        if (peersRe.test(u) && req.method() === 'GET') apiPeersGetCount += 1;
      }
    });
    page.on('response', (res) => {
      const u = res.url();
      const isDoc = (() => {
        try { return res.request().resourceType() === 'document'; } catch { return false; }
      })();
      // 文档状态是新增的更严证据：同形 404 会让后续 main.js / /api/peers
      // 结构性缺席，必须显式区分「无轮询」与「页面根本没加载」。
      if (isDoc && new URL(u).pathname === cfg.PORTAL_PATH) {
        portalDocStatus = res.status();
        appendEvent({ kind: 'portal_document', t_ms: Date.now() - T0,
          status: portalDocStatus, url: scrub(u) });
      }
      if (mainJsRe.test(u)) {
        appendEvent({ kind: 'response', t_ms: Date.now() - T0, status: res.status(), url: scrub(u) });
        if (res.status() === 200) seenMainJs = true;
      }
      if (peersRe.test(u)) {
        apiPeersLastStatus = res.status();
        appendEvent({ kind: 'api_peers_response', t_ms: Date.now() - T0,
          status: apiPeersLastStatus, url: scrub(u) });
      }
    });
    page.on('pageerror', (e) => {
      appendEvent({ kind: 'pageerror', t_ms: Date.now() - T0, message: String(e && e.message ? e.message : e) });
    });

    // ---- goto 带 gate 凭据的 /portal/ --------------------------------------
    await page.goto(cfg.PORTAL_URL, { waitUntil: 'domcontentloaded', timeout: 30000 });
    mark('navigation_done', { url: scrub(page.url()) });

    // 核验 main.js 真的加载（200）且 GET /api/peers 真的发出（≥1）。
    const deadline = Date.now() + 30000;
    while (Date.now() < deadline && !(seenMainJs && apiPeersGetCount >= 1)) {
      await sleep(200);
    }
    const gateVal = await page.evaluate(() => {
      const el = document.getElementById('gate-key');
      return el ? (el.value || '') : '';
    });
    const loadProof = {
      portal_document_status: portalDocStatus,
      main_js_200: seenMainJs,
      api_peers_get_count: apiPeersGetCount,
      api_peers_last_status: apiPeersLastStatus,
      gate_key_field_set: Boolean(gateVal),
      gate_key_field_matches: gateVal === cfg.GATE_KEY,
      credential_mode: 'context-level Authorization (rig-side; product unchanged)',
      note: 'portal_document_status===200 is an additional STRICTER gate added after the two failed before runs (same-shape 404 would make main.js /api/peers structurally absent). gate_key_field_* and api_peers_get_count are a SNAPSHOT taken right after navigation, before the async loadCore() fills the field (main.js:248-292, whose own comment says the first refreshPeers runs at module load before the key is filled); a false/1/null there is timing, not a product defect, and is NOT the full-window count (see http.log / api-peers-all.jsonl)',
    };
    mark('load_proof', loadProof);
    fs.writeFileSync(path.join(cfg.OUT_DIR, 'load-proof.json'), JSON.stringify(loadProof, null, 2));
    // 门槛只收紧：除原有 main.js 200 + /api/peers >= 1 外，新增文档必须 200。
    if (portalDocStatus !== 200 || !seenMainJs || apiPeersGetCount < 1) {
      throw new Error('portal 文档 / main.js 加载 / GET /api/peers 证据未成立: ' + JSON.stringify(loadProof));
    }

    // ---- (d) ≥120 s Idle 窗口 ---------------------------------------------
    const idleStartWall = Date.now();
    mark('idle_start', { wall: idleStartWall });
    await page.waitForTimeout(cfg.IDLE_MS);
    const idleEndWall = Date.now();
    mark('idle_end', { wall: idleEndWall, elapsed_ms: idleEndWall - idleStartWall });
    await sleep(1000); // 让窗口内最后一个请求落地并 flush 到 http.log

    // ---- 收尾浏览器 / proxy（使 http.log flush） ---------------------------
    await context.close();
    await browser.close();
    browser = null;
    mark('edge_closed');
    await stopChild(proxyChild);
    proxyChild = null;
    await sleep(300);
    mark('proxy_stopped');

    // ---- 窗口折算：proxy t_ms ≈ wall - proxySpawnWall ----------------------
    const winStartMs = idleStartWall - proxySpawnWall;
    const winEndMs = idleEndWall - proxySpawnWall;
    fs.writeFileSync(path.join(cfg.OUT_DIR, 'window.json'), JSON.stringify({
      idle_start_wall: idleStartWall,
      idle_end_wall: idleEndWall,
      proxy_spawn_wall: proxySpawnWall,
      win_start_ms: winStartMs,
      win_end_ms: winEndMs,
      idle_ms: cfg.IDLE_MS,
      note: 'proxy t_ms 轴以 proxy 启动时刻折算；折算误差限于进程启动延迟(数十 ms)，远小于 5 s 轮询与 120 s 窗口。全时段列表另行输出供下游同口径重划窗口。',
    }, null, 2));

    // ---- 只观测统计 -------------------------------------------------------
    analyze(cfg, winStartMs, winEndMs);
    mark('done');
  } finally {
    // ---- 收尾复原 ---------------------------------------------------------
    if (browser) { try { await browser.close(); } catch { /* ignore */ } }
    if (proxyChild) { try { await stopChild(proxyChild); } catch { /* ignore */ } }
    if (hostsOriginal) {
      try {
        fs.writeFileSync(HOSTS_PATH, hostsOriginal); // 逐字节写回原始 Buffer
        const after = fs.readFileSync(HOSTS_PATH);
        const ok = Buffer.compare(after, hostsOriginal) === 0;
        try { fs.writeFileSync(path.join(cfg.OUT_DIR, 'hosts.after'), after); } catch { /* ignore */ }
        console.log(`[restore] hosts 逐字节复原: ${ok ? 'OK (Buffer.equals=true)' : 'MISMATCH'}`);
      } catch (e) {
        console.error('[restore] hosts 复原失败:', e && e.message ? e.message : String(e));
      }
    }
    for (const k of PROXY_KEYS) {
      const v = proxySnapshot[k];
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    console.log('[restore] 六个 *_proxy 已按快照还原');
  }
}

// ---- 入口 ------------------------------------------------------------------

const args = process.argv.slice(2);
const isRun = args.includes('--run');
const cfg = buildConfig();

// 默认安全：任何非 --run 调用（含显式 --dry-run 或无参数）一律走 dry-run 分支。
if (!isRun) {
  printDryRun(cfg);
  process.exit(0);
}

// 真实抓包需显式 --run，且会改 hosts / 启动 Edge / 连生产。
// 上游 Hub IP 随 DNS 变化：脚本默认值 125.121.183.196 已于 2026-11-07 失效
// （connect ETIMEDOUT），运行前须解析 wsnet.thas.cc 当前 IPv4 并用 HUB_HOST
// 注入；hosts 改动后域名会回指 127.0.0.1，因此不能用域名作上游（见 §10.11）。
runCapture(cfg)
  .then(() => console.log('[portal-idle-rig] capture 分支结束'))
  .catch((err) => {
    console.error('[portal-idle-rig] ERROR:', scrub(err && err.stack ? err.stack : String(err)));
    process.exitCode = 1;
  });
