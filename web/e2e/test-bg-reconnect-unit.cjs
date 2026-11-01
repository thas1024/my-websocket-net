// B-unit: the background session's reconnect policy, exercised as shipped code.
//
// `offscreen.js` is a MANIFEST V3 offscreen document: its top-level registers a
// `chrome.runtime.onMessage` listener and an arm router, so it cannot be
// `require`d from a unit test. What can be exercised without a browser is the
// retry policy — which is where the old implementation had no code at all. So
// this loader reads the SHIPPED file, binds the globals it touches at load time
// (no network, no wasm), captures the message listener it registers, and swaps
// `SessionLink` for a scripted socket.
//
// Run: node --test web/e2e/test-bg-reconnect-unit.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const EXT = path.resolve(__dirname, '../extension');
const OFFSCREEN = path.join(EXT, 'offscreen.js');

/// A scripted stand-in for `SessionLink`, counted per construction.
function makeFakeLink(script, stats) {
  return function FakeLink(opts) {
    const index = stats.attempts;
    stats.attempts += 1;
    stats.lastOpts = opts;
    const step = script[index] ?? { ready: true };
    const self = this;
    this.ready = false;
    this.hubUrl = opts.hubUrl;
    this.nodeId = opts.nodeId;
    this.opts = opts;
    this.closed = false;
    stats.links.push(this);
    this.connect = async () => {
      opts.onState('正在连接…', 'connecting');
      if (step.wait) await step.wait;
      if (step.reject) {
        opts.onState('载体出错', 'carrier-error');
        const error = new Error(step.reject);
        if (step.code) error.code = step.code;
        throw error;
      }
      self.ready = true;
      opts.onState('已就绪（代理生效）', 'ready');
      // A real carrier drop after Ready: the link reports the close itself.
      if (step.dropAfter) setImmediate(() => opts.onState('已断开', step.dropKind ?? 'closed'));
    };
    this.close = () => {
      self.closed = true;
      self.ready = false;
    };
  };
}

function loadHost(script, initializeCore = async () => {}) {
  const source = fs.readFileSync(OFFSCREEN, 'utf8');
  const listeners = [];
  const timers = new Map();
  const stats = { attempts: 0, lastOpts: null, dropFn: null, links: [] };
  let nextTimer = 1;

  // ES imports are one per line; a line can never be introduced by a string
  // literal inside the module. The wasm glue is bound to the test seam because
  // a Node host cannot resolve it the way a browser does.
  const body = source
    .split(/\r?\n/)
    .filter((line) => !/^import\s/.test(line))
    .join('\n')
    .replace(/import\('\.\/pkg\/wsnet_web\.js'\)/, 'Promise.resolve(__pkg)');
  assert.ok(!/^import\s/m.test(body), 'all ES imports were removed');
  assert.ok(!/\bawait import\(/.test(body), 'the wasm import is bound to the test seam');

  const FakeLink = makeFakeLink(script, stats);

  const globals = [
    'chrome',
    'document',
    'window',
    'location',
    'console',
    'setTimeout',
    'clearTimeout',
    'setInterval',
    'clearInterval',
    'fetch',
    'crypto',
    'TextEncoder',
    'TextDecoder',
    'URL',
    'btoa',
    'atob',
  ];
  const values = [
    { runtime: { onMessage: { addListener: (fn) => listeners.push(fn) } } },
    { body: { appendChild() {} }, addEventListener() {}, readyState: 'complete' },
    { addEventListener() {}, postMessage() {} },
    { origin: 'chrome-extension://test' },
    { log() {}, warn() {}, error() {}, debug() {} },
    (fn, delay) => {
      const id = nextTimer;
      nextTimer += 1;
      timers.set(id, { fn, delay });
      return id;
    },
    (id) => timers.delete(id),
    () => 0,
    () => {},
    async () => {
      throw new Error('no network in this unit test');
    },
    require('node:crypto').webcrypto,
    TextEncoder,
    TextDecoder,
    URL,
    (s) => Buffer.from(s, 'binary').toString('base64'),
    (s) => Buffer.from(s, 'base64').toString('binary'),
  ];

  // The offscreen document builds its inbound handler through the catalogue
  // factory, not a bare exit service: one handler serves every published name.
  // If the import is renamed again this assertion fails before the binding does,
  // which is how the previous drift (`createExitService` → `createBrowserServices`)
  // surfaced as seven confusing assertion failures instead of one clear one.
  assert.match(
    source,
    /import\s*\{\s*createBrowserServices\s*\}\s*from\s*'\.\/shared\/services\.js'/,
    'offscreen.js imports createBrowserServices; rebind the factory below',
  );

  const factory = new Function(
    'SessionLink',
    'installArmRouter',
    'createBrowserServices',
    '__pkg',
    ...globals,
    body,
  );
  // `loadCore` assigns `core`; the seam is a module whose default init resolves.
  factory(
    FakeLink,
    () => {},
    () => ({ handleInboundOpen() {} }),
    { default: initializeCore, BrowserClient: function BrowserClient() {} },
    ...values,
  );

  const host = {
    call: (op, cfg) =>
      new Promise((resolve) => {
        assert.equal(
          listeners[0]({ target: 'offscreen', op, cfg }, {}, resolve),
          true,
          'the offscreen listener answers asynchronously',
        );
      }),
    drain: async (limit = 60) => {
      for (let i = 0; i < limit; i += 1) {
        await new Promise((r) => setImmediate(r));
        const next = [...timers.entries()].sort((a, b) => a[1].delay - b[1].delay)[0];
        if (!next) {
          await new Promise((r) => setImmediate(r));
          continue;
        }
        timers.delete(next[0]);
        next[1].fn();
        await new Promise((r) => setImmediate(r));
      }
    },
    pendingTimers: () => timers.size,
    nextDelay: () => [...timers.values()].sort((a, b) => a.delay - b.delay)[0]?.delay,
    attempts: () => stats.attempts,
    links: stats.links,
  };
  // Drop the live carrier the way the real link does: through its own state
  // hook, which is the only thing the offscreen document listens to.
  stats.dropFn = () => {
    if (stats.lastOpts) stats.lastOpts.onState('已断开', 'closed');
  };
  return host;
}

test('Stop fences a deferred core load; it cannot create a late link', async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const host = loadHost([{ ready: true }], async () => gate);
  const starting = host.call('start', { hubUrl: 'ws://h/ws', psk: '5a', nodeId: 'n' });
  await new Promise((r) => setImmediate(r));
  const stopped = await host.call('stop');
  assert.equal(stopped.ok, true);
  release();
  const startReply = await starting;
  assert.equal(startReply.ok, false, 'the superseded start reports cancellation');
  assert.equal(host.attempts(), 0, 'no link was constructed after Stop');
  assert.equal((await host.call('status')).status.running, false);
});

test('Stop during connect cancels the result and ignores late state callbacks', async () => {
  let release;
  const wait = new Promise(resolve => { release = resolve; });
  const host = loadHost([{ wait }]);
  const pending = host.call('start', { hubUrl: 'ws://h/ws', psk: '5a', nodeId: 'old' });
  await new Promise(resolve => setImmediate(resolve));
  await host.call('stop');
  release();
  assert.equal((await pending).ok, false);
  host.links[0].opts.onState('late-state', 'closed');
  const status = (await host.call('status')).status;
  assert.equal(status.state, 'idle');
  assert.equal(status.running, false);
  assert.equal(host.pendingTimers(), 0);
  assert.equal(host.links[0].closed, true);
});

test('a new start wins over a superseded pending connect and failed links are closed', async () => {
  let release;
  const wait = new Promise(resolve => { release = resolve; });
  const host = loadHost([{ wait }, { ready: true }]);
  const first = host.call('start', { hubUrl: 'ws://h/ws', psk: '5a', nodeId: 'old' });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal((await host.call('start', { hubUrl: 'ws://h/ws', psk: '5a', nodeId: 'new' })).ok, true);
  release();
  assert.equal((await first).ok, false);
  host.links[0].opts.onState('stale-closed', 'closed');
  assert.equal((await host.call('status')).status.nodeId, 'new');
  assert.equal((await host.call('status')).status.running, true);
  assert.equal(host.pendingTimers(), 0);
  assert.equal(host.links[0].closed, true);
  const failure = loadHost([{ reject: 'transport failed' }]);
  assert.equal((await failure.call('start', { hubUrl: 'ws://h/ws', psk: '5a', nodeId: 'n' })).ok, false);
  assert.equal(failure.links[0].closed, true);
});

test('the shipped offscreen document contains the retry policy', () => {
  const source = fs.readFileSync(OFFSCREEN, 'utf8');
  for (const needle of [
    'scheduleReconnect',
    'RECONNECT_BASE_MS',
    'RECONNECT_MAX_MS',
    'isTerminalFailure',
    'reconnectAttempt',
  ]) {
    assert.ok(source.includes(needle), `offscreen.js implements ${needle}`);
  }
  assert.ok(!/__unit|forTest/.test(source), 'no test-only hooks leaked into the extension');
});

test('a lost carrier schedules a bounded jittered retry and recovers on the same config', async () => {
  const host = loadHost([{ ready: true, dropAfter: true }, { ready: true }]);
  const reply = await host.call('start', { hubUrl: 'ws://h/ws', psk: '5a'.repeat(32), nodeId: 'n' });
  assert.equal(reply.ok, true, `the hand-over must succeed: ${JSON.stringify(reply.why ?? '')}`);
  await new Promise((r) => setImmediate(r));
  const delay = host.nextDelay();
  assert.ok(delay, 'the drop itself scheduled a retry');
  assert.ok(delay >= 250 && delay <= 500, `first retry backs off inside [250,500]ms, got ${delay}`);
  await host.drain();
  assert.equal(host.attempts(), 2, 'the session was re-established after the drop');
  const status = await host.call('status');
  assert.equal(status.status.running, true, 'the recovered session is ready');
  assert.equal(status.status.reconnectAttempt, 0, 'a success resets the backoff');
});

test('a post-Ready transport error schedules recovery even without a later close event', async () => {
  const host = loadHost([{ ready: true, dropAfter: true, dropKind: 'carrier-error' }, { ready: true }]);
  assert.equal((await host.call('start', { hubUrl: 'ws://h/ws', psk: '5a', nodeId: 'n' })).ok, true);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(host.pendingTimers(), 1);
  await host.drain();
  assert.equal(host.attempts(), 2);
  assert.equal((await host.call('status')).status.running, true);
});

test('repeated failures grow the delay and stay inside the 30s ceiling', async () => {
  const host = loadHost([{ ready: true, dropAfter: true }].concat(new Array(20).fill({ reject: 'Hub 正在重启' })));
  const started = await host.call('start', { hubUrl: 'ws://h/ws', psk: '5a', nodeId: 'n' });
  assert.equal(started.ok, true);
  await new Promise((r) => setImmediate(r));
  const delays = [];
  for (let i = 0; i < 12; i += 1) {
    const delay = host.nextDelay();
    if (!delay) break;
    delays.push(delay);
    await host.drain(1);
  }
  assert.ok(delays.length >= 6, `kept retrying instead of giving up, got ${delays.length}`);
  assert.ok(delays[0] < delays[delays.length - 1], `the delay grows: ${delays}`);
  for (const delay of delays) assert.ok(delay <= 30_000, `${delay}ms stays inside the ceiling`);
});

test('a refusal naming our credential is terminal: never retried', async () => {
  const host = loadHost([{ reject: 'explicit credential rejection', code: 'AUTH_REJECTED' }]);
  const reply = await host.call('start', { hubUrl: 'ws://h/ws', psk: 'bad', nodeId: 'n' });
  assert.equal(reply.ok, false, 'the hand-over reports the refusal');
  await host.drain();
  assert.equal(host.attempts(), 1, 'the refused attempt is never repeated');
  assert.equal(host.pendingTimers(), 0, 'a terminal failure schedules nothing');
});

test('a generic handshake failure is retryable; only typed auth/config errors are terminal', async () => {
  const host = loadHost([{ reject: 'WebSocket transport error' }, { ready: true }]);
  const reply = await host.call('start', { hubUrl: 'ws://h/ws', psk: 'bad', nodeId: 'n' });
  assert.equal(reply.ok, false);
  assert.equal(host.pendingTimers(), 0, 'a failed initial connect is reported, not auto-retried');
  const source = fs.readFileSync(OFFSCREEN, 'utf8');
  assert.match(source, /AUTH_REJECTED/);
  assert.match(source, /CONFIG_REJECTED/);
  assert.doesNotMatch(source, /wrong key|text\.includes\('psk'\)/i);
});

test('the retry budget ends with a stated verdict instead of spinning forever', () => {
  const source = fs.readFileSync(OFFSCREEN, 'utf8');
  // A duration, not a count: a count at the 30 s ceiling stops in ~2 minutes,
  // which is shorter than an ordinary Hub maintenance window.
  assert.ok(source.includes('RECONNECT_STOP_AFTER_MS'), 'a bounded outage budget exists');
  assert.ok(!/RECONNECT_MAX_ATTEMPTS/.test(source), 'the budget is not a raw attempt count');
  assert.ok(source.includes('自动重连已停止'), 'the exhausted budget is reported, not silent');
});

test('stop cancels a pending retry and leaves no timer behind', async () => {  const host = loadHost([{ ready: true, dropAfter: true }, { ready: true }]);
  await host.call('start', { hubUrl: 'ws://h/ws', psk: '5a', nodeId: 'n' });
  await new Promise((r) => setImmediate(r));
  assert.ok(host.pendingTimers() >= 1, 'a retry was pending');
  const stopped = await host.call('stop');
  assert.equal(stopped.ok, true);
  assert.equal(host.pendingTimers(), 0, 'stop cancels the pending retry');
  const before = host.attempts();
  await host.drain();
  assert.equal(host.attempts(), before, 'no attempt happens after stop');
  const status = await host.call('status');
  assert.equal(status.status.running, false);
  assert.equal(status.status.retrying, false);
});
