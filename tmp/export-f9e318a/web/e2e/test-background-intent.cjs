const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../extension/background.js'), 'utf8');
function deferred() { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; }
const flush = () => new Promise(r => setImmediate(r));
function fixture({ creation, failCreate = false, closing, storedConfigRead, firstConfigWrite } = {}) {
  let exists = false;
  const calls = [];
  const store = { 'wsnet.bgAutoStart': true, 'wsnet.bgCfg': { hubUrl: 'ws://fixture/ws', psk: 'owned-fixture' } };
  const chrome = {
    runtime: {
      getURL: p => 'chrome-extension://test/' + p,
      onMessage: { addListener() {} }, onConnect: { addListener() {} }, onStartup: { addListener() {} },
      getContexts: async () => exists ? [{}] : [],
      sendMessage: async m => { calls.push(m.op); return { ok: true, status: { running: m.op === 'start' } }; },
    },
    offscreen: {
      createDocument: async () => {
        calls.push('create');
        if (failCreate) throw new Error('fixture creation rejected');
        if (creation) await creation.promise;
        exists = true;
      },
      closeDocument: async () => { calls.push('close'); if (closing) await closing.promise; exists = false; },
    },
    storage: { local: {
      get: async keys => {
        const snapshot = Object.fromEntries((Array.isArray(keys) ? keys : [keys]).map(k => [k, store[k]]));
        if (keys === 'wsnet.bgCfg' && storedConfigRead) {
          calls.push('config-read'); await storedConfigRead.promise;
        }
        return snapshot;
      },
      set: async values => {
        if (values['wsnet.bgCfg'] && firstConfigWrite && !calls.includes('config-write-held')) {
          calls.push('config-write-held'); await firstConfigWrite.promise;
        }
        Object.assign(store, values);
      },
      remove: async keys => { for (const key of Array.isArray(keys) ? keys : [keys]) delete store[key]; },
    } },
  };
  const api = new Function('chrome', 'self', source + '\nreturn { handleCtl, autostart };')(chrome, { addEventListener() {} });
  return { calls, store, exists: () => exists, call: payload => api.handleCtl('chrome-extension://test', payload), autostart: api.autostart };
}

test('Stop joins in-flight document creation and fences a deferred explicit start', async () => {
  const creation = deferred();
  const f = fixture({ creation });
  const start = f.call({ op: 'session.start', cfg: { hubUrl: 'ws://h', psk: 'fixture' } });
  await flush();
  assert.deepEqual(f.calls, ['create']);
  const stop = f.call({ op: 'session.stop' });
  await flush();
  creation.resolve();
  const [started, stopped] = await Promise.all([start, stop]);
  assert.equal(started.ok, false);
  assert.equal(stopped.ok, true);
  assert.equal(f.calls.filter(x => x === 'start').length, 0, 'late start must never be sent');
  assert.equal(f.exists(), false, 'Stop closes the created document');
  assert.equal(f.store['wsnet.bgAutoStart'], undefined);
});

test('Stop prevents a pending status-autostart from sending a start after cancellation', async () => {
  const creation = deferred();
  const f = fixture({ creation });
  await f.call({ op: 'session.status' });
  await flush();
  assert.equal(f.calls.includes('create'), true);
  const stop = f.call({ op: 'session.stop' });
  await flush();
  creation.resolve();
  await stop; await flush();
  assert.equal(f.calls.filter(x => x === 'start').length, 0);
  assert.equal(f.exists(), false);
  await f.call({ op: 'session.status' });
  assert.equal(f.calls.filter(x => x === 'start').length, 0);
});

test('a stale config read cannot adopt Stop epoch and resurrect the session', async () => {
  const storedConfigRead = deferred();
  const f = fixture({ storedConfigRead });
  const poll = f.call({ op: 'session.status' });
  await flush();
  assert.equal(f.calls.includes('config-read'), true);
  assert.equal((await f.call({ op: 'session.stop' })).ok, true);
  storedConfigRead.resolve();
  await poll; await flush();
  assert.equal(f.calls.filter(x => x === 'start').length, 0);
  assert.equal(f.exists(), false);
});

test('new start waits for an irreversible old document close then owns the new document', async () => {
  const closing = deferred();
  const f = fixture({ closing });
  await f.call({ op: 'session.start', cfg: { hubUrl: 'ws://h', psk: 'fixture', nodeId: 'old' } });
  const stop = f.call({ op: 'session.stop' });
  await flush();
  assert.equal(f.calls.includes('close'), true);
  const takeover = f.call({ op: 'session.start', cfg: { hubUrl: 'ws://h', psk: 'fixture', nodeId: 'new' } });
  await flush();
  assert.equal(f.calls.filter(x => x === 'start').length, 1, 'new start must not reuse closing document');
  closing.resolve();
  await stop;
  assert.equal((await takeover).ok, true);
  assert.equal(f.exists(), true, 'old Stop must not close the new generation');
  assert.equal(f.store['wsnet.bgCfg'].nodeId, 'new');
  assert.equal(f.calls.filter(x => x === 'create').length, 2);
});

test('config writes from superseded intents cannot finish after the newer config write', async () => {
  const firstConfigWrite = deferred();
  const f = fixture({ firstConfigWrite });
  const first = f.call({ op: 'session.start', cfg: { hubUrl: 'ws://h', psk: 'fixture', nodeId: 'old' } });
  await flush();
  assert.equal(f.calls.includes('config-write-held'), true);
  const second = f.call({ op: 'session.start', cfg: { hubUrl: 'ws://h', psk: 'fixture', nodeId: 'new' } });
  await flush();
  firstConfigWrite.resolve();
  await first; await second;
  assert.equal(f.store['wsnet.bgCfg'].nodeId, 'new');
});

test('a failed document restart is reported without polling retries', async () => {
  const f = fixture({ failCreate: true });
  await f.call({ op: 'session.status' });
  await flush();
  for (let n = 0; n < 5; n++) {
    const reply = await f.call({ op: 'session.status' });
    assert.match(reply.status.state, /fixture creation rejected/);
  }
  assert.equal(f.calls.filter(x => x === 'create').length, 1);
});
