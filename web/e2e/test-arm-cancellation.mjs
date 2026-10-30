import test from 'node:test';
import assert from 'node:assert/strict';
import { armCall, installArmRouter, ARM } from '../portal/arm.js';
function fixture() {
  const frames = [];
  let receive;
  globalThis.window = {
    location: { origin: 'chrome-extension://fixture' },
    postMessage(message) { frames.push(message.frame); },
    addEventListener(_event, fn) { receive = fn; },
  };
  installArmRouter();
  return { frames, reply(payload) { receive({ source: window, data: { source: ARM, payload } }); } };
}
test('abort settles an arm call and sends RESET exactly once', async () => {
  const f = fixture();
  const controller = new AbortController();
  const pending = armCall({ op: 'DIAL', kind: 'http', addr: 'http://owned-target/held' }, null, controller.signal);
  controller.abort(); controller.abort();
  assert.equal((await pending).error, 'exit call cancelled');
  assert.equal(f.frames.filter(x => x.op === 'RESET').length, 1);
  f.reply({ stream_id: f.frames[0].stream_id, op: 'EOF' }); // late completion ignored
});
test('completed call removes cancellation listener and pre-abort never dials', async () => {
  const f = fixture();
  const controller = new AbortController();
  const pending = armCall({ op: 'DIAL', kind: 'http', addr: 'http://owned-target/ok' }, null, controller.signal);
  const stream_id = f.frames[0].stream_id;
  f.reply({ stream_id, op: 'META', status: 200, headers: [] });
  f.reply({ stream_id, op: 'EOF' });
  assert.equal((await pending).status, 200);
  controller.abort();
  assert.equal(f.frames.filter(x => x.op === 'RESET').length, 0);
  const count = f.frames.length;
  assert.equal((await armCall({ op: 'DIAL' }, null, controller.signal)).error, 'exit call cancelled');
  assert.equal(f.frames.length, count);
});
