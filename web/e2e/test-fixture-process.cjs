const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { stopFixture } = require('./lib/fixture-process.cjs');

// Model a close racing with our cleanup signal, without sending real signals.
function fixture(code, signal) {
  const child = new EventEmitter();
  return Object.assign(child, {
    pid: 1,
    exitCode: null,
    signalCode: null,
    kill(request) {
      assert.equal(request, 'SIGTERM');
      queueMicrotask(() => child.emit('close', code, signal));
      return true;
    },
  });
}

test('fixture cleanup accepts SIGTERM or a clean shutdown', async () => {
  await stopFixture(fixture(null, 'SIGTERM'), 'test');
  await stopFixture(fixture(0, null), 'test');
});

test('fixture cleanup rejects an unexpected signal or nonzero exit', async () => {
  for (const child of [fixture(null, 'SIGINT'), fixture(null, 'SIGKILL'), fixture(1, null)]) {
    await assert.rejects(stopFixture(child, 'test'), /did not terminate normally/);
  }
});
