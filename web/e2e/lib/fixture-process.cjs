// Only manage ChildProcess handles created by this runner. Never signal a PID
// discovered by looking at an occupied port.
const { once } = require('node:events');

function assertRunning(child, label) {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) {
    throw new Error(`${label} exited early (${child.signalCode ?? child.exitCode ?? 'spawn failed'})`);
  }
}

// A successful bind is logged by our child, unlike a TCP probe which can
// accidentally reach another process listening on the fixture port.
async function waitForHub(child, port) {
  let log = '';
  let timer, onData, onExit, onError;
  try {
    await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`Hub startup timed out on :${port}`)), 15000);
      onExit = (code, signal) => reject(new Error(`Hub exited during startup on :${port} (${signal ?? code})`));
      onError = reject;
      onData = chunk => {
        log = (log + chunk.toString()).slice(-8192);
        if (log.includes('Hub listening') && log.includes(`127.0.0.1:${port}`)) resolve();
      };
      child.once('error', onError);
      child.once('exit', onExit);
      child.stderr.on('data', onData);
    });
    assertRunning(child, 'Hub');
  } finally {
    clearTimeout(timer);
    child.off('error', onError);
    child.off('exit', onExit);
    child.stderr.off('data', onData);
  }
}

async function stopFixture(child, label) {
  if (!child) return;
  assertRunning(child, label);
  const closed = once(child, 'close');
  const signalled = child.kill('SIGTERM');
  const timer = setTimeout(() => child.kill('SIGKILL'), 5000);
  try {
    const [code, signal] = await closed;
    if (!signalled || !(signal === 'SIGTERM' || (signal === null && code === 0))) {
      throw new Error(`${label} did not terminate normally (${signal ?? code})`);
    }
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { assertRunning, waitForHub, stopFixture };
