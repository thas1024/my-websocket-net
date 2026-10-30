import test from 'node:test';
import assert from 'node:assert/strict';
import { SessionLink } from '../portal/session-link.js';

class FakeSocket {
  static latest;
  constructor() { this.readyState = 0; this.closeCalls = 0; FakeSocket.latest = this; }
  send() {}
  close() { this.closeCalls++; this.readyState = 3; }
}

function fixture() {
  const stats = { freed: 0, states: [] };
  const core = { BrowserClient: class {
    begin_auth() { return '00'; }
    free() { stats.freed++; }
  } };
  globalThis.WebSocket = FakeSocket;
  const link = new SessionLink({ core, hubUrl: 'ws://127.0.0.1/ws', pskHex: '00', nodeId: 'x',
    onState: (_s, kind) => stats.states.push(kind) });
  return { link, stats };
}

function deferredStream() {
  let openedReject, doneReject;
  const opened = new Promise((_r, j) => { openedReject = j; });
  const done = new Promise((_r, j) => { doneReject = j; });
  // Attach observers immediately: expected teardown rejection is not unhandled.
  const observed = [opened.catch(e => e), done.catch(e => e)];
  return [{ opened, done, openedReject, doneReject, chunks: [] }, observed];
}

test('actual SessionLink close fails handshake and all old streams once, frees resources', async () => {
  const { link, stats } = fixture();
  const ready = link.connect();
  const readyError = ready.catch(e => e);
  const [stream, observed] = deferredStream();
  link.streams.set(7, stream);
  link.inbound.set(9, { onData() {}, onEnd() {} });
  const socket = FakeSocket.latest;
  socket.onclose({ code: 1006, reason: '' });
  const error = await readyError;
  assert.match(error.message, /carrier closed/i);
  assert.equal(link.ready, false);
  assert.equal(link.streams.size, 0);
  assert.equal(link.inbound.size, 0);
  assert.equal(link.ticker, null);
  assert.equal(link.client, null);
  assert.equal(link.ws, null);
  assert.equal(stats.freed, 1);
  assert.equal(socket.closeCalls, 1);
  const [openedError, doneError] = await Promise.all(observed);
  assert.equal(openedError, doneError);
  assert.equal(openedError, error);
  link.close();
  assert.equal(stats.freed, 1, 'idempotent close does not free twice');
  assert.equal(socket.closeCalls, 1, 'idempotent close does not close twice');
});

test('request FIN retains inbound ownership so carrier close aborts the outstanding response', async () => {
  const { link } = fixture();
  const readyError = link.connect().catch(e => e);
  let cancelled = 0;
  link.inbound.set(11, { chunks: [], info: { onError: () => cancelled++ } });
  link.dispatch({ type: 'fin', stream_id: 11 });
  assert.equal(link.inbound.size, 1, 'request half-close must not lose the pending response owner');
  link.close();
  await readyError;
  assert.equal(cancelled, 1);
  assert.equal(link.inbound.size, 0);
});

test('synchronous core construction failure returns its original rejected promise', async () => {
  const { link } = fixture();
  link.core = { BrowserClient: class { constructor() { throw new Error('fixture invalid config'); } } };
  await assert.rejects(link.connect(), /fixture invalid config/);
  assert.equal(link.readyGate, null);
  assert.equal(link.ticker, null);
  assert.equal(link.client, null);
});

test('Ready connect is idempotent and Bye releases the session instead of leaving ready true', async () => {
  const { link, stats } = fixture();
  const connecting = link.connect();
  const socket = FakeSocket.latest;
  link.dispatch({ type: 'hello_ok' });
  await connecting;
  await link.connect();
  assert.equal(FakeSocket.latest, socket);
  link.dispatch({ type: 'bye', reason: 'fixture shutdown' });
  assert.equal(link.ready, false);
  assert.equal(link.ticker, null);
  assert.equal(stats.freed, 1);
  assert.equal(socket.onmessage, null);
});

test('generic WebSocket error is retryable even when a gate token was supplied', async () => {
  const { link } = fixture();
  link.gateToken = 'token-present';
  const readyError = link.connect().catch(e => e);
  FakeSocket.latest.onerror();
  const error = await readyError;
  assert.equal(error.code, undefined);
  assert.equal(link.ready, false);
  assert.equal(link.client, null);
});
