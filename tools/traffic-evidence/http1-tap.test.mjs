import test from 'node:test';
import assert from 'node:assert/strict';
import { makeHttpTap } from './http1-tap.mjs';
import http from 'node:http';
import net from 'node:net';

function parse(text, width = 1, direction = 'S>C') {
  const rows = [], tap = makeHttpTap(direction, 'fixture', r => rows.push(r));
  const bytes = Buffer.from(text);
  for (let i = 0; i < bytes.length; i += width) tap(bytes.subarray(i, i + width));
  tap.end(); tap.end();
  return rows;
}
const chunked = 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n' +
  '3;fixture=yes\r\nabc\r\n2\r\nde\r\n0\r\nX-Fixture: done\r\n\r\n';
const fixed = 'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest';

test('chunked response finishes before the next keepalive response at every split', () => {
  for (let width = 1; width <= Buffer.byteLength(chunked + fixed); width++) {
    const rows = parse(chunked + fixed, width);
    assert.deepEqual(rows.map(r => r.kind), ['response', 'body_end', 'response', 'body_end']);
    assert.deepEqual(rows.filter(r => r.kind === 'body_end').map(r => r.body_bytes), [5, 4]);
  }
});
test('zero-length and no-body responses leave the next response visible', () => {
  const rows = parse('HTTP/1.1 204 No Content\r\n\r\n' +
    'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n' + fixed);
  assert.equal(rows.filter(r => r.kind === 'response').length, 3);
  assert.deepEqual(rows.filter(r => r.kind === 'body_end').map(r => r.body_bytes), [0, 0, 4]);
});
test('continue does not consume a final response or become a completed request', () => {
  const rows = parse('HTTP/1.1 100 Continue\r\n\r\n' + fixed);
  assert.equal(rows.filter(r => r.kind === 'informational').length, 1);
  assert.equal(rows.filter(r => r.kind === 'response').length, 1);
});
test('streaming SSE remains open until a terminal chunk; partial input is explicit', () => {
  const rows = [], tap = makeHttpTap('S>C', 'sse', r => rows.push(r));
  tap(Buffer.from('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n'));
  assert.equal(rows.filter(r => r.kind === 'body_end').length, 0);
  tap.end();
  assert.equal(rows.at(-1).kind, 'http_parse_error');
  assert.equal(rows.at(-1).detail, 'truncated HTTP message');
});
test('close-delimited body ends only at EOF and never treats body as headers', () => {
  const rows = parse('HTTP/1.1 200 OK\r\n\r\n' + fixed);
  assert.equal(rows.filter(r => r.kind === 'response').length, 1);
  assert.equal(rows.filter(r => r.kind === 'body_end').length, 1);
  assert.equal(rows.at(-1).body_bytes, Buffer.byteLength(fixed));
});
test('chunked POST followed by GET preserves request boundary and decoded bytes', () => {
  const rows = parse('POST /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n' +
    '3\r\nabc\r\n0\r\n\r\nGET /next HTTP/1.1\r\n\r\n', 1, 'C>S');
  assert.deepEqual(rows.filter(r => r.kind === 'request').map(r => r.path), ['/upload', '/next']);
  assert.deepEqual(rows.filter(r => r.kind === 'body_end').map(r => r.body_bytes), [3, 0]);
});
test('ambiguous or malformed framing emits a parse error and no synthetic next head', () => {
  for (const text of [
    'HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n',
    'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nNOPE\r\n',
    'HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc',
  ]) assert.equal(parse(text).filter(r => r.kind === 'http_parse_error').length, 1);
});
test('upgrade becomes opaque and does not parse WebSocket payload as HTTP', () => {
  const rows = parse('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n' + fixed);
  assert.equal(rows.filter(r => r.kind === 'response').length, 1);
  assert.equal(rows.filter(r => r.kind === 'http_parse_error').length, 0);
});

test('native TCP keepalive: 30 serial requests have 30 final responses and peak one', async () => {
  let accepted = 0;
  const server = http.createServer((req, res) => {
    if (req.url === '/fixed') {
      res.writeHead(200, { 'Content-Length': '5' }); res.end('abcde');
    } else { res.writeHead(200); res.write('abc'); res.end('de'); }
  });
  server.on('connection', () => accepted++);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const rows = [], sockets = new Set();
  const relay = net.createServer(client => {
    const upstream = net.connect(server.address().port, '127.0.0.1');
    const request = makeHttpTap('C>S', 'live', r => rows.push(r));
    const response = makeHttpTap('S>C', 'live', r => rows.push(r));
    for (const socket of [client, upstream]) {
      sockets.add(socket); socket.on('error', () => {});
      socket.on('close', () => sockets.delete(socket));
    }
    client.on('data', request); upstream.on('data', response);
    client.pipe(upstream).pipe(client);
    client.on('end', request.end); upstream.on('end', response.end);
  });
  await new Promise(resolve => relay.listen(0, '127.0.0.1', resolve));
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  try {
    for (let i = 0; i < 30; i++) await new Promise((resolve, reject) => {
      http.get({ hostname: '127.0.0.1', port: relay.address().port,
        path: i % 2 ? '/fixed' : '/chunked', agent }, response => {
        let body = '';
        response.on('data', chunk => { body += chunk; });
        response.on('end', () => { try { assert.equal(body, 'abcde'); resolve(); } catch (e) { reject(e); } });
        response.on('error', reject);
      }).on('error', reject);
    });
    assert.equal(accepted, 1, 'must actually reuse the same native TCP connection');
    assert.equal(rows.filter(r => r.kind === 'request').length, 30);
    assert.equal(rows.filter(r => r.kind === 'response').length, 30);
    assert.equal(rows.filter(r => r.dir === 'S>C' && r.kind === 'body_end').length, 30);
    assert.equal(rows.filter(r => r.kind === 'http_parse_error').length, 0);
    let pending = 0, peak = 0;
    for (const row of rows) {
      if (row.kind === 'request') { pending++; peak = Math.max(peak, pending); }
      if (row.kind === 'response') pending--;
      assert(pending >= 0);
    }
    assert.equal(pending, 0); assert.equal(peak, 1);
  } finally {
    agent.destroy(); for (const socket of sockets) socket.destroy();
    server.closeAllConnections();
    await Promise.all([new Promise(r => relay.close(r)), new Promise(r => server.close(r))]);
  }
});
