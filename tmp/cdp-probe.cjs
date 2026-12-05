// Does the CDP channel answer at all? Prints every message for ten seconds.
const { spawn } = require('node:child_process');
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const PORT = 9334;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function httpJson(p) {
  return new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port: PORT, path: p }, (res) => {
      let b = '';
      res.on('data', (c) => (b += c));
      res.on('end', () => {
        try { resolve(JSON.parse(b)); } catch (e) { reject(new Error(b.slice(0, 200))); }
      });
    }).on('error', reject);
  });
}

async function main() {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'wsnet-probe-'));
  const edge = spawn(EDGE, ['--headless=new', `--remote-debugging-port=${PORT}`,
    `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
    '--disable-gpu', 'about:blank'], { stdio: 'ignore' });

  try {
    let targets = null;
    for (let i = 0; i < 60; i += 1) {
      try { targets = await httpJson('/json/list'); if (targets?.length) break; } catch {}
      await sleep(250);
    }
    console.log('targets:', JSON.stringify(targets?.map((t) => ({ type: t.type, url: t.url }))));
    const page = targets.find((t) => t.type === 'page') || targets[0];
    console.log('ws url:', page.webSocketDebuggerUrl);

    const url = new URL(page.webSocketDebuggerUrl);
    const socket = net.connect({ host: url.hostname, port: Number(url.port) });
    await new Promise((res, rej) => { socket.once('connect', res); socket.once('error', rej); });
    const key = crypto.randomBytes(16).toString('base64');
    socket.write(`GET ${url.pathname}${url.search} HTTP/1.1\r\nHost: ${url.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`);

    let head = Buffer.alloc(0);
    while (!head.includes('\r\n\r\n')) {
      const chunk = await new Promise((res, rej) => { socket.once('data', res); socket.once('error', rej); });
      head = Buffer.concat([head, chunk]);
    }
    console.log('handshake:', head.toString('utf8').split('\r\n')[0]);

    let buffer = head.subarray(head.indexOf('\r\n\r\n') + 4);
    const send = (obj) => {
      const payload = Buffer.from(JSON.stringify(obj), 'utf8');
      const mask = crypto.randomBytes(4);
      let header;
      if (payload.length < 126) header = Buffer.from([0x81, 0x80 | payload.length]);
      else { header = Buffer.alloc(4); header[0] = 0x81; header[1] = 0x80 | 126; header.writeUInt16BE(payload.length, 2); }
      const masked = Buffer.from(payload);
      for (let i = 0; i < masked.length; i += 1) masked[i] ^= mask[i % 4];
      socket.write(Buffer.concat([header, mask, masked]));
    };

    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      for (;;) {
        if (buffer.length < 2) return;
        let len = buffer[1] & 0x7f;
        let off = 2;
        if (len === 126) { if (buffer.length < 4) return; len = buffer.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buffer.length < 10) return; len = Number(buffer.readBigUInt64BE(2)); off = 10; }
        if (buffer.length < off + len) return;
        const payload = buffer.subarray(off, off + len);
        buffer = buffer.subarray(off + len);
        console.log('recv:', payload.toString('utf8').slice(0, 300));
      }
    });

    send({ id: 1, method: 'Target.getTargets' });
    await sleep(1500);
    send({ id: 2, method: 'Runtime.enable' });
    await sleep(1500);
    send({ id: 3, method: 'Runtime.evaluate', params: { expression: '1+1', returnByValue: true } });
    await sleep(2500);
    socket.end();
  } finally {
    edge.kill();
  }
}

main().catch((e) => { console.error('FAILED:', e.message); process.exitCode = 1; });
