// A minimal CDP driver: enough to load the management page in headless Edge with
// an Authorization header, run the page's own JavaScript, and read the DOM back.
//
// No Playwright: the point is to check that the page renders and that a click on
// "保存" reaches the API — a full browser automation stack is not needed for two
// assertions, and this machine has no room for one.
const { spawn } = require('node:child_process');
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');

const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const PORT = 9333;
const URL_BASE = process.argv[2] || 'http://127.0.0.1:18472/';
const AUTH = process.argv[3] || 'admin:e2e-admin-key-abcdef123456';

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function httpJson(pathname) {
  return new Promise((resolve, reject) => {
    http
      .get({ host: '127.0.0.1', port: PORT, path: pathname }, (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => {
          try {
            resolve(JSON.parse(body));
          } catch (error) {
            reject(new Error(`${pathname}: ${body.slice(0, 200)}`));
          }
        });
      })
      .on('error', reject);
  });
}

/// A WebSocket client just large enough for CDP: text frames, no extensions.
class Ws {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    // Messages are queued rather than handed to a listener that must already be
    // waiting: CDP answers two calls back to back, and a handler that is only
    // registered between two `next()` calls drops whatever arrives in the gap.
    this.queue = [];
    this.waiters = [];
    socket.on('data', (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.drain();
    });
  }

  static async connect(url) {
    const parsed = new URL(url);
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.connect({ host: parsed.hostname, port: Number(parsed.port) });
    await new Promise((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('error', reject);
    });
    socket.write(
      `GET ${parsed.pathname}${parsed.search} HTTP/1.1\r\n` +
        `Host: ${parsed.host}\r\n` +
        'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
    );
    let head = Buffer.alloc(0);
    const deadline = Date.now() + 8000;
    while (!head.includes('\r\n\r\n')) {
      if (Date.now() > deadline) {
        socket.destroy();
        throw new Error('the debugger never answered the WebSocket upgrade');
      }
      const chunk = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('upgrade stalled')), 8000);
        socket.once('data', (data) => {
          clearTimeout(timer);
          resolve(data);
        });
        socket.once('error', (error) => {
          clearTimeout(timer);
          reject(error);
        });
      });
      head = Buffer.concat([head, chunk]);
    }
    if (!head.includes('101')) {
      socket.destroy();
      throw new Error(`unexpected upgrade response: ${head.toString('utf8').split('\r\n')[0]}`);
    }
    const split = head.indexOf('\r\n\r\n');
    const rest = head.subarray(split + 4);
    const ws = new Ws(socket);
    if (rest.length) ws.buffer = Buffer.concat([ws.buffer, rest]);
    ws.drain();
    return ws;
  }

  drain() {
    for (;;) {
      if (this.buffer.length < 2) return;
      const first = this.buffer[0];
      const second = this.buffer[1];
      let length = second & 0x7f;
      let offset = 2;
      if (length === 126) {
        if (this.buffer.length < 4) return;
        length = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (this.buffer.length < 10) return;
        length = Number(this.buffer.readBigUInt64BE(2));
        offset = 10;
      }
      if (this.buffer.length < offset + length) return;
      const payload = this.buffer.subarray(offset, offset + length);
      this.buffer = this.buffer.subarray(offset + length);
      const opcode = first & 0x0f;
      if (opcode === 0x1) {
        const text = payload.toString('utf8');
        const waiter = this.waiters.shift();
        if (waiter) {
          clearTimeout(waiter.timer);
          waiter.resolve(text);
        } else {
          this.queue.push(text);
        }
      } else if (opcode === 0x8) {
        this.socket.end();
        return;
      }
    }
  }

  send(text) {
    const payload = Buffer.from(text, 'utf8');
    const mask = crypto.randomBytes(4);
    let header;
    if (payload.length < 126) {
      header = Buffer.from([0x81, 0x80 | payload.length]);
    } else if (payload.length < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x81;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(payload.length, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x81;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(payload.length), 2);
    }
    const masked = Buffer.from(payload);
    for (let i = 0; i < masked.length; i += 1) masked[i] ^= mask[i % 4];
    this.socket.write(Buffer.concat([header, mask, masked]));
  }

  next(timeoutMs = 15000) {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    return new Promise((resolve, reject) => {
      const waiter = { resolve, reject, timer: null };
      waiter.timer = setTimeout(() => {
        this.waiters = this.waiters.filter((entry) => entry !== waiter);
        reject(new Error('CDP timeout'));
      }, timeoutMs);
      this.waiters.push(waiter);
    });
  }
}

async function main() {
  const watchdog = setTimeout(() => {
    console.error('FAILED: the check did not finish within 90s');
    process.exit(2);
  }, 90000);
  watchdog.unref?.();
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'wsnet-cdp-'));
  const edge = spawn(
    EDGE,
    [
      '--headless=new',
      `--remote-debugging-port=${PORT}`,
      `--user-data-dir=${profile}`,
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-gpu',
      '--window-size=1280,1600',
      'about:blank',
    ],
    { stdio: 'ignore', detached: false },
  );

  try {
    let targets = null;
    for (let attempt = 0; attempt < 60; attempt += 1) {
      try {
        targets = await httpJson('/json/list');
        if (targets && targets.length) break;
      } catch {
        /* not up yet */
      }
      await sleep(250);
    }
    if (!targets || !targets.length) throw new Error('the browser never opened a debug port');
    const page = targets.find((t) => t.type === 'page') || targets[0];
    const ws = await Ws.connect(page.webSocketDebuggerUrl);

    let id = 0;
    const pending = new Map();
    const events = [];
    const pump = async () => {
      for (;;) {
        const text = await ws.next(60000).catch(() => null);
        if (text === null) return;
        const message = JSON.parse(text);
        if (message.id && pending.has(message.id)) {
          const { resolve } = pending.get(message.id);
          pending.delete(message.id);
          resolve(message);
        } else if (message.method) {
          events.push(message);
        }
      }
    };
    pump();

    const call = (method, params = {}) =>
      new Promise((resolve, reject) => {
        id += 1;
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`CDP ${method} did not answer`));
        }, 20000);
        pending.set(id, {
          resolve: (message) => {
            clearTimeout(timer);
            resolve(message);
          },
        });
        ws.send(JSON.stringify({ id, method, params }));
      });

    const credentials = Buffer.from(AUTH, 'utf8').toString('base64');
    await call('Network.enable');
    await call('Network.setExtraHTTPHeaders', {
      headers: { Authorization: `Basic ${credentials}` },
    });
    await call('Runtime.enable');
    await call('Page.enable');
    await call('Page.navigate', { url: URL_BASE });
    await sleep(2500);

    const evaluate = async (expression) => {
      const result = await call('Runtime.evaluate', {
        expression,
        returnByValue: true,
        awaitPromise: true,
      });
      if (result.result && result.result.exceptionDetails) {
        throw new Error(JSON.stringify(result.result.exceptionDetails).slice(0, 400));
      }
      return result.result && result.result.result ? result.result.result.value : undefined;
    };

    // Collect the page's own console errors: a JS exception is the failure mode a
    // screenshot would hide.
    const consoleErrors = events
      .filter((e) => e.method === 'Runtime.exceptionThrown')
      .map((e) => e.params.exceptionDetails.text + ' ' + (e.params.exceptionDetails.exception?.description || ''));

    const report = await evaluate(`(() => {
      const section = document.getElementById('config-section');
      const rows = [...document.querySelectorAll('#config-body .config-field')];
      const tags = rows.map((row) => row.querySelector('.config-tag')?.textContent || '');
      const inputs = rows.map((row) => row.querySelector('input, textarea')).filter(Boolean);
      return {
        hidden: section ? section.hidden : null,
        kind: document.getElementById('config-kind')?.textContent || '',
        overlayPath: document.getElementById('overlay-path-display')?.textContent || '',
        rowCount: rows.length,
        editableCount: inputs.length,
        tagCounts: tags.reduce((acc, tag) => { acc[tag] = (acc[tag] || 0) + 1; return acc; }, {}),
        dirty: document.getElementById('config-dirty')?.textContent || '',
        saveDisabled: document.getElementById('config-save')?.disabled,
        sample: rows.slice(0, 6).map((row) => row.querySelector('.config-label')?.textContent + ' = ' + (row.querySelector('input, textarea')?.value ?? row.querySelector('.config-value')?.textContent) + ' [' + row.querySelector('.config-tag')?.textContent + ']'),
      };
    })()`);

    console.log(JSON.stringify({ report, consoleErrors }, null, 2));

    // Drive one real edit: change a field, then press 保存 and read the API back.
    const targetPath = process.argv[5] || 'server.gate.protect_portal';
    const edit = await evaluate(`(async () => {
      const rows = [...document.querySelectorAll('#config-body .config-field')];
      const row = rows.find((r) => r.querySelector('.config-label')?.textContent === ${JSON.stringify(targetPath)});
      if (!row) return { error: 'that row is not on the page' };
      const box = row.querySelector('input[type=checkbox]');
      const text = row.querySelector('input[type=text], input[type=number], textarea');
      if (box) {
        box.checked = !box.checked;
        box.dispatchEvent(new Event('change'));
      } else if (text) {
        text.value = String(text.value) + '1';
        text.dispatchEvent(new Event('change'));
      } else {
        return { error: 'that row has no editable control' };
      }
      const after = document.getElementById('config-dirty')?.textContent;
      const disabled = document.getElementById('config-save')?.disabled;
      document.getElementById('config-save').click();
      await new Promise((r) => setTimeout(r, 1200));
      return {
        field: ${JSON.stringify(targetPath)},
        dirtyAfterEdit: after,
        saveEnabledAfterEdit: !disabled,
        status: document.getElementById('config-save-status')?.textContent,
        dirtyAfterSave: document.getElementById('config-dirty')?.textContent,
      };
    })()`);

    console.log(JSON.stringify({ edit }, null, 2));

    await evaluate(`(() => {
      const section = document.getElementById('config-section');
      if (section) section.scrollIntoView({ block: 'start' });
      return true;
    })()`);
    await sleep(400);

    await call('Page.captureScreenshot', { format: 'png' }).then((shot) => {
      const data = shot.result && shot.result.data;
      if (data) {
        fs.writeFileSync(process.argv[4] || 'tmp/admin-page.png', Buffer.from(data, 'base64'));
      }
    });

    ws.socket.end();
  } finally {
    edge.kill();
  }
}

main().catch((error) => {
  console.error('FAILED:', error.message);
  process.exitCode = 1;
});
