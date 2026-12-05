// Optional evidence exporter for the camo regression gate.
//
// Only active when CAMO_EXPORT_DIR is set. It turns the gate's in-memory TLS
// interception into the same log format tmp/mitm/proxy.mjs produces, so one
// capture directory can be judged by tmp/mitm/verdict.py with exactly the same
// rules as the real-browser baseline. Nothing here changes the gate's assertions.
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const hex16 = (v) => '0x' + v.toString(16).padStart(4, '0');
const isGrease = (v) => (v & 0x0f) === 0x0a && ((v >> 8) & 0x0f) === 0x0a;

// Minimal ClientHello reader: enough for the passive-observer metrics
// (size, extension set/order, cipher suites, groups, key shares, GREASE/PQ).
function parseClientHello(body) {
  try {
    let p = 0;
    const legacyVersion = body.readUInt16BE(p); p += 2;
    const random = body.subarray(p, p + 32).toString('hex'); p += 32;
    const sidLen = body[p]; p += 1 + sidLen;
    const csLen = body.readUInt16BE(p); p += 2;
    const ciphers = [];
    for (let q = 0; q + 1 < csLen; q += 2) ciphers.push(hex16(body.readUInt16BE(p + q)));
    p += csLen;
    const compLen = body[p]; p += 1 + compLen;
    if (p + 2 > body.length) {
      return { legacy_version: hex16(legacyVersion), ciphers, extensions: [], groups: [] };
    }
    const extLen = body.readUInt16BE(p); p += 2;
    const end = Math.min(p + extLen, body.length);
    const extensions = [];
    let groups = [], sigalgs = [], supportedVersions = [], keyShareGroups = [];
    let sni = null, alpn = [];
    while (p + 4 <= end) {
      const type = body.readUInt16BE(p);
      const len = body.readUInt16BE(p + 2);
      p += 4;
      const data = body.subarray(p, p + len);
      p += len;
      extensions.push(type);
      if (type === 0 && data.length > 5) {
        try { sni = data.subarray(5, 5 + data.readUInt16BE(3)).toString('latin1'); } catch (_) { /* malformed */ }
      } else if (type === 10) {
        for (let q = 2; q + 1 < data.length; q += 2) groups.push(hex16(data.readUInt16BE(q)));
      } else if (type === 13) {
        for (let q = 2; q + 1 < data.length; q += 2) sigalgs.push(hex16(data.readUInt16BE(q)));
      } else if (type === 16) {
        let q = 2;
        while (q + 1 <= data.length) {
          const l = data[q];
          alpn.push(data.subarray(q + 1, q + 1 + l).toString('latin1'));
          q += 1 + l;
        }
      } else if (type === 43) {
        for (let q = 1; q + 1 < data.length; q += 2) supportedVersions.push(hex16(data.readUInt16BE(q)));
      } else if (type === 51) {
        let q = 2;
        while (q + 4 <= data.length) {
          keyShareGroups.push(hex16(data.readUInt16BE(q)));
          const l = data.readUInt16BE(q + 2);
          q += 4 + l;
        }
      }
    }
    const ja3 = [legacyVersion, ciphers.join('-'), extensions.join('-'), groups.join('-'), ''].join(',');
    return {
      legacy_version: hex16(legacyVersion), sni, alpn, ciphers, extensions, groups,
      sigalgs, supported_versions: supportedVersions, key_share_groups: keyShareGroups,
      random_hex: random, cipher_count: ciphers.length, extension_count: extensions.length,
      ja3, ja3_md5: crypto.createHash('md5').update(ja3).digest('hex'),
    };
  } catch (error) {
    return { parse_error: String(error), ciphers: [], extensions: [], groups: [] };
  }
}

function typeName(byte) {
  if (byte === 22) return 'handshake';
  if (byte === 23) return 'application_data';
  if (byte === 21) return 'alert';
  if (byte === 20) return 'change_cipher_spec';
  return 'other';
}

module.exports = function createExporter(dir) {
  const out = path.resolve(dir);
  fs.mkdirSync(out, { recursive: true });
  const files = {};
  for (const name of ['wire.log', 'http.log', 'clienthello.jsonl']) {
    files[name] = fs.createWriteStream(path.join(out, name), { flags: 'w' });
  }
  const t0 = Date.now();
  let seq = 0;
  const ids = [];
  const states = new Map();
  const responseState = new Map();
  const emit = (name, obj) => files[name].write(JSON.stringify({ t_ms: obj.t_ms ?? (Date.now() - t0), ...obj }) + '\n');

  // One TCP connection through the tee. The tee sees the *wire* bytes, so the
  // TLS record sizes and the real ClientHello are observable without touching
  // the TLS server's own socket handling.
  function newConnection() {
    const conn = 'c' + (++seq);
    ids.push(conn);
    states.set(conn, { C: { buf: Buffer.alloc(0), hello: false }, S: { buf: Buffer.alloc(0), hello: true } });
    emit('wire.log', { t_ms: Date.now() - t0, conn, kind: 'open', peer: '127.0.0.1' });
    return conn;
  }

  function walkRecords(conn, dir, chunk, state) {
    state.buf = state.buf.length ? Buffer.concat([state.buf, chunk]) : Buffer.from(chunk);
    for (;;) {
      if (state.buf.length < 5) return;
      const len = state.buf.readUInt16BE(3);
      if (state.buf.length < 5 + len) return;
      const type = state.buf[0];
      const rec = state.buf.subarray(0, 5 + len);
      emit('wire.log', {
        t_ms: Date.now() - t0, dir, conn, kind: 'tls_record',
        type: typeName(type), record_bytes: len, total_bytes: 5 + len,
      });
      if (dir === 'C>S' && type === 22 && !state.hello && rec.length > 10 && rec[5] === 1) {
        state.hello = true;
        // TLSPlaintext(5) + Handshake header(4) + ClientHello body.
        emit('clienthello.jsonl', {
          t_ms: Date.now() - t0, conn, kind: 'client_hello',
          ...parseClientHello(rec.subarray(9)),
        });
      }
      state.buf = state.buf.subarray(5 + len);
    }
  }

  function wire(conn, dir, chunk) {
    const st = states.get(conn);
    if (!st) return;
    walkRecords(conn, dir, chunk, dir === 'C>S' ? st.C : st.S);
  }

  // The decrypted HTTP stream is correlated with the tee connection by arrival
  // order; a TLS server connection is created exactly once per tee connection.
  function bindHttp(upstream) {
    const conn = ids.shift() || 'c' + seq;
    responseState.set(conn, { buf: Buffer.alloc(0) });
    upstream.on('data', (chunk) => {
      const st = responseState.get(conn);
      if (!st) return;
      st.buf = st.buf.length ? Buffer.concat([st.buf, chunk]) : Buffer.from(chunk);
      for (;;) {
        const end = st.buf.indexOf('\r\n\r\n');
        if (end < 0) return;
        const text = st.buf.subarray(0, end).toString('latin1');
        const lines = text.split('\r\n');
        const headers = {};
        for (const line of lines.slice(1)) {
          const at = line.indexOf(':');
          if (at > 0) headers[line.slice(0, at).toLowerCase()] = line.slice(at + 1).trim();
        }
        const parts = lines[0].split(' ');
        emit('http.log', {
          t_ms: Date.now() - t0, dir: 'S>C', conn, kind: 'response',
          start_line: lines[0], status: Number(parts[1]) || 0, headers, body_bytes: 0,
        });
        st.buf = st.buf.subarray(end + 4);
      }
    });
    return conn;
  }

  function request(conn, req) {
    const headers = {};
    for (const [k, v] of req.headers) headers[k] = v;
    emit('http.log', {
      t_ms: req.t - t0, dir: 'C>S', conn, kind: 'request',
      start_line: `${req.method} ${req.target} HTTP/1.1`,
      method: req.method, path: req.target, headers, body_bytes: 0,
    });
  }

  function finish() {
    for (const stream of Object.values(files)) stream.end();
  }

  return { newConnection, wire, bindHttp, request, finish, dir: out };
};
