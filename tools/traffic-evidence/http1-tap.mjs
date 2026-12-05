// Evidence parser only. HTTP/1 response heads, body completion, and truncation
// are separate observations; a response head does not mean its body completed.
export function makeHttpTap(direction, conn, emit) {
  let buffer = Buffer.alloc(0), state = 'head', current, remaining = 0, index = 0;
  const report = (kind, extra = {}) => emit({ dir: direction, conn, kind, ...extra });
  function complete() {
    report('body_end', { message_id: current.message_id,
      start_line: current.start_line, body_bytes: current.body_bytes });
    current = undefined;
    state = 'head';
  }
  function fail(detail) { report('http_parse_error', { detail }); state = 'invalid'; }
  function tap(chunk) {
    buffer = Buffer.concat([buffer, chunk]);
    for (;;) {
      if (state === 'invalid' || state === 'upgrade') return;
      if (state === 'head') {
        const end = buffer.indexOf('\r\n\r\n');
        if (end < 0) return;
        const lines = buffer.subarray(0, end).toString('latin1').split('\r\n');
        buffer = buffer.subarray(end + 4);
        const first = lines.shift(), headers = {};
        for (const line of lines) {
          const colon = line.indexOf(':');
          if (colon <= 0) { fail('malformed header'); return; }
          const key = line.slice(0, colon).toLowerCase();
          headers[key] = headers[key] === undefined ? line.slice(colon + 1).trim()
            : headers[key] + ', ' + line.slice(colon + 1).trim();
        }
        const response = direction === 'S>C';
        const match = response ? /^HTTP\/1\.[01] ([0-9]{3})(?: |$)/.exec(first)
          : /^([A-Z]+) ([^ ]+) HTTP\/1\.[01]$/.exec(first);
        if (!match) { fail('malformed start line'); return; }
        current = { message_id: ++index, start_line: first, headers, body_bytes: 0 };
        if (response) current.status = Number(match[1]);
        else { current.method = match[1]; current.path = match[2]; }
        report(response && current.status < 200 && current.status !== 101
          ? 'informational' : response ? 'response' : 'request', current);
        if (response && current.status === 101) { state = 'upgrade'; return; }
        if (response && (current.status < 200 || [204, 304].includes(current.status))) {
          complete(); continue;
        }
        const transfer = headers['transfer-encoding'];
        if (transfer && headers['content-length'] !== undefined) {
          fail('ambiguous transfer-encoding/content-length'); return;
        }
        if (transfer) {
          if (transfer.toLowerCase() !== 'chunked') {
            fail('unsupported transfer encoding'); return;
          }
          state = 'chunk-size';
        } else if (headers['content-length'] !== undefined) {
          if (!/^[0-9]+$/.test(headers['content-length'])) {
            fail('invalid content length'); return;
          }
          remaining = Number(headers['content-length']);
          if (!Number.isSafeInteger(remaining)) { fail('unsafe content length'); return; }
          state = 'fixed';
        } else if (response) state = 'close-body';
        else { complete(); continue; }
      } else if (state === 'fixed' || state === 'chunk-data') {
        const n = Math.min(remaining, buffer.length);
        current.body_bytes += n; remaining -= n; buffer = buffer.subarray(n);
        if (remaining) return;
        if (state === 'fixed') complete();
        else state = 'chunk-crlf';
      } else if (state === 'chunk-size') {
        const end = buffer.indexOf('\r\n');
        if (end < 0) return;
        const size = buffer.subarray(0, end).toString('ascii').split(';', 1)[0];
        if (!/^[0-9a-fA-F]+$/.test(size)) { fail('invalid chunk size'); return; }
        remaining = Number.parseInt(size, 16);
        if (!Number.isSafeInteger(remaining)) { fail('unsafe chunk size'); return; }
        buffer = buffer.subarray(end + 2);
        state = remaining ? 'chunk-data' : 'trailers';
      } else if (state === 'chunk-crlf') {
        if (buffer.length < 2) return;
        if (!buffer.subarray(0, 2).equals(Buffer.from('\r\n'))) {
          fail('missing chunk terminator'); return;
        }
        buffer = buffer.subarray(2); state = 'chunk-size';
      } else if (state === 'trailers') {
        const end = buffer.indexOf('\r\n');
        if (end < 0) return;
        const line = buffer.subarray(0, end); buffer = buffer.subarray(end + 2);
        if (!line.length) complete();
        else if (line.indexOf(':') <= 0) { fail('malformed trailer'); return; }
      } else if (state === 'close-body') {
        current.body_bytes += buffer.length; buffer = Buffer.alloc(0); return;
      }
    }
  }
  tap.end = () => {
    if (state === 'close-body') complete();
    else if (state !== 'upgrade' && state !== 'invalid' &&
      (state !== 'head' || buffer.length)) fail('truncated HTTP message');
  };
  return tap;
}
