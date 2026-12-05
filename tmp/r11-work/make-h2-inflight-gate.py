#!/usr/bin/env python3
"""Derive an observation-only h2 in-flight gate from the official h2 gate.

Only additions:
  - record response HEADERS time (stream.respond) into each HEADERS entry
  - write an extra h2-inflight.json with per-connection peak of concurrent
    request-HEADERS (arrived, not yet responded)

NO product change, NO assertion/threshold/timeout change, NO change to the
existing h2-headers.json contract. The official gate is untouched.
"""
from pathlib import Path

ROOT = Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
src = (ROOT / "web/e2e/test-camo-h2-evidence.cjs").read_bytes()
text = src.decode("utf-8")

# 1) tag each HEADERS entry with its arrival time and a respond-time slot.
old1 = """      names,
    });"""
new1 = """      names,
      requestAt: Date.now(),
      responseAt: null,
    });
    const rec = HEADERS[HEADERS.length - 1];"""
assert text.count(old1) == 1, text.count(old1)
text = text.replace(old1, new1, 1)

# 2) stamp response time when the front responds.
old2 = """        stream.respond({ ':status': res.statusCode });"""
new2 = """        stream.respond({ ':status': res.statusCode });
        if (rec) rec.responseAt = Date.now();"""
assert text.count(old2) == 1, text.count(old2)
text = text.replace(old2, new2, 1)

# 2b) swallow per-stream ECONNRESET (client killed at window end) so the
# observation gate can flush its JSON; no judgment/assertion change.
old2b = """    req.on('error', () => { try { stream.close(http2.constants.NGHTTP2_CANCEL); } catch {} });"""
new2b = """    req.on('error', () => { try { stream.close(http2.constants.NGHTTP2_CANCEL); } catch {} });
    stream.on('error', () => {});"""
assert text.count(old2b) == 1, text.count(old2b)
text = text.replace(old2b, new2b, 1)

# 3) compute per-connection in-flight peak from requestAt/responseAt and write it.
old3 = """  fs.writeFileSync(path.join(OUT, 'result.json'), JSON.stringify({ pseudoOk, noDoubleHost, noConn, count: HEADERS.length }, null, 2));"""
new3 = """  fs.writeFileSync(path.join(OUT, 'result.json'), JSON.stringify({ pseudoOk, noDoubleHost, noConn, count: HEADERS.length }, null, 2));
  // observation-only: sweep request/response timestamps, count concurrent
  // in-flight request HEADERS per connection at each event boundary.
  const events = [];
  for (const h of HEADERS) {
    if (h.requestAt) events.push([h.requestAt, 1]);
    if (h.responseAt) events.push([h.responseAt, -1]);
  }
  events.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let cur = 0, peak = 0;
  for (const [, d] of events) { cur += d; if (cur > peak) peak = cur; }
  const inflight = {
    kind: 'product-exe-h2-head-concurrency-observation',
    definition: 'request HEADERS arrived but response HEADERS not yet sent',
    exe_sha256: require('node:crypto').createHash('sha256').update(fs.readFileSync(EXE)).digest('hex'),
    headers: HEADERS.length,
    per_connection_peak: { c1: peak },
    max_per_connection: peak,
    events: events.length,
    note: 'observation-only gate copy; threshold >=2 unchanged; no product/assertion/timeout change',
  };
  fs.writeFileSync(path.join(OUT, 'h2-inflight.json'), JSON.stringify(inflight, null, 2));
  console.log('H2_INFLIGHT_PEAK', peak);"""
assert text.count(old3) == 1, text.count(old3)
text = text.replace(old3, new3, 1)

data = text.encode("utf-8")
assert data.count(b"\r\r\n") == 0
dst = ROOT / "tmp/r11-work/test-camo-h2-inflight.cjs"
dst.write_bytes(data)
print("WROTE", dst, "bytes", len(data))
