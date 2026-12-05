'use strict';
// Read-only evidence annotation. It never changes verdict thresholds or inputs.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const load = file => fs.readFileSync(file, 'utf8').trim().split(/\r?\n/).filter(Boolean)
  .map((line, index) => ({ ...JSON.parse(line), sourceLine: index + 1 }));
const median = values => {
  const sorted = [...values].sort((a, b) => a - b), i = Math.floor(sorted.length / 2);
  return sorted.length ? (sorted.length % 2 ? sorted[i] : (sorted[i - 1] + sorted[i]) / 2) : null;
};
function role(request) {
  if (request.method === 'POST' && request.path === '/api/events') return 'uplink POST';
  if (request.method === 'GET' && request.path === '/api/stream') return 'downlink SSE';
  if (request.headers?.upgrade?.toLowerCase() === 'websocket') return 'WebSocket';
  if (request.method === 'GET' && ['/', '/style.css', '/app.js', '/favicon.ico'].includes(request.path)) return 'site shell/assets';
  return 'other HTTP';
}
function gaps(rows) {
  const ordered = [...rows].sort((a, b) => a.t_ms - b.t_ms);
  const pairs = ordered.slice(1).map((row, index) => {
    const previous = ordered[index];
    return {
      gapMs: row.t_ms - previous.t_ms,
      from: { t_ms: previous.t_ms, dir: previous.dir, line: previous.sourceLine, type: previous.type },
      to: { t_ms: row.t_ms, dir: row.dir, line: row.sourceLine, type: row.type },
    };
  }).sort((a, b) => b.gapMs - a.gapMs);
  return { records: ordered.length, maxGapMs: pairs[0]?.gapMs ?? null, largestGaps: pairs.slice(0, 5) };
}
const [output, ...directories] = process.argv.slice(2);
if (!output || !directories.length) throw Error('usage: node script <new-output-directory> <capture-directory> ...');
fs.mkdirSync(output);
const result = {
  kind: 'same-executor-read-only-connection-direction-annotation',
  tool: { path: __filename, sha256: hash(fs.readFileSync(__filename)) },
  limitations: [
    'Original verdict and thresholds are unchanged. Captures are evaluated separately.',
    'Roles follow HTTP requests on the same connection id, not encrypted payload guesses.',
    'No leading/trailing censored silence is counted as an observed gap.',
    'Direction-specific gaps cannot replace the original bidirectional TLS median.',
    'A connection with several HTTP roles is explicitly mixed.',
    'Historical source identities are not promoted to current product evidence.',
  ],
  captures: [],
};
for (const directory of directories) {
  const wireFile = path.join(directory, 'wire.log'), httpFile = path.join(directory, 'http.log');
  const wire = load(wireFile), http = load(httpFile);
  const ids = [...new Set(wire.filter(row => row.conn).map(row => row.conn))].sort();
  const connections = ids.map(conn => {
    const requests = http.filter(row => row.kind === 'request' && row.conn === conn);
    const roles = [...new Set(requests.map(role))];
    const records = wire.filter(row => row.conn === conn && row.kind === 'tls_record');
    return {
      conn, roles, mixed: roles.length > 1,
      roleEvidence: requests.map(row => ({ httpLine: row.sourceLine, method: row.method, path: row.path, role: role(row) })),
      bothDirections: gaps(records),
      clientToServer: gaps(records.filter(row => row.dir === 'C>S')),
      serverToClient: gaps(records.filter(row => row.dir === 'S>C')),
    };
  });
  const existingVerdict = path.join(directory, 'verdict.json');
  let verdictComparison = null;
  if (fs.existsSync(existingVerdict)) {
    const verdict = JSON.parse(fs.readFileSync(existingVerdict, 'utf8'));
    verdictComparison = { sha256: hash(fs.readFileSync(existingVerdict)), topLevelKeys: Object.keys(verdict) };
  }
  result.captures.push({
    directory: path.resolve(directory),
    inputs: [wireFile, httpFile].map(file => ({ file: path.resolve(file), sha256: hash(fs.readFileSync(file)) })),
    originalBidirectionalMedianMs: median(connections.map(row => row.bothDirections.maxGapMs).filter(value => value !== null)),
    verdictComparison, connections,
  });
}
fs.writeFileSync(path.join(output, 'result.json'), JSON.stringify(result, null, 2) + '\n');
let text = '# Connection / direction evidence annotation\n\n' + result.limitations.map(x => '- ' + x).join('\n') + '\n\n';
for (const capture of result.captures) {
  text += `## ${capture.directory}\n\nOriginal bidirectional median: ${capture.originalBidirectionalMedianMs} ms.\n\n`;
  text += '| Connection | HTTP roles | Both max gap (ms) | C>S max gap (ms) | S>C max gap (ms) |\n|---|---|---:|---:|---:|\n';
  for (const row of capture.connections) text += `| ${row.conn} | ${row.roles.join(' + ') || 'unmapped'} | ${row.bothDirections.maxGapMs ?? 'insufficient records'} | ${row.clientToServer.maxGapMs ?? 'insufficient records'} | ${row.serverToClient.maxGapMs ?? 'insufficient records'} |\n`;
  text += '\n';
}
fs.writeFileSync(path.join(output, 'report.md'), text);
console.log(JSON.stringify(result.captures.map(row => ({ directory: row.directory, connections: row.connections.length, medianMs: row.originalBidirectionalMedianMs }))));
