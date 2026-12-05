// Serves `web/admin/` straight from disk and answers the two endpoints the page
// calls, so a change to the page can be checked without relinking the binary that
// embeds it. The `client` document is the shape that matters here: `[decoy]` is a
// whole table behind one overlay key, which is the branch under test.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..', 'web', 'admin');
const PORT = Number(process.argv[2] || 18500);

const CLIENT_DOC = {
  client: {
    node_id: 'local-1',
    socks_listen: '127.0.0.1:1080',
    allow_from: [],
    allow_node_address: [],
    relay_forward: false,
    udp_enabled: false,
    udp_max_payload_bytes: 61440,
    udp_queue_ttl_ms: 1000,
    carrier: 'auto',
    socks_udp_advertise: null,
  },
  servers: [],
  router: { final: 'server' },
  services: [],
  forwards: [],
  acl: [],
  http_inbound: { listen: null, listen_tls: null, allow_from: [] },
  browser_exit: { http_ports: [80, 443], max_body_bytes: 8388608, ws: true },
  transport: {
    data_fallback: true,
    max_candidates: 4,
    resume_grace_secs: 30,
    flow_window_bytes: 262144,
    session_window_bytes: 8388608,
    user_agent: null,
    padding_max_bytes: 1024,
    page_load_prefix: true,
  },
  decoy: { enabled: false, allowed_origins: [], interval_min_secs: 2, interval_max_secs: 15, max_bytes_per_sec: 4096 },
  client_admin: { listen: '127.0.0.1:18445', allow_from: [], cookie_ttl_secs: 3600, has_key: true },
};

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};

function send(response, status, type, body) {
  response.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' });
  response.end(body);
}

const server = http.createServer((request, response) => {
  const url = new URL(request.url, `http://127.0.0.1:${PORT}`);
  if (url.pathname === '/api/state') {
    return send(
      response,
      200,
      'application/json',
      JSON.stringify({ requests: [], nodes: [], acl: [], enrollment: false, online: [] }),
    );
  }
  if (url.pathname === '/api/config') {
    return send(
      response,
      200,
      'application/json',
      JSON.stringify({
        kind: 'client',
        bootstrap: CLIENT_DOC,
        effective: CLIENT_DOC,
        overlay: {},
        overlay_path: 'client.overlay.json',
      }),
    );
  }
  if (url.pathname === '/api/config/update') {
    return send(response, 200, 'application/json', JSON.stringify({ saved: true }));
  }
  const name = url.pathname === '/' ? 'index.html' : url.pathname.replace(/^\//, '');
  const file = path.join(ROOT, name);
  if (!file.startsWith(ROOT) || !fs.existsSync(file)) {
    return send(response, 404, 'text/plain; charset=utf-8', 'not found\n');
  }
  return send(response, 200, TYPES[path.extname(file)] || 'application/octet-stream', fs.readFileSync(file));
});

server.listen(PORT, '127.0.0.1', () => console.log(`serving web/admin on http://127.0.0.1:${PORT}/`));
