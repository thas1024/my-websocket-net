const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const path = require('node:path');
const root = __dirname;
const agent = new http.Agent({keepAlive: true, maxSockets: 64});
const server = http2.createSecureServer({
  key: fs.readFileSync(path.join(root, 'h2-key.pem')),
  cert: fs.readFileSync(path.join(root, 'h2-cert.pem')),
  allowHTTP1: false,
});
server.on('sessionError', e => console.error(JSON.stringify({event:'session-error',code:e.code})));
server.on('request', async (req, res) => {
  let control = {};
  try { control = JSON.parse(fs.readFileSync(path.join(root, 'restriction.json'), 'utf8')); } catch {}
  if (req.method === 'POST' && control.hold_until > Date.now()/1000) {
    console.log(JSON.stringify({event:'fixture-hold',at:Date.now()/1000}));
    await new Promise(resolve => setTimeout(resolve, (control.hold_until-Date.now()/1000)*1000));
    if (req.destroyed || res.destroyed) return;
  }
  const headers = {};
  for (const [k, v] of Object.entries(req.headers))
    if (!k.startsWith(':') && !['connection','transfer-encoding','upgrade','keep-alive'].includes(k))
      headers[k] = v;
  headers.host = '127.0.0.1:28453';
  const upstream = http.request({
    host:'127.0.0.1', port:28453, path:req.url, method:req.method, headers, agent
  }, response => {
    const outgoing = {};
    for (const [k,v] of Object.entries(response.headers))
      if (!['connection','transfer-encoding','upgrade','keep-alive'].includes(k)) outgoing[k]=v;
    res.writeHead(response.statusCode, outgoing);
    response.pipe(res);
    console.log(JSON.stringify({at:Date.now()/1000,protocol:req.httpVersion,
      method:req.method,status:response.statusCode}));
  });
  upstream.on('error', e => {
    console.error(JSON.stringify({event:'upstream-error',code:e.code}));
    if (!res.headersSent) res.writeHead(502);
    res.end();
  });
  req.on('aborted', () => upstream.destroy());
  res.on('close', () => upstream.destroy());
  req.pipe(upstream);
});
server.listen(28454,'127.0.0.1',() => console.log('h2-front-ready'));
