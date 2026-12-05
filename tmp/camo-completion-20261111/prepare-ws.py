import pathlib
r=pathlib.Path.cwd();root=r/'tools/tls-persona-lab';p=root/'src/main.rs';s=p.read_text(encoding='utf-8').replace('mod profile;','mod profile;\nmod ws_probe;').replace('    fixtures: bool,','    fixtures: bool,\n    #[serde(default)]\n    http1: bool,').replace('.emulation(profile::observed_edge157())','.emulation(if config.http1 { profile::observed_edge157_ws() } else { profile::observed_edge157() })').replace('    if let Some(address) = &config.resolve {','    if config.http1 { builder = builder.http1_only(); }\n    if let Some(address) = &config.resolve {').replace('    Ok(json!({"candidate":"wreq=0.15.3 / wreq-util=0.1.0",','    if config.fixtures { checks.push(ws_probe::check(&config).await?); }\n    Ok(json!({"candidate":"wreq=0.15.3; no wreq-util",').replace('usage: wsnet-tls-lab','usage: wsnet-tls-persona-lab');p.write_text(s,encoding='utf-8')
p=root/'Cargo.toml';s=p.read_text(encoding='utf-8')+'tokio-tungstenite = { version = "=0.24.0", default-features = false, features = ["handshake"] }\n';p.write_text(s,encoding='utf-8')
s=(r/'tools/tls-lab/capture.cjs').read_text(encoding='utf-8');needle='  const h1=http.createServer(handler);'
replacement=needle+'''
  const {wsServer}=require('../../tmp/e2e-deps/node_modules/playwright-core/lib/utilsBundle.js');
  const wss=new wsServer({noServer:true,maxPayload:65536});
  h1.on('upgrade',(req,socket,head)=>{
    emit('ws-events.jsonl',{event:'upgrade',path:req.url,headers:req.rawHeaders});
    if(req.url==='/ws-bad-accept'){socket.end('HTTP/1.1 101 Switching Protocols\\r\\nConnection: Upgrade\\r\\nUpgrade: websocket\\r\\nSec-WebSocket-Accept: wrong\\r\\n\\r\\n');return;}
    if(req.url!=='/ws-echo'){socket.destroy();return;}
    wss.handleUpgrade(req,socket,head,ws=>{
      let bytes=0;ws.on('message',(data,binary)=>{bytes+=data.length;ws.send(data,{binary});});
      ws.on('close',()=>emit('ws-events.jsonl',{event:'closed',bytes}));
      ws.on('error',e=>emit('errors.jsonl',{error:String(e)}));
    });
  });'''
assert needle in s;s=s.replace(needle,replacement);(root/'capture.cjs').write_text(s,encoding='utf-8')
p=root/'run.py';s=p.read_text(encoding='utf-8').replace('tools/tls-lab/capture.cjs','tools/tls-persona-lab/capture.cjs');p.write_text(s,encoding='utf-8')
