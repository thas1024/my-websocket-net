'use strict';
// Loopback-only TLS terminator + transparent plaintext relay into Node's h2
// server. The tap observes the ORIGINAL client frames before HTTP translation.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net');
const tls=require('node:tls'),http=require('node:http'),https=require('node:https');
const http2=require('node:http2');
const out=path.resolve(process.argv[2]);
const emit=(name,row)=>fs.appendFileSync(path.join(out,name),JSON.stringify({at:Date.now()/1000,...row})+'\n');
const servers=[],sockets=new Set(), mapping=new Map();
let serial=0,cancelled=0;
function track(s){sockets.add(s);s.on('close',()=>sockets.delete(s));s.on('error',()=>{});return s;}
function listen(server){
  servers.push(server);
  return new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',()=>resolve(server.address().port));});
}
function label(){try{return fs.readFileSync(path.join(out,'label.txt'),'utf8').trim();}catch{return 'unlabelled';}}
function hello(b){
  if(b.length<4||b[0]!==1||b.length<4+b.readUIntBE(1,3))return null;
  const size=b.readUIntBE(1,3)+4;
  b=b.subarray(4,size);let p=34;p+=1+b[p];
  const cipherBytes=b.readUInt16BE(p);p+=2;
  const ciphers=[];for(let i=0;i<cipherBytes;i+=2)ciphers.push(b.readUInt16BE(p+i));
  p+=cipherBytes;p+=1+b[p];const end=p+2+b.readUInt16BE(p);p+=2;
  const extensions=[],groups=[],shares=[],alpn=[];
  while(p+4<=end){
    const type=b.readUInt16BE(p),n=b.readUInt16BE(p+2);p+=4;const v=b.subarray(p,p+n);p+=n;
    extensions.push(type);
    if(type===10)for(let i=2;i+1<v.length;i+=2)groups.push(v.readUInt16BE(i));
    if(type===51)for(let i=2;i+4<=v.length;){shares.push(v.readUInt16BE(i));i+=4+v.readUInt16BE(i+2);}
    if(type===16)for(let i=2;i<v.length;){const n=v[i];alpn.push(v.subarray(i+1,i+1+n).toString());i+=1+n;}
  }
  const grease=x=>(x&0x0f0f)===0x0a0a&&(x>>>8)===(x&255);
  return {handshake_bytes:size,ciphers,extensions,groups,key_share_groups:shares,alpn,
    grease_ciphers:ciphers.some(grease),grease_extensions:extensions.some(grease),pq_11ec:shares.includes(0x11ec)};
}
function recordTap(meta,direction){
  let buf=Buffer.alloc(0),hs=Buffer.alloc(0),seen=false;
  return data=>{
    buf=Buffer.concat([buf,data]);
    while(buf.length>=5){
      const n=buf.readUInt16BE(3);if(buf.length<n+5)return;
      const type=buf[0],body=buf.subarray(5,5+n);
      emit('tls-records.jsonl',{...meta,direction,type,bytes:n});
      if(direction==='C>S'&&type===22&&!seen){
        hs=Buffer.concat([hs,body]);const parsed=hello(hs);
        if(parsed){seen=true;emit('clienthello.jsonl',{...meta,...parsed});}
      }
      buf=buf.subarray(5+n);
    }
  };
}
function h2Tap(meta){
  let buf=Buffer.alloc(0),preface=false;
  return chunk=>{
    buf=Buffer.concat([buf,chunk]);
    if(!preface){
      if(buf.length<24)return;
      if(buf.subarray(0,24).toString()!=='PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')throw Error('bad h2 preface');
      buf=buf.subarray(24);preface=true;
    }
    while(buf.length>=9){
      const n=buf.readUIntBE(0,3);if(buf.length<n+9)return;
      const type=buf[3],flags=buf[4],stream=buf.readUInt32BE(5)&0x7fffffff,payload=buf.subarray(9,9+n);
      const row={...meta,type,flags,stream,length:n};
      if([1,4,5,6,8,9].includes(type))row.payload=payload.toString('base64');
      if(type===4&&!(flags&1)){
        row.settings=[];for(let i=0;i+6<=n;i+=6)row.settings.push([payload.readUInt16BE(i),payload.readUInt32BE(i+2)]);
      }
      if(type===8)row.increment=payload.readUInt32BE(0)&0x7fffffff;
      emit('h2-frames.jsonl',row);buf=buf.subarray(n+9);
    }
  };
}
function handler(req,res){
  const url=req.url.split('?')[0],method=req.method;
  emit('requests.jsonl',{url,method,version:req.httpVersion,headers:req.rawHeaders});
  if(url==='/echo'){
    let parts=[],size=0,first=null,last=null;req.on('data',b=>{
      const now=Date.now();if(first===null)first=now;last=now;
      size+=b.length;if(size>2*1024*1024){req.destroy();return;}parts.push(b);
    });
    req.on('end',()=>{
      const span=last-first;
      emit('uploads.jsonl',{bytes:size,chunks:parts.length,first_to_last_ms:span});
      res.writeHead(200,{'content-type':'application/octet-stream','x-lab-upload-span-ms':String(span)});
      res.end(Buffer.concat(parts));
    });return;
  }
  if(url==='/sse'){
    res.writeHead(200,{'content-type':'text/event-stream','cache-control':'no-cache'});
    res.write('data: first\n\n');
    const timer=setTimeout(()=>res.end('data: last\n\n'),1500);res.on('close',()=>clearTimeout(timer));return;
  }
  if(url==='/cancel'){
    res.writeHead(200,{'content-type':'application/octet-stream'});res.write('first\n');
    const timer=setInterval(()=>res.write('tick\n'),100);
    res.on('close',()=>{clearInterval(timer);cancelled++;emit('cancellations.jsonl',{cancelled});});return;
  }
  if(url==='/after-cancel'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({cancelled}));return;}
  // Same real Hub's public site, with no gate credentials or management calls.
  const proxy=http.request({host:'127.0.0.1',port:Number(process.env.LAB_HUB_PORT),path:req.url,method:req.method,headers:Object.fromEntries(Object.entries(req.headers).filter(([k])=>!k.startsWith(':')&&!['connection','transfer-encoding'].includes(k)))},up=>{
    res.writeHead(up.statusCode,Object.fromEntries(Object.entries(up.headers).filter(([k])=>!['connection','transfer-encoding','keep-alive','upgrade'].includes(k))));
    up.pipe(res);
  });
  req.pipe(proxy); req.on('aborted',()=>proxy.destroy());
  proxy.on('error',e=>{if(!res.headersSent)res.writeHead(502);res.end();emit('errors.jsonl',{error:String(e)});});
  res.on('close',()=>proxy.destroy());
}
(async()=>{
  fs.mkdirSync(out,{recursive:true});
  const h2=http2.createServer();h2.on('request',handler);h2.on('sessionError',e=>emit('errors.jsonl',{error:String(e)}));
  const h1=http.createServer(handler);
  const {wsServer}=require("C:\\Users\\Administrator\\Desktop\\workspace\\my-websocket-net\\tmp\\e2e-deps\\node_modules\\playwright-core\\lib\\utilsBundle.js");
  const wss=new wsServer({noServer:true,maxPayload:65536});
  h1.on('upgrade',(req,socket,head)=>{
    emit('ws-events.jsonl',{event:'upgrade',path:req.url,headers:req.rawHeaders});
    if(req.url==='/ws-bad-accept'){socket.end('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: wrong\r\n\r\n');return;}
    if(req.url==='/ws'){
      const up=track(net.connect(Number(process.env.LAB_HUB_PORT),'127.0.0.1',()=>{
        up.write(`${req.method} ${req.url} HTTP/1.1\r\n`+req.rawHeaders.reduce((s,v,i)=>s+(i%2?`${v}\r\n`:`${v}: `),'')+'\r\n');
        if(head.length)up.write(head);socket.pipe(up);up.pipe(socket);
      }));up.on('error',()=>socket.destroy());socket.on('error',()=>up.destroy());
      socket.on('close',()=>up.destroy());up.on('close',()=>socket.destroy());return;
    }
    if(req.url!=='/ws-echo'){socket.destroy();return;}
    wss.handleUpgrade(req,socket,head,ws=>{
      let bytes=0;ws.on('message',(data,binary)=>{bytes+=data.length;ws.send(data,{binary});});
      ws.on('close',()=>emit('ws-events.jsonl',{event:'closed',bytes}));
      ws.on('error',e=>emit('errors.jsonl',{error:String(e)}));
    });
  });
  const h2port=await listen(h2),h1port=await listen(h1);
  const secure=tls.createServer({key:fs.readFileSync(path.join(out,'leaf-key.pem')),
    cert:fs.readFileSync(path.join(out,'leaf.pem')),ALPNProtocols:['h2','http/1.1']},s=>{
    track(s);const meta=mapping.get(s.remotePort)||{conn:'unmapped',label:label()};
    emit('negotiated.jsonl',{...meta,alpn:s.alpnProtocol,version:s.getProtocol(),cipher:s.getCipher().name});
    const up=track(net.connect(s.alpnProtocol==='h2'?h2port:h1port,'127.0.0.1'));
    if(s.alpnProtocol==='h2')s.on('data',h2Tap(meta));
    s.pipe(up);up.pipe(s);s.on('close',()=>up.destroy());up.on('close',()=>s.destroy());
  });
  secure.on('tlsClientError',e=>emit('certificate-failures.jsonl',{label:label(),error:String(e)}));
  const securePort=await listen(secure);
  const tee=net.createServer(s=>{
    track(s);const meta={conn:'c'+(++serial),label:label()};
    const up=track(net.connect(securePort,'127.0.0.1',()=>mapping.set(up.localPort,meta)));
    s.on('data',recordTap(meta,'C>S'));up.on('data',recordTap(meta,'S>C'));
    s.pipe(up);up.pipe(s);s.on('close',()=>up.destroy());up.on('close',()=>s.destroy());
  });
  const port=await listen(tee);
  fs.writeFileSync(path.join(out,'ready.json'),JSON.stringify({port,origin:`https://localhost:${port}`}));
  console.log(JSON.stringify({ready:true,port}));
})().catch(e=>{console.error(e);process.exit(1);});
function close(){for(const s of sockets)s.destroy();for(const s of servers)s.close();setTimeout(()=>process.exit(0),50).unref();}
process.on('SIGINT',close);process.on('SIGTERM',close);
