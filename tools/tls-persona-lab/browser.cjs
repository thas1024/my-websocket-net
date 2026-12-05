'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {chromium}=require('../../tmp/e2e-deps/node_modules/playwright-core');
const out=path.resolve(process.argv[2]),ready=JSON.parse(fs.readFileSync(path.join(out,'ready.json')));
const cert=new crypto.X509Certificate(fs.readFileSync(path.join(out,'leaf.pem')));
const pin=crypto.createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
(async()=>{
  const result={kind:'real-Edge-local-h2-origin-forwarding-the-Hub-public-site',
    certificateScope:'throwaway browser exact lab leaf SPKI; system trust unchanged',responses:[],websockets:[]};
  for(let sample=0;sample<3;sample++){
    fs.writeFileSync(path.join(out,'label.txt'),`edge-${sample}`);
    const browser=await chromium.launch({channel:'msedge',headless:true,args:[
      '--no-proxy-server','--disable-quic','--disable-background-networking','--no-first-run',
      '--host-resolver-rules=MAP lab.wsnet.invalid 127.0.0.1',`--ignore-certificate-errors-spki-list=${pin}`]});
    try{
      result.version=browser.version();
      const page=await browser.newPage(),cdp=await page.context().newCDPSession(page);
      await cdp.send('Network.enable');
      cdp.on('Network.responseReceived',({response:r})=>result.responses.push({
        sample,url:r.url,status:r.status,protocol:r.protocol}));
      await page.goto(ready.origin+'/',{waitUntil:'networkidle'});
      result.ua=await page.evaluate(()=>navigator.userAgent);
      fs.writeFileSync(path.join(out,'label.txt'),`edge-ws-${sample}`);
      result.websockets.push(await page.evaluate(origin=>new Promise((resolve,reject)=>{
        const ws=new WebSocket(origin.replace('https:','wss:')+'/ws-echo');ws.binaryType='arraybuffer';
        const payload=Uint8Array.from({length:8192},(_,i)=>(i*37+11)&255);
        const timer=setTimeout(()=>{ws.close();reject(Error('browser WSS timeout'));},5000);
        let equal=false;ws.onopen=()=>ws.send(payload);
        ws.onmessage=event=>{const b=new Uint8Array(event.data);equal=b.length===payload.length&&b.every((x,i)=>x===payload[i]);ws.close();};
        ws.onerror=()=>{clearTimeout(timer);reject(Error('browser WSS failed'));};
        ws.onclose=()=>{clearTimeout(timer);equal?resolve({passed:true,bytes:payload.length}):reject(Error('browser WSS bytes/close failed'));};
      }),ready.origin));
    }finally{await browser.close();}
  }
  result.passed=result.websockets.length===3&&result.websockets.every(r=>r.passed)&&result.responses.length>=3&&result.responses.every(r=>r.status===200&&r.protocol==='h2');
  fs.writeFileSync(path.join(out,'browser.json'),JSON.stringify(result,null,2));
  console.log(JSON.stringify(result));
  if(!result.passed)process.exitCode=1;
})().catch(e=>{console.error(e);process.exitCode=1;});
