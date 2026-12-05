'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {chromium}=require('../../tmp/e2e-deps/node_modules/playwright-core');
const out=path.resolve(process.argv[2]),ready=JSON.parse(fs.readFileSync(path.join(out,'ready.json')));
const cert=new crypto.X509Certificate(fs.readFileSync(path.join(out,'leaf.pem')));
const pin=crypto.createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
(async()=>{
  const result={kind:'real-Edge-local-h2-origin-forwarding-the-Hub-public-site',
    certificateScope:'throwaway browser exact lab leaf SPKI; system trust unchanged',responses:[]};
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
    }finally{await browser.close();}
  }
  result.passed=result.responses.length>=3&&result.responses.every(r=>r.status===200&&r.protocol==='h2');
  fs.writeFileSync(path.join(out,'browser.json'),JSON.stringify(result,null,2));
  console.log(JSON.stringify(result));
  if(!result.passed)process.exitCode=1;
})().catch(e=>{console.error(e);process.exitCode=1;});
