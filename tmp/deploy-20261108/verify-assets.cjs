const fs=require('node:fs'),path=require('node:path'),https=require('node:https'),crypto=require('node:crypto');
const out=__dirname,config='C:/Users/Administrator/wsnet/client.toml';
const text=fs.readFileSync(config,'utf8');
const relative=JSON.parse(text.match(/^\s*gate_file\s*=\s*("(?:[^"\\]|\\.)*")/m)[1]);
const gate=fs.readFileSync(path.resolve(path.dirname(config),relative),'utf8').trim();
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const files=[
  ['/portal/main.js','web/portal/main.js'],
  ['/portal/pkg-web/wsnet_web.js','web/portal/pkg-web/wsnet_web.js'],
  ['/portal/pkg-web/wsnet_web_bg.wasm','web/portal/pkg-web/wsnet_web_bg.wasm'],
  ['/download/wsnet-x86_64-pc-windows-gnu.exe','release/wsnet-0.2.0-x86_64-pc-windows-gnu.exe'],
  ['/download/tab-helper.zip','release/extension-disguise.zip']
];
(async()=>{
 const results=[];
 for(const [url,file] of files){
   const value=await new Promise((resolve,reject)=>{
     const req=https.get('https://wsnet.thas.cc:8443'+url,{
       headers:{Authorization:'Basic '+Buffer.from(':'+gate).toString('base64')}},
       res=>{let chunks=[];res.on('data',b=>chunks.push(b));res.on('end',()=>resolve({status:res.statusCode,body:Buffer.concat(chunks)}));});
     req.setTimeout(30000,()=>req.destroy(Error('timeout')));req.on('error',reject);
   });
   const expected=sha(fs.readFileSync(file)),actual=sha(value.body);
   results.push({url,status:value.status,bytes:value.body.length,expectedSha256:expected,actualSha256:actual,
     passed:value.status===200&&actual===expected});
 }
 fs.writeFileSync(path.join(out,'served-assets.json'),JSON.stringify(results,null,2));
 console.log(JSON.stringify(results));
 if(results.some(r=>!r.passed))process.exitCode=1;
})().catch(e=>{console.error(String(e));process.exitCode=1});
