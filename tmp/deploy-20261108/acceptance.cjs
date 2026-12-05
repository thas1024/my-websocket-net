const fs=require('node:fs'),path=require('node:path'),{spawn,execFileSync}=require('node:child_process');
const out=__dirname,exe='C:/Users/Administrator/wsnet/wsnet.exe';
const python='C:/Users/Administrator/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const phases=[], results={phases};
const save=()=>fs.writeFileSync(path.join(out,'phases.json'),JSON.stringify(phases,null,2));
const now=()=>Date.now()/1000;
function run(cmd,args,file) {
  return new Promise((resolve,reject)=>{
    const fd=fs.openSync(path.join(out,file),'wx');
    const child=spawn(cmd,args,{windowsHide:true,stdio:['ignore',fd,fd]});
    child.on('error',reject);
    child.on('exit',code=>{fs.closeSync(fd);resolve(code)});
  });
}
function status(){
  return JSON.parse(execFileSync(exe,['status','--json'],{windowsHide:true,timeout:10000,encoding:'utf8'}));
}
(async()=>{
  let phase={name:'browser-baseline',start:now(),end:0}; phases.push(phase);
  results.browserExit=await run(process.execPath,[path.join(out,'browser-baseline.cjs')],'browser.log');
  phase.end=now(); save();
  if(results.browserExit!==0) throw Error('browser baseline failed');
  phase={name:'client-startup',start:now(),end:0};phases.push(phase);
  const stdout=fs.openSync(path.join(out,'client.stdout.log'),'wx');
  const stderr=fs.openSync(path.join(out,'client.stderr.log'),'wx');
  const client=spawn(exe,['run','--config','C:/Users/Administrator/wsnet/client.toml'],{
    cwd:'C:/Users/Administrator/wsnet',windowsHide:true,detached:true,
    stdio:['ignore',stdout,stderr],env:{...process.env,RUST_LOG:'info'}});
  client.on('error',e=>{console.error(e);process.exitCode=1});
  results.clientPid=client.pid;client.unref();fs.closeSync(stdout);fs.closeSync(stderr);
  fs.writeFileSync(path.join(out,'client.pid'),String(client.pid));
  let ready=false;
  for(let i=0;i<40;i++){
    await sleep(1000);
    try {results.initialStatus=status();ready=results.initialStatus.hubs.some(h=>h.state==='ready');}catch{}
    if(ready)break;
  }
  phase.end=now();save();
  if(!ready)throw Error('client not Ready in 40s');
  phase={name:'client-idle',start:now(),end:0};phases.push(phase);
  console.log('READY; recording actual deployed idle for 120s',JSON.stringify(results.initialStatus));
  await sleep(120000);
  results.afterIdle=status();phase.end=now();save();
  phase={name:'client-active',start:now(),end:0};phases.push(phase);
  results.businessExit=await run(python,[path.join(out,'business.py')],'business.log');
  phase.end=now();save();
  await sleep(3000);
  results.finalStatus=status();
  results.passed=results.businessExit===0 && results.finalStatus.hubs.some(h=>h.state==='ready')
    && results.finalStatus.counters.streams_open===0;
  if(!results.passed)process.exitCode=1;
})().catch(e=>{results.error=String(e);process.exitCode=1;})
.finally(()=>{results.ended=now();fs.writeFileSync(path.join(out,'acceptance.json'),JSON.stringify(results,null,2));
  console.log(JSON.stringify(results));});
