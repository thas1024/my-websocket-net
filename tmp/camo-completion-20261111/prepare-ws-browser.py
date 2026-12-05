import pathlib
r=pathlib.Path.cwd();root=r/'tools/tls-persona-lab';s=(r/'tools/tls-lab/browser.cjs').read_text(encoding='utf-8').replace('responses:[]','responses:[],websockets:[]')
needle='      result.ua=await page.evaluate(()=>navigator.userAgent);'
addition=needle+'''
      fs.writeFileSync(path.join(out,'label.txt'),`edge-ws-${sample}`);
      result.websockets.push(await page.evaluate(origin=>new Promise((resolve,reject)=>{
        const ws=new WebSocket(origin.replace('https:','wss:')+'/ws-echo');ws.binaryType='arraybuffer';
        const payload=Uint8Array.from({length:8192},(_,i)=>(i*37+11)&255);
        const timer=setTimeout(()=>{ws.close();reject(Error('browser WSS timeout'));},5000);
        let equal=false;ws.onopen=()=>ws.send(payload);
        ws.onmessage=event=>{const b=new Uint8Array(event.data);equal=b.length===payload.length&&b.every((x,i)=>x===payload[i]);ws.close();};
        ws.onerror=()=>{clearTimeout(timer);reject(Error('browser WSS failed'));};
        ws.onclose=()=>{clearTimeout(timer);equal?resolve({passed:true,bytes:payload.length}):reject(Error('browser WSS bytes/close failed'));};
      }),ready.origin));'''
assert needle in s;s=s.replace(needle,addition).replace('result.passed=result.responses.length>=3','result.passed=result.websockets.length===3&&result.websockets.every(r=>r.passed)&&result.responses.length>=3');(root/'browser.cjs').write_text(s,encoding='utf-8')
p=root/'run.py';s=p.read_text(encoding='utf-8').replace('tools/tls-lab/browser.cjs','tools/tls-persona-lab/browser.cjs');p.write_text(s,encoding='utf-8')
