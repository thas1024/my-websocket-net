import pathlib,shutil
r=pathlib.Path(__file__).parent
shutil.move(str(r/'browser-h2'),str(r/'browser-h2-attempt1'))
p=r/'browser-h2.cjs';s=p.read_text(encoding='utf-8');old="const r=await page.request.get('https://wsnet.thas.cc:8443/style.css');/* APIRequestContext headers excluded from browser comparison */assert.equal(r.status(),200);"
assert old in s
p.write_text(s.replace(old,"const status=await page.evaluate(async()=>{const r=await fetch('/style.css');await r.arrayBuffer();return r.status;});assert.equal(status,200);"),encoding='utf-8')
