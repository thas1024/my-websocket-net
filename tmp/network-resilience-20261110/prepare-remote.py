from pathlib import Path
p=Path('tmp/network-resilience-20261110/remote-live.py');s=p.read_text(encoding='utf-8-sig').replace('shutil,os','shutil,os,threading');s=s.replace("result={'stamp':stamp}","result={'stamp':stamp}; samples=[]; stop=threading.Event()")
s=s.replace(" result['initial']=value",''' result['initial']=value
 def sampling():
  while not stop.is_set():
   try: samples.append({'at':time.time(),'value':status()})
   except Exception as e: samples.append({'at':time.time(),'error':repr(e)})
   stop.wait(.5)
 thread=threading.Thread(target=sampling);thread.start()''')
s=s.replace(" result['passed']=True"," result['bad_samples']=sum(not any(h['state']=='ready' for h in x.get('value',{}).get('hubs',[])) for x in samples);assert result['bad_samples']==0,'non-ready sample during remote window';result['passed']=True")
s=s.replace("finally:(root/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)","finally:\n stop.set()\n if 'thread' in globals():thread.join(6)\n (root/'samples.json').write_text(json.dumps(samples,indent=2));(root/'result.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)")
p.write_text(s,encoding='utf-8')
