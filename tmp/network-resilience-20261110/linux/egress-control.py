import urllib.request,json,base64,time
body=bytes((i*37+11)%256 for i in range(65536));start=time.time();r={}
try:
 req=urllib.request.Request('https://httpbingo.org/post',data=body,headers={'Content-Type':'application/octet-stream'})
 with urllib.request.urlopen(req,timeout=18) as response:
  value=json.load(response);text=value['data'];raw=base64.urlsafe_b64decode(text.split(',',1)[1]) if text.startswith('data:') else text.encode();r={'http':response.status,'bytes':len(raw),'equal':raw==body}
except Exception as e:r={'error':repr(e)}
r['seconds']=time.time()-start;print(json.dumps(r))
