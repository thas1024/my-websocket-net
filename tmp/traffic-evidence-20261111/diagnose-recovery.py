import pathlib,json,base64,sys,collections
r=pathlib.Path('tmp/traffic-evidence-20261111/h2-recovery-bounded');sys.path.insert(0,'tmp/tls-lab-20261109/python-deps');from hpack import Decoder
dec={};blocks={};rows=[]
for line in (r/'h2-frames.jsonl').read_text().splitlines():
 f=json.loads(line);key=(f['conn'],f['direction'],f['stream']);t=f['type'];p=base64.b64decode(f.get('payload',''))
 if t in (1,9):
  if t==1:
   pad=p[0] if f['flags']&8 else 0;start=(1 if f['flags']&8 else 0)+(5 if f['flags']&32 else 0);blocks[key]=bytearray(p[start:len(p)-pad if pad else None])
  else:blocks[key].extend(p)
  if f['flags']&4:
   h=dict(dec.setdefault(key[:2],Decoder(max_header_list_size=1024*1024)).decode(bytes(blocks.pop(key))));rows.append({'at':f['at'],'conn':f['conn'],'dir':f['direction'],'stream':f['stream'],'headers':{n:v.split('?')[0] for n,v in h.items() if n in (':method',':path',':status','content-length')}})
 elif t in (3,7):rows.append({'at':f['at'],'conn':f['conn'],'dir':f['direction'],'stream':f['stream'],'kind':'RST' if t==3 else 'GOAWAY','code':int.from_bytes(p[:4] if t==3 else p[4:8],'big')})
 elif t==0 and f['direction']=='C>S':rows.append({'at':f['at'],'conn':f['conn'],'dir':f['direction'],'stream':f['stream'],'data':f['length'],'end':bool(f['flags']&1)})
(r/'diagnostic-frames.json').write_text(json.dumps(rows,indent=2));print(json.dumps(rows[-20:]))
