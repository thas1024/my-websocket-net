"""Extract complete TCP payload observations; does not decode TLS or infer h2 headers."""
import pathlib,struct,json,collections,sys
r=pathlib.Path(sys.argv[1]);data=(r/'wsnet-active-buffer-20261111/upstream-loopback.pcap').read_bytes();assert data[:4]==b'\xd4\xc3\xb2\xa1';off=24;flows=collections.defaultdict(list); current={}; origins={}; ports={}
while off+16<=len(data):
 sec,usec,n,_=struct.unpack_from('<IIII',data,off);off+=16;p=data[off:off+n];off+=n
 if len(p)<54 or p[12:14]!=b'\x08\x00':continue
 ip=p[14:];ihl=(ip[0]&15)*4
 if ip[9]!=6:continue
 tcp=ip[ihl:int.from_bytes(ip[2:4],'big')]
 if len(tcp)<20:continue
 src,dst,seq=struct.unpack_from('!HHI',tcp);body=tcp[(tcp[12]>>4)*4:]
 if dst!=18443:continue
 identity=(src,bytes(ip[12:16]),bytes(ip[16:20]))
 if tcp[13]&2:
  key=f'{src}-{seq:08x}';current[identity]=key;origins[key]=(seq+1)&0xffffffff;ports[key]=src
 if body:
  if identity not in current:
   key=f'{src}-preexisting';current[identity]=key;origins[key]=seq;ports[key]=src
  key=current[identity];flows[key].append(((seq-origins[key])&0xffffffff,sec+usec/1e6,body))
out=r/'streams';out.mkdir();manifest=[]
for key,rows in flows.items():
 rows.sort(key=lambda x:x[0]);origin=0;buf=bytearray();segments=[];gaps=[]
 for seq,at,body in rows:
  pos=seq-origin
  if pos>len(buf):gaps.append({'from':len(buf),'to':pos});break
  cut=len(buf)-pos
  if cut<len(body):segments.append({'offset':len(buf),'length':len(body)-cut,'at':at});buf.extend(body[cut:])
 name=f'{key}.bin';(out/name).write_bytes(buf);manifest.append({'id':key,'port':ports[key],'syn_observed':not key.endswith('preexisting'),'file':name,'segments':segments,'gaps':gaps})
(out/'manifest.json').write_text(json.dumps(manifest,indent=2));print(json.dumps({'tcp_streams':len(manifest),'gaps':sum(bool(x['gaps']) for x in manifest)}))
