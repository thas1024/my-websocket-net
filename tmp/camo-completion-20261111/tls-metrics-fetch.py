import pathlib,struct,json,collections,socket,hashlib
r=pathlib.Path(__file__).parent/'direct-fetch-local';data=(r/'wsnet-fetch-native-20261111/actual-front.pcap').read_bytes();assert data[:4]==b'\xd4\xc3\xb2\xa1';off=24;flows=collections.defaultdict(list);origin={};syns=[];unsupported=0
while off+16<=len(data):
 sec,usec,n,_=struct.unpack_from('<IIII',data,off);off+=16;p=data[off:off+n];off+=n
 if len(p)<54:continue
 typ=p[12:14];ip=p[14:]
 if typ==b'\x08\x00':
  if ip[9]!=6:continue
  ihl=(ip[0]&15)*4;total=int.from_bytes(ip[2:4],'big');srcip=ip[12:16];dstip=ip[16:20]
 elif typ==b'\x86\xdd':
  if ip[6]!=6:unsupported+=1;continue
  ihl=40;total=40+int.from_bytes(ip[4:6],'big');srcip=ip[8:24];dstip=ip[24:40]
 else:unsupported+=1;continue
 tcp=ip[ihl:total]
 if len(tcp)<20:continue
 src,dst,seq=struct.unpack_from('!HHI',tcp);header=(tcp[12]>>4)*4;payload=tcp[header:]
 if 8443 not in (src,dst):continue
 direction='down' if src==8443 else 'up';key=(srcip,dstip,src,dst);at=sec+usec/1e6
 if tcp[13]&2:
  origin[key]=(seq+1)&0xffffffff
  if direction=='up':syns.append(at)
 if payload:
  origin.setdefault(key,seq);flows[(key,direction)].append(((seq-origin[key])&0xffffffff,at,payload))
v=json.loads((r/'business-curl-v2.json').read_text());start=v['started'];end=v['ended'];rows=[]
for (key,direction),segments in flows.items():
 segments.sort(key=lambda x:x[0]);buf=bytearray();marks=[];gaps=[]
 for pos,at,payload in segments:
  if pos>len(buf):gaps.append([len(buf),pos]);break
  cut=len(buf)-pos
  if cut<len(payload):marks.append((len(buf),at));buf.extend(payload[cut:])
 cursor=0;records=[];error=None
 while cursor+5<=len(buf):
  typ=buf[cursor];length=int.from_bytes(buf[cursor+3:cursor+5],'big')
  if typ not in (20,21,22,23) or buf[cursor+1]!=3:error='not-at-TLS-record-boundary';break
  if cursor+5+length>len(buf):break
  at=next((t for pos,t in reversed(marks) if pos<=cursor),None)
  if typ==23 and start<=at<=end:records.append(length)
  cursor+=5+length
 rows.append({'flow':hashlib.sha256(repr(key).encode()).hexdigest()[:12],'direction':direction,'records':records,'gaps':gaps,'error':error,'trailing_bytes':len(buf)-cursor})
valid=[x for x in rows if not x['gaps'] and not x['error']];down=[n for x in valid if x['direction']=='down' for n in x['records']];big=[n for n in down if n>5000];result={'kind':'passive-TLS-record-sizes-not-plaintext','window':[start,end],'flows':rows,'unsupported_packets':unsupported,'down_records':len(down),'big_down_records':len(big),'big_down_total':sum(big),'max_down':max(down,default=0),'TCP_opens_in_window':len(set(t for t in syns if start<=t<=end)),'limits':['record sizes are encrypted TLS payload lengths; not POST/body entropy','TCP opens are not authenticated session reconnects; fewer than 5 natural samples cannot judge reconnect periodicity','flows starting mid-record or with gaps excluded explicitly']};(r/'tls-metrics.json').write_text(json.dumps(result,indent=2));print(json.dumps({k:v for k,v in result.items() if k!='flows'}))
