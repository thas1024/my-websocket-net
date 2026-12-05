import pathlib,json,struct,collections,bisect,hashlib,re
root=pathlib.Path(__file__).parent;cap=root/'wsnet-portal-20261110-after/upstream-loopback.pcap';data=cap.read_bytes();assert data[:4]==b'\xd4\xc3\xb2\xa1';off=24;flows=collections.defaultdict(list)
while off+16<=len(data):
 sec,usec,size,_=struct.unpack_from('<IIII',data,off);off+=16;p=data[off:off+size];off+=size
 if len(p)<54 or p[12:14]!=b'\x08\x00':continue
 ip=p[14:];ihl=(ip[0]&15)*4
 if ip[9]!=6:continue
 tcp=ip[ihl:int.from_bytes(ip[2:4],'big')]
 if len(tcp)<20:continue
 src,dst,seq=struct.unpack_from('!HHI',tcp);header=(tcp[12]>>4)*4;body=tcp[header:]
 if not body or 18443 not in (src,dst):continue
 port=src if dst==18443 else dst;flows[(port,'up' if dst==18443 else 'down')].append((seq,body,sec+usec/1e6))
def assemble(rows):
 rows=sorted(rows,key=lambda r:r[0]);origin=rows[0][0];buf=bytearray();marks=[];gaps=[]
 for seq,payload,at in rows:
  pos=seq-origin
  if pos>len(buf):gaps.append((len(buf),pos));break
  cut=len(buf)-pos
  if cut<len(payload):marks.append((len(buf),at));buf.extend(payload[cut:])
 return bytes(buf),marks,gaps
def at(marks,pos):return marks[max(0,bisect.bisect_right([m[0] for m in marks],pos)-1)][1]
result=json.loads((root/'result.json').read_text());start=result['profiles']['live']['start']/1000;end=result['profiles']['live']['end']/1000;out={'window':[start,end],'ws':[],'peers':[]}
for (port,direction),rows in flows.items():
 if direction!='up':continue
 body,marks,gaps=assemble(rows)
 for match in re.finditer(rb'GET /api/peers HTTP/1\.1\r\n(.*?)\r\n\r\n',body,re.S):
  auth=re.search(rb'(?im)^authorization: ([^\r\n]+)',match[1]);out['peers'].append({'at':at(marks,match.start()),'auth_sha256':hashlib.sha256(auth[1]).hexdigest() if auth else None})
 if not body.startswith(b'GET /ws'):continue
 item={'port':port,'directions':{}}
 for leg in ('up','down'):
  payload,m,g=assemble(flows[(port,leg)]);cursor=payload.find(b'\r\n\r\n')+4;frames=[];error=None
  while cursor+2<=len(payload):
   base=cursor;a,b=payload[cursor:cursor+2];cursor+=2;n=b&127
   if n==126:
    if cursor+2>len(payload):break
    n=int.from_bytes(payload[cursor:cursor+2],'big');cursor+=2
   elif n==127:
    if cursor+8>len(payload):break
    n=int.from_bytes(payload[cursor:cursor+8],'big');cursor+=8
   if b&128:cursor+=4
   if cursor+n>len(payload):error='truncated-frame';break
   stamp=at(m,base);frames.append({'at':stamp,'opcode':a&15,'bytes':n});cursor+=n
  item['directions'][leg]={'total_frames':len(frames),'window_frames':[f for f in frames if start<=f['at']<=end],'gaps':g,'error':error}
 out['ws'].append(item)
(root/'upstream-check.json').write_text(json.dumps(out,indent=2));assert len(out['ws'])==1,out['ws']
assert all(not d['window_frames'] and not d['gaps'] and d['error'] is None for d in out['ws'][0]['directions'].values()),out['ws']
print(json.dumps({'websocket_connections':len(out['ws']),'idle_up_frames':len(out['ws'][0]['directions']['up']['window_frames']),'idle_down_frames':len(out['ws'][0]['directions']['down']['window_frames']),'peer_requests':len(out['peers'])}))
