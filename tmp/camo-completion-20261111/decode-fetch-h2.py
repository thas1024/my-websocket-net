import pathlib,json,base64,hashlib,collections,sys,math
r=pathlib.Path(__file__).parent/'h2-fetch-local';deps=pathlib.Path.cwd()/'tmp/tls-lab-20261109/python-deps';sys.path.insert(0,str(deps));import hpack
frames=[json.loads(s) for s in (r/'h2-frames.jsonl').read_text(encoding='utf-8').splitlines() if s];events=[json.loads(s) for s in (r/'events.jsonl').read_text(encoding='utf-8').splitlines() if s];business=json.loads((r/'business-curl-v2.json').read_text());start,end=business['started'],business['ended'];assert business['passed'];decoders={};pending={};headers=[];requests={};header_pending=set();peak_all=peak_active=0;goaway=[];resets=[];settings=[]
for f in frames:
 conn,direction=f['conn'],f['direction'];key=(conn,f['stream']);typ=f['type'];flags=f['flags']
 if typ==4 and not flags&1:
  payload=base64.b64decode(f['payload']);assert len(payload)%6==0;settings.append({'conn':conn,'direction':direction,'values':[[int.from_bytes(payload[i:i+2],'big'),int.from_bytes(payload[i+2:i+6],'big')] for i in range(0,len(payload),6)]})
 if typ==7:
  p=base64.b64decode(f['payload']);goaway.append({'conn':conn,'direction':direction,'last_stream':int.from_bytes(p[:4],'big')&0x7fffffff,'code':int.from_bytes(p[4:8],'big')})
 if typ==3:
  resets.append({'conn':conn,'direction':direction,'code':int.from_bytes(base64.b64decode(f['payload']),'big')});header_pending.discard(key)
 if typ in (1,9):
  p=base64.b64decode(f['payload']);blockkey=(conn,direction,f['stream'])
  if typ==1:
   assert blockkey not in pending
   pad=p[0] if flags&8 else 0;skip=(1 if flags&8 else 0)+(5 if flags&32 else 0);pending[blockkey]={'bytes':bytearray(p[skip:len(p)-pad if pad else None]),'at':f['at'],'flags':flags}
  else:assert blockkey in pending;pending[blockkey]['bytes'].extend(p)
  if flags&4:
   item=pending.pop(blockkey);block=bytes(item['bytes']);decoder=decoders.setdefault((conn,direction),hpack.Decoder(max_header_list_size=1024*1024));values=decoder.decode(block);names=[n for n,v in values];mapped=dict(values);safe={}
   allowed={'host',':method',':scheme',':authority','accept','accept-encoding','user-agent','sec-fetch-mode','sec-fetch-site','sec-fetch-dest','sec-ch-ua','sec-ch-ua-mobile','sec-ch-ua-platform','content-type','content-length',':status','origin','referer','accept-language','sec-fetch-user','upgrade-insecure-requests'}
   for n,v in values:
    if n in allowed:safe[n]=v
    elif n==':path':safe[n]=v.split('?',1)[0]
   h={'conn':conn,'stream':f['stream'],'direction':direction,'at':item['at'],'names':names,'values':safe,'hpack_bytes':len(block),'hpack_sha256':hashlib.sha256(block).hexdigest()};headers.append(h)
   if direction=='C>S' and ':method' in mapped:
    assert key not in requests;requests[key]={'header':h,'length':0,'ended':bool(item['flags']&1),'declared':int(mapped['content-length']) if 'content-length' in mapped else None};header_pending.add(key)
   elif direction=='S>C' and int(mapped.get(':status','0'))>=200:header_pending.discard(key)
 if typ==0 and direction=='C>S':
  assert not flags&8,'DATA padding requires explicit byte accounting';assert key in requests;requests[key]['length']+=f['length'];requests[key]['ended']|=bool(flags&1)
 peak_all=max(peak_all,len(header_pending))
 if start<=f['at']<=end:peak_active=max(peak_active,len(header_pending))
assert not pending,'truncated HPACK block';parse_errors=[e for e in events if e.get('event')=='parse-error'];assert not parse_errors
reqheaders=[h for h in headers if h['direction']=='C>S'];forbidden={'connection','keep-alive','proxy-connection','transfer-encoding','upgrade'};bad=[{'conn':h['conn'],'stream':h['stream'],'names':sorted(set(h['names'])&forbidden)} for h in reqheaders if set(h['names'])&forbidden];assert not bad
assert all(h['values'].get(':authority')=='wsnet.thas.cc:8443' for h in reqheaders),'authority changed';assert all(h['values'].get(':scheme')=='https' for h in reqheaders)
active=[q for q in requests.values() if q['header']['values'].get(':method')=='POST' and start<=q['header']['at']<=end];assert len(active)>=20
for q in active:
 assert q['ended'],'request body incomplete'
 if q['declared'] is not None:assert q['length']==q['declared'],'DATA/Content-Length mismatch'
freq=collections.Counter(q['length'] for q in active);entropy=-sum(n/len(active)*math.log2(n/len(active)) for n in freq.values());auth=[e for e in events if e.get('event')=='production-tls'];assert auth and all(e['authorized'] and e['alpn']=='h2' for e in auth)
summary={'kind':'original-native-H2-frames-through-transparent-loopback-TLS-observer-to-production-Hub','hpack_version':hpack.__version__,'hpack_connections':len(decoders),'header_blocks':len(headers),'request_header_blocks':len(reqheaders),'active_POST':len(active),'POST_distinct':len(freq),'POST_entropy_bits':entropy,'max_header_inflight_all':peak_all,'max_header_inflight_active':peak_active,'host_authority_conflicts':sum(h['values'].get('host')!=h['values'].get(':authority') for h in reqheaders if 'host' in h['names'] and ':authority' in h['names']),'host_plus_authority':sum('host' in h['names'] and ':authority' in h['names'] for h in reqheaders),'forbidden_headers':bad,'pseudo_orders':dict(collections.Counter(','.join(n for n in h['names'] if n.startswith(':')) for h in reqheaders)),'response_statuses':dict(collections.Counter(h['values'].get(':status') for h in headers if h['direction']=='S>C')),'goaway':goaway,'resets':resets,'settings':settings,'limits':['explicit temporary process CA/HTTPS_PROXY; not direct-production TLS ClientHello/passive segmentation evidence','HEADERS/SETTINGS/HPACK bytes passed through without HTTP translation; credential values omitted from decoded output','no browser header-order parity or overall camouflage PASS inferred']};(r/'headers-redacted.json').write_text(json.dumps(headers,indent=2));(r/'h2-summary.json').write_text(json.dumps(summary,indent=2));print(json.dumps({k:v for k,v in summary.items() if k not in ('settings','goaway','resets')}))
