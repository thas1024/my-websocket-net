import pathlib,json,collections
root=pathlib.Path(__file__).parent
source=(root/'decode-h2.py').read_text(encoding='utf-8')
for name in ['browser-h2','h2-recovery-policy']:
 s=source.split("active=[q for q in requests.values()")[0]
 s=s.replace("/'h2-forward'","/'"+name+"'").replace("business=json.loads((r/'business-curl-v2.json').read_text());start,end=business['started'],business['ended'];","start,end=0,1e20;")
 context={ '__file__':str(root/'decode-h2.py')};exec(compile(s,str(root/('decode-'+name+'.py')),'exec'),context)
 headers=context['headers'];requests=context['reqheaders'];(root/name/'headers-redacted.json').write_text(json.dumps(headers,indent=2),encoding='utf-8')
 summary={'requests':len(requests),'responses':dict(collections.Counter(h['values'].get(':status') for h in headers if h['direction']=='S>C')),'host_plus_authority':sum('host' in h['names'] and ':authority' in h['names'] for h in requests),'header_orders':dict(collections.Counter(','.join(h['names']) for h in requests)),'forbidden':context['bad'],'peak_header_inflight':context['peak_all'],'server_resets':context['resets']}
 if name=='h2-recovery-policy':
  times=collections.defaultdict(list)
  for h in requests:times[h['values'][':path']].append(h['at'])
  summary['max_requests_in_rolling_10s_by_path']={k:max(sum(t-10<x<=t for x in v) for t in v) for k,v in times.items()}
 (root/name/'header-summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
native=json.loads((root/'h2-forward/headers-redacted.json').read_text(encoding='utf-8'));browser=json.loads((root/'browser-h2/headers-redacted.json').read_text(encoding='utf-8'))
comparison=[]
for method,path in [('GET','/'),('GET','/style.css'),('POST','/api/events')]:
 select=lambda data:[h for h in data if h['direction']=='C>S' and h['values'].get(':method')==method and h['values'].get(':path')==path]
 n,b=select(native),select(browser);assert n and b,(method,path)
 comparison.append({'method':method,'path':path,'native_N':len(n),'browser_N':len(b),'native_order':n[0]['names'],'browser_order':b[0]['names'],'native_pseudo_order':[x for x in n[0]['names'] if x.startswith(':')],'browser_pseudo_order':[x for x in b[0]['names'] if x.startswith(':')],'native_host':n[0]['values'].get('host'),'browser_host':b[0]['values'].get('host'),'authority':n[0]['values'][':authority']})
(root/'h2-side-by-side.json').write_text(json.dumps({'browser':'real Edge157 Chromium; headless','native':'Chrome156 claimed profile','comparison':comparison,'limits':['POST reference is unauthenticated browser fetch, response404 expected; no session business success claim','observable header differences remain; not a full Chrome fingerprint PASS']},indent=2),encoding='utf-8')
print(json.dumps({'same_path_comparisons':len(comparison),'hpack':'decoded both original H2 directions','policy':json.loads((root/'h2-recovery-policy/header-summary.json').read_text())['max_requests_in_rolling_10s_by_path']}))
