"""Read-only Active metrics with distinct TLS-record and POST-body units.

This reports selected existing R3 criteria. It cannot declare a complete view
normal, close deferred entropy calibration, or combine separate capture windows.
"""
import argparse,collections,hashlib,json,math,pathlib


def entropy(values):
    count=collections.Counter(values)
    return -sum(n/len(values)*math.log2(n/len(values)) for n in count.values()) if values else None


def evaluate(business,tls,http):
    assert business['passed'] and len(business['events'])==41, 'need successful full business window'
    start,end=business['started'],business['ended']
    assert end-start>=120 and tls['window']==[start,end], 'capture/window mismatch'
    assert tls['unsupported_packets']==0, 'unsupported packets'
    assert tls['flows'] and all(not f['gaps'] and not f['error'] and not f['trailing_bytes']
                                for f in tls['flows']), 'incomplete TLS evidence'
    assert not any(r['kind']=='http_parse_error' for r in http), 'HTTP parse errors'
    up=[n for f in tls['flows'] if f['direction']=='up' for n in f['records']]
    down=[n for f in tls['flows'] if f['direction']=='down' for n in f['records']]
    assert up and down, 'missing TLS direction'
    requests=[r for r in http if r['kind']=='request' and r['method']=='POST'
              and start<=r['at']<=end and 'Chrome/' in r.get('ua','')]
    bodies=[]
    for request in requests:
        ends=[r for r in http if r['conn']==request['conn'] and r['message']==request['message']
              and r['kind']=='body_end']
        assert len(ends)==1, 'missing or duplicate request completion'
        bodies.append(ends[0]['bytes'])
    assert len(bodies)>=20, 'insufficient POST samples'
    up_count=collections.Counter(up);top3=sum(n for _,n in up_count.most_common(3))/len(up)
    big=[n for n in down if n>5120]
    metrics=[{'id':'V3-1','status':'DEFERRED','observed_uplink_tls_entropy_bits':entropy(up),
              'N':len(up),'reason':'P0-prime comparable browser calibration remains incomplete; no threshold changed'},
             {'id':'V3-2','status':'PASS' if top3<=.60 else 'FAIL','value':top3,'threshold':'<=0.60','unit':'uplink TLS record lengths','N':len(up)},
             {'id':'V3-3','status':'PASS' if len(set(bodies))>=20 else 'FAIL','value':len(set(bodies)),
              'threshold':'>=20','unit':'distinct complete POST body lengths','N':len(bodies)},
             {'id':'V3-4','status':'PASS' if len(big)>=6 and sum(big)>=102400 and max(down)>=8000 else 'FAIL',
              'value':{'records_over_5120':len(big),'bytes':sum(big),'peak':max(down)},
              'threshold':'>=6 records over5120, sum>=102400, peak>=8000','unit':'downlink TLS record lengths','N':len(down)}]
    return {'capture_profile':'active','workload':business.get('driver'),'window':[start,end],'metrics':metrics,
            'post_body_entropy_bits_observed':entropy(bodies),'whole_R3':'NOT_CLOSED',
            'limits':['POST body entropy is not TLS record entropy','no cross-window or cross-profile PASS aggregation',
                      'H2 concurrency is audited separately from original HEADERS; no natural reconnect samples manufactured']}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('capture',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
    paths={n:a.capture/n for n in ['business-curl-v2.json','tls-metrics.json','request-audit.json']}
    load=lambda n:json.loads(paths[n].read_text(encoding='utf-8'))
    result=evaluate(load('business-curl-v2.json'),load('tls-metrics.json'),load('request-audit.json'))
    result['inputs_sha256']={n:hashlib.sha256(f.read_bytes()).hexdigest() for n,f in paths.items()}
    result['script_sha256']=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
    a.output.write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result))
    raise SystemExit(1 if any(m['status']=='FAIL' for m in result['metrics']) else 0)
