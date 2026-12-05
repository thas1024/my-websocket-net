"""Validate fetch context in redacted, independently decoded original H2 headers."""
import argparse,hashlib,json,pathlib
from urllib.parse import urlsplit

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('headers',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
    rows=json.loads(a.headers.read_text(encoding='utf-8'));requests=[r for r in rows if r['direction']=='C>S']
    api=[r for r in requests if r['values'].get(':path') not in ['/', '/style.css','/app.js','/favicon.ico']]
    assert len(api)>=20, 'insufficient original API HEADERS samples'
    errors=[]
    for r in api:
        h=r['values'];names=r['names'];origin=h[':scheme']+'://'+h[':authority'];post=h[':method']=='POST'
        valid=(h.get('sec-fetch-dest')=='' and h.get('sec-fetch-mode')=='cors'
               and h.get('sec-fetch-site')=='same-origin' and bool(h.get('accept-language'))
               and h.get('referer')==origin+'/' and names.count('referer')==1
               and (h.get('origin')==origin and names.count('origin')==1 if post else 'origin' not in names)
               and 'sec-fetch-user' not in names and 'upgrade-insecure-requests' not in names)
        referer=urlsplit(h.get('referer',''))
        valid=valid and not referer.username and not referer.password and not referer.query and not referer.fragment
        if not valid:errors.append({'conn':r['conn'],'stream':r['stream'],'method':h[':method'],'path':h[':path']})
    result={'criterion':'same-origin script-fetch metadata, not navigation','API_headers':len(api),
            'POST':sum(r['values'][':method']=='POST' for r in api),'GET':sum(r['values'][':method']=='GET' for r in api),
            'invalid':errors,'status':'FAIL' if errors else 'PASS',
            'input_sha256':hashlib.sha256(a.headers.read_bytes()).hexdigest(),
            'script_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
            'limits':['original H2 field values only; pseudo/ordinary order and TLS fingerprint acceptance remain separate']}
    a.output.write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps(result));raise SystemExit(1 if errors else 0)
