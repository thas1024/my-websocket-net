"""Compare Linux candidate frames with a Windows browser reference.

This creates an explicitly combined structural dataset, not a single capture
window or a Linux-browser baseline. Original artifacts remain unchanged.
"""
import hashlib,json,pathlib,sys
windows,linux,out=map(pathlib.Path,sys.argv[1:])
out.mkdir(exist_ok=False)
for name in ['clienthello.jsonl','h2-frames.jsonl','negotiated.jsonl','ws-events.jsonl']:
    rows=[]
    for prefix,source in [('windows-',windows),('linux-',linux)]:
        for line in (source/name).read_text(encoding='utf-8').splitlines():
            row=json.loads(line)
            if 'conn' in row:row['conn']=prefix+row['conn']
            row['capture_source']=prefix.rstrip('-');rows.append(row)
    (out/name).write_text(''.join(json.dumps(r)+'\n' for r in rows),encoding='utf-8')
for name in ['wreq-local.log','wreq-real-hub.log']:
    (out/name).write_bytes((windows/name).read_bytes())
    result=json.loads((linux/name).read_text(encoding='utf-8'))
    assert result['passed'] and all(c['status']==200 if c['name']=='get' else c['passed'] for c in result['checks'])
(out/'provenance.json').write_text(json.dumps({'kind':'explicit-cross-platform-structural-combination',
    'windows':str(windows.resolve()),'linux':str(linux.resolve()),
    'limits':['not a single time window','browser reference is Windows Edge, not Linux browser'],
    'inputs_sha256':{str(p):hashlib.sha256(p.read_bytes()).hexdigest()
                     for source in [windows,linux] for p in source.iterdir() if p.is_file()}},indent=2),encoding='utf-8')
