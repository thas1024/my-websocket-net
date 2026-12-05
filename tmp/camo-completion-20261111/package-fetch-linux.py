import pathlib,json,hashlib,tarfile,io
b=pathlib.Path.cwd();r=b/'tmp/camo-completion-20261111';old=json.loads((b/'tmp/network-resilience-20261110/linux/source-manifest.json').read_text(encoding='utf-8'))
files=old['files'];changed=[];manifest=[]
with tarfile.open(r/'fetch-source.tar.gz','w:gz') as output:
 for item in files:
  p=item['path'];data=(b/p).read_bytes();sha=hashlib.sha256(data).hexdigest()
  if sha!=item['sha256']:changed.append(p)
  info=tarfile.TarInfo(p);info.size=len(data);info.mode=0o755 if p.endswith('.sh') else 0o644;output.addfile(info,io.BytesIO(data));manifest.append({'path':p,'sha256':sha})
assert [p for p in changed if p.endswith(('.rs','.toml','.lock'))]==['crates/wsnet-node/src/http.rs'],changed
result={'files':manifest,'changed_from_previous_snapshot':changed,'archive_sha256':hashlib.sha256((r/'fetch-source.tar.gz').read_bytes()).hexdigest()};(r/'fetch-source-manifest.json').write_text(json.dumps(result,indent=2),encoding='utf-8');print(json.dumps({'archive_sha256':result['archive_sha256'],'changed':changed,'inputs':len(files)}))
