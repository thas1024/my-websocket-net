import hashlib,json,pathlib,tarfile,io
base=pathlib.Path.cwd();r=base/'tmp/camo-completion-20261111';root=base/'tools/tls-persona-lab';archive=r/'linux-persona-input.tar.gz';manifest={}
with tarfile.open(archive,'w:gz') as output:
 def add_bytes(name,b):
  info=tarfile.TarInfo(name);info.size=len(b);info.mode=0o644;output.addfile(info,io.BytesIO(b));manifest[name]=hashlib.sha256(b).hexdigest()
 for p in sorted(root.rglob('*')):
  if p.is_file() and '__pycache__' not in p.parts:
   data=p.read_bytes()
   if p.name=='capture.cjs':data=data.replace(b"../../tmp/e2e-deps/node_modules/playwright-core/lib/utilsBundle.js",b"../fixtures/utilsBundle.js")
   add_bytes('lab/'+p.relative_to(root).as_posix(),data)
 add_bytes('fixtures/utilsBundle.js',(base/'tmp/e2e-deps/node_modules/playwright-core/lib/utilsBundle.js').read_bytes())
 s=(base/'tools/tls-lab/linux-probe.py').read_text(encoding='utf-8').replace('root / "target/debug/wsnet-tls-lab"','pathlib.Path("/root/wsnet-tls-lab-20261109/target/debug/wsnet-tls-persona-lab")')
 add_bytes('linux-probe.py',s.encode())
 for name in ['ca.pem','leaf.pem','leaf-key.pem']:add_bytes('certs/'+name,(r/'persona-resume-capture'/name).read_bytes())
 output.add(r/'vendor',arcname='vendor')
 add_bytes('input-manifest.json',json.dumps(manifest,indent=2).encode())
result={'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'bytes':archive.stat().st_size};(r/'linux-input.json').write_text(json.dumps(result,indent=2));print(json.dumps(result))
