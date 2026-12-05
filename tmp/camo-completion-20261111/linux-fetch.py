import pathlib,tarfile,json,hashlib,subprocess,os,time,sys
r=pathlib.Path('/root/wsnet-fetch-headers-20261111');s=r/'source';s.mkdir(exist_ok=False);tmp=r/'tmp';tmp.mkdir()
m=json.loads((r/'source-manifest.json').read_text());assert hashlib.sha256((r/'source.tar.gz').read_bytes()).hexdigest()==m['archive_sha256']
with tarfile.open(r/'source.tar.gz') as archive:
 for member in archive.getmembers():assert (s/member.name).resolve().is_relative_to(s) and not member.issym() and not member.islnk()
 archive.extractall(s)
def verify():return all(hashlib.sha256((s/i['path']).read_bytes()).hexdigest()==i['sha256'] for i in m['files'])
assert verify();env=dict(os.environ,PATH='/root/.cargo/bin:'+os.environ['PATH'],CARGO_TARGET_DIR='/root/wsnet-f9e318a/target',CARGO_INCREMENTAL='0',CARGO_BUILD_JOBS='2',TEMP=str(tmp),TMP=str(tmp),TMPDIR=str(tmp));commands=[('node-lib',['cargo','+1.88.0','test','--locked','--offline','-j2','-p','wsnet-node','--lib']),('carriers',['cargo','+1.88.0','test','--locked','--offline','-j2','-p','wsnet-node','--test','recovery','--test','carrier_grace','--test','ws_carrier','--test','tls_front','--test','post_lanes','--test','supervisor']),('strict-lint',['cargo','+1.88.0','clippy','--locked','--offline','-j2','-p','wsnet-node','--all-targets','--','-D','warnings'])];results=[]
for name,args in commands:
 start=time.time()
 with (r/(name+'.log')).open('w') as log:p=subprocess.run(args,cwd=s,env=env,stdout=log,stderr=subprocess.STDOUT)
 results.append({'name':name,'args':args,'native':p.returncode,'seconds':time.time()-start,'source_unchanged':verify()});(r/(name+'.exit')).write_text(str(p.returncode));(r/'gates.json').write_text(json.dumps(results,indent=2));print(json.dumps(results[-1]),flush=True)
 if p.returncode or not verify():raise SystemExit(p.returncode or 1)
with tarfile.open('/root/wsnet-fetch-evidence-20261111.tar.gz','w:gz') as archive:
 for p in r.iterdir():
  if p.name not in ['source','tmp','source.tar.gz']:archive.add(p,arcname=p.name)
