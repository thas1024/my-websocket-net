import pathlib,tarfile,json,hashlib,subprocess,os,time
r=pathlib.Path('/root/wsnet-network-resilience-20261110');s=r/'source';s.mkdir();tmp=r/'tmp';tmp.mkdir()
assert hashlib.sha256((r/'source.tar.gz').read_bytes()).hexdigest()=='665584f4b198de8e7eb315ae5eb98d7158b107d08a751cbd28fcd6eb971c273c'
with tarfile.open(r/'source.tar.gz') as t:
 for m in t.getmembers():assert (s/m.name).resolve().is_relative_to(s)
 t.extractall(s)
manifest=json.loads((r/'source-manifest.json').read_text())
def verify():
 assert all(hashlib.sha256((s/i['path']).read_bytes()).hexdigest()==i['sha256'] for i in manifest['files'])
verify();env=dict(os.environ);env.update(PATH='/root/.cargo/bin:'+env['PATH'],CARGO_TARGET_DIR='/root/wsnet-f9e318a/target',CARGO_INCREMENTAL='0',CARGO_BUILD_JOBS='2',TEMP=str(tmp),TMP=str(tmp),TMPDIR=str(tmp))
commands=[('node-lib',['cargo','test','--locked','--offline','-p','wsnet-node','--lib']),('real-carriers',['cargo','test','--locked','--offline','-p','wsnet-node','--test','recovery','--test','carrier_grace','--test','ws_carrier','--test','tls_front','--test','post_lanes','--test','supervisor']),('strict-lint',['cargo','clippy','--locked','--offline','-p','wsnet-node','--all-targets','--','-D','warnings']),('msrv',['cargo','+1.88.0','check','--locked','--offline','-p','wsnet-node','--all-targets']),('release',['cargo','build','--locked','--offline','--release','-p','wsnet'])]
results=[]
for name,cmd in commands:
 start=time.time()
 with (r/(name+'.log')).open('w') as f:p=subprocess.run(cmd,cwd=s,env=env,stdout=f,stderr=subprocess.STDOUT)
 (r/(name+'.exit')).write_text(str(p.returncode));results.append(dict(name=name,command=cmd,native=p.returncode,seconds=time.time()-start));(r/'gates.json').write_text(json.dumps(results,indent=2));print(json.dumps(results[-1]),flush=True)
 if p.returncode:raise SystemExit(p.returncode)
verify();(r/'binary-sha256.txt').write_text(hashlib.sha256(pathlib.Path('/root/wsnet-f9e318a/target/release/wsnet').read_bytes()).hexdigest())
