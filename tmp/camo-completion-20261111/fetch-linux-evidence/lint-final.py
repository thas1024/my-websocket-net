import pathlib,json,hashlib,subprocess,os,time,tarfile
r=pathlib.Path('/root/wsnet-fetch-headers-20261111');s=r/'source';m=json.loads((r/'source-manifest-after-format.json').read_text());path='crates/wsnet-node/tests/r14_front.rs';dest=s/path;old=next(i['sha256'] for i in m['files'] if i['path']==path);assert hashlib.sha256(dest.read_bytes()).hexdigest()==old;(r/'r14-before-format.rs').write_bytes(dest.read_bytes());dest.write_bytes((r/'r14-formatted.rs').read_bytes());new=hashlib.sha256(dest.read_bytes()).hexdigest();assert new!=old
for i in m['files']:
 if i['path']==path:i['sha256']=new
(r/'source-manifest-final.json').write_text(json.dumps(m,indent=2));verify=lambda:all(hashlib.sha256((s/i['path']).read_bytes()).hexdigest()==i['sha256'] for i in m['files']);assert verify();tmp=r/'tmp';env=dict(os.environ,PATH='/root/.cargo/bin:'+os.environ['PATH'],CARGO_TARGET_DIR='/root/wsnet-f9e318a/target',CARGO_INCREMENTAL='0',CARGO_BUILD_JOBS='2',TEMP=str(tmp),TMP=str(tmp),TMPDIR=str(tmp));args=['cargo','+1.88.0','clippy','--locked','--offline','-j2','-p','wsnet-node','--all-targets','--keep-going','--','-D','warnings'];start=time.time()
with (r/'strict-lint-final.log').open('w') as log:p=subprocess.run(args,cwd=s,env=env,stdout=log,stderr=subprocess.STDOUT)
result={'args':args,'native':p.returncode,'seconds':time.time()-start,'source_unchanged':verify(),'only_additional_overlay':path,'old_sha256':old,'new_sha256':new};(r/'strict-lint-final.exit').write_text(str(p.returncode));(r/'lint-final.json').write_text(json.dumps(result,indent=2));print(json.dumps(result),flush=True)
with tarfile.open('/root/wsnet-fetch-evidence-20261111.tar.gz','w:gz') as archive:
 for f in r.iterdir():
  if f.name not in ['source','tmp','source.tar.gz']:archive.add(f,arcname=f.name)
raise SystemExit(p.returncode or (0 if verify() else 1))
