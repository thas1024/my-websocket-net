from pathlib import Path
import json,hashlib,os,subprocess,time
root=Path('/root/wsnet-wreq-integration-20261112');source=root/'source';manifest=json.loads((root/'source-manifest.json').read_text())
verify=lambda:all(hashlib.sha256((source/p).read_bytes()).hexdigest()==sha for p,sha in manifest.items())
assert verify();old=Path('/root/wsnet-tls-lab-20261109');scratch=root/'tmp'
env=dict(os.environ,PATH=str(old/'build-deps/cmake/data/bin')+':/root/.cargo/bin:'+os.environ['PATH'],LIBCLANG_PATH=str(next((old/'build-deps').rglob('libclang.so')).parent),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch),CARGO_TARGET_DIR='/root/wsnet-f9e318a/target',CARGO_INCREMENTAL='0',CMAKE_GENERATOR='Unix Makefiles',CARGO_BUILD_JOBS='2')
env['BINDGEN_EXTRA_CLANG_ARGS']='-I'+subprocess.check_output(['gcc','-print-file-name=include'],text=True).strip()
commands=[('serial-'+name,['test','-p','wsnet-node','--test',name]) for name in ['tls_front','ws_carrier','recovery','carrier_grace','post_lanes','supervisor']]
commands += [('saturation',['test','-p','wsnet-node','--test','r08_residency_fairness','r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline','--','--nocapture']),('strict-lint',['clippy','-p','wsnet-node','--all-targets','--','-D','warnings']),('binary',['build','-p','wsnet','--bin','wsnet'])]
results=[]
for name,args in commands:
    command=['cargo','+1.88.0',args[0],'--locked','--offline','-j2']+args[1:];start=time.time()
    with (root/(name+'.log')).open('w') as log:p=subprocess.run(command,cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT)
    row={'name':name,'args':command,'native':p.returncode,'seconds':time.time()-start,'source_unchanged':verify()};results.append(row)
    (root/(name+'.exit')).write_text(str(p.returncode));(root/'results-resume.json').write_text(json.dumps(results,indent=2));print(json.dumps(row),flush=True)
    if p.returncode or not row['source_unchanged']:raise SystemExit(p.returncode or 1)
(root/'binary-sha256.txt').write_text(hashlib.sha256(Path(env['CARGO_TARGET_DIR']+'/debug/wsnet').read_bytes()).hexdigest())
