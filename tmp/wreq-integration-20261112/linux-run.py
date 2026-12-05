from pathlib import Path
import json,hashlib,tarfile,os,subprocess,time,sys
root=Path('/root/wsnet-wreq-integration-20261112');archive=root/'linux-input.tar.gz'
assert hashlib.sha256(archive.read_bytes()).hexdigest()==sys.argv[1]
with tarfile.open(archive) as data:
    for member in data.getmembers():assert (root/member.name).resolve().is_relative_to(root) and not member.issym() and not member.islnk()
    data.extractall(root)
source=root/'source';manifest=json.loads((root/'source-manifest.json').read_text());verify=lambda:all(hashlib.sha256((source/p).read_bytes()).hexdigest()==sha for p,sha in manifest.items())
assert verify()
registry=Path('/root/.cargo/registry');registry_id='mirrors.ustc.edu.cn-38d0e5eb5da2abae'
backups=root/'cache-backups';backups.mkdir()
for package in json.loads((root/'lock-packages.json').read_text()):
    supply=root/'cache-supply/crates'/(package['name']+'-'+package['version']+'.crate')
    if supply.exists():assert hashlib.sha256(supply.read_bytes()).hexdigest()==package['checksum']
for kind,target in [('crates',registry/'cache'/registry_id),('index',registry/'index'/registry_id/'.cache')]:
    for supply in (root/'cache-supply'/kind).rglob('*'):
        if not supply.is_file():continue
        relative=supply.relative_to(root/'cache-supply'/kind);dest=target/relative
        if dest.exists() and dest.read_bytes()!=supply.read_bytes():
            backup=backups/kind/relative;backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(dest.read_bytes())
        dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(supply.read_bytes())
old=Path('/root/wsnet-tls-lab-20261109');scratch=root/'tmp';scratch.mkdir();env=dict(os.environ,PATH=str(old/'build-deps/cmake/data/bin')+':/root/.cargo/bin:'+os.environ['PATH'],LIBCLANG_PATH=str(next((old/'build-deps').rglob('libclang.so')).parent),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch),CARGO_TARGET_DIR='/root/wsnet-f9e318a/target',CARGO_INCREMENTAL='0',CMAKE_GENERATOR='Unix Makefiles',CARGO_BUILD_JOBS='2')
env['BINDGEN_EXTRA_CLANG_ARGS']='-I'+subprocess.check_output(['gcc','-print-file-name=include'],text=True).strip()
commands=[('node-lib',['test','-p','wsnet-node','--lib']),('carriers',['test','-p','wsnet-node','--test','tls_front','--test','ws_carrier','--test','recovery','--test','carrier_grace','--test','post_lanes','--test','supervisor']),('strict-lint',['clippy','-p','wsnet-node','--all-targets','--','-D','warnings']),('binary',['build','-p','wsnet','--bin','wsnet'])]
results=[]
for name,args in commands:
    command=['cargo','+1.88.0',args[0],'--locked','--offline','-j2']+args[1:];start=time.time()
    with (root/(name+'.log')).open('w') as log:p=subprocess.run(command,cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT)
    row={'name':name,'args':command,'native':p.returncode,'seconds':time.time()-start,'source_unchanged':verify()};results.append(row)
    (root/(name+'.exit')).write_text(str(p.returncode));(root/'results.json').write_text(json.dumps(results,indent=2));print(json.dumps(row),flush=True)
    if p.returncode or not row['source_unchanged']:raise SystemExit(p.returncode or 1)
(root/'binary-sha256.txt').write_text(hashlib.sha256(Path(env['CARGO_TARGET_DIR']+'/debug/wsnet').read_bytes()).hexdigest())
