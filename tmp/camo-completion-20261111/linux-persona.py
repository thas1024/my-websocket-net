import hashlib,json,os,pathlib,subprocess,sys,tarfile
root=pathlib.Path('/root/wsnet-persona-lab-20261111')
archive=pathlib.Path('/root/wsnet-persona-lab-20261111.tar.gz')
assert hashlib.sha256(archive.read_bytes()).hexdigest()==sys.argv[1]
root.mkdir(exist_ok=False)
with tarfile.open(archive) as data:
 for member in data.getmembers():
  assert (root/member.name).resolve().is_relative_to(root) and not member.issym() and not member.islnk()
 data.extractall(root)
(root/'lab/.cargo').mkdir()
(root/'lab/.cargo/config.toml').write_text('[source.crates-io]\nreplace-with="vendored"\n[source.vendored]\ndirectory="'+str(root/'vendor')+'"\n')
old=pathlib.Path('/root/wsnet-tls-lab-20261109');scratch=root/'tmp';scratch.mkdir();env=dict(os.environ,PATH=str(old/'build-deps/cmake/data/bin')+':/root/.cargo/bin:'+os.environ['PATH'],LIBCLANG_PATH=str(next((old/'build-deps').rglob('libclang.so')).parent),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch),CARGO_TARGET_DIR=str(old/'target'),CARGO_INCREMENTAL='0',CMAKE_GENERATOR='Unix Makefiles',CARGO_BUILD_JOBS='2');env['BINDGEN_EXTRA_CLANG_ARGS']='-I'+subprocess.check_output(['gcc','-print-file-name=include'],text=True).strip()
frozen=json.loads((root/'input-manifest.json').read_text());verify=lambda:all(hashlib.sha256((root/k).read_bytes()).hexdigest()==v for k,v in frozen.items());assert verify()
result={}
commands=[('build',['cargo','+1.88.0','build','--locked','--offline','-j2']),('lint',['cargo','+1.88.0','clippy','--locked','--offline','--all-targets','-j2','--','-D','warnings']),('probe',['python3',str(root/'linux-probe.py'),str(root)])]
for name,args in commands:
 with (root/(name+'.log')).open('w') as log:p=subprocess.run(args,cwd=root/'lab',env=env,stdout=log,stderr=subprocess.STDOUT)
 result[name]=p.returncode;(root/(name+'.exit')).write_text(str(p.returncode));result['source_unchanged']=verify();(root/'result.json').write_text(json.dumps(result,indent=2));print(name+' native='+str(p.returncode),flush=True)
 if p.returncode or not result['source_unchanged']:raise SystemExit(p.returncode or 1)
result['binary_sha256']=hashlib.sha256((old/'target/debug/wsnet-tls-persona-lab').read_bytes()).hexdigest();(root/'result.json').write_text(json.dumps(result,indent=2))
with tarfile.open('/root/wsnet-persona-evidence-20261111.tar.gz','w:gz') as output:
 for p in root.iterdir():
  if p.name not in ['vendor','tmp']:output.add(p,arcname=p.name)
